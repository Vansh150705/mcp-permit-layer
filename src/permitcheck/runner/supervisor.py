"""Supervise a target process together with every descendant it creates.

The runner must be able to say, with evidence, that **no process belonging to
the case is still running** before it takes the final effects snapshot (FP-3).
Waiting for the direct child is not enough: a gateway starts the tap, which
starts the canary, and any of them may leave something behind.

* Windows: the child is created suspended, placed in a Job Object, and only
  then resumed, so no descendant can be born outside the job. The job is
  configured kill-on-close, which also cleans up if the runner itself dies.
* POSIX: the child becomes the leader of a new session and process group; the
  group is probed and signalled as a unit. A descendant that deliberately
  calls ``setsid`` escapes this (documented limit, THREAT_MODEL AS-4).
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from typing import IO, Any

_POLL_INTERVAL = 0.01

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _ntdll = ctypes.WinDLL("ntdll")

    _CREATE_SUSPENDED = 0x00000004
    _CREATE_NEW_PROCESS_GROUP = 0x00000200
    _JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
    _JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _JobObjectBasicAccountingInformation = 1
    _JobObjectExtendedLimitInformation = 9

    class _IoCounters(ctypes.Structure):
        _fields_ = [(name, ctypes.c_ulonglong) for name in ("ro", "wo", "oo", "rt", "wt", "ot")]

    class _BasicLimit(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _ExtendedLimit(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimit),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _BasicAccounting(ctypes.Structure):
        _fields_ = [
            ("TotalUserTime", ctypes.c_longlong),
            ("TotalKernelTime", ctypes.c_longlong),
            ("ThisPeriodTotalUserTime", ctypes.c_longlong),
            ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
            ("TotalPageFaultCount", wintypes.DWORD),
            ("TotalProcesses", wintypes.DWORD),
            ("ActiveProcesses", wintypes.DWORD),
            ("TotalTerminatedProcesses", wintypes.DWORD),
        ]

    _kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    _kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL
    _kernel32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    _kernel32.QueryInformationJobObject.restype = wintypes.BOOL
    _kernel32.QueryInformationJobObject.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    _kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _kernel32.TerminateJobObject.restype = wintypes.BOOL
    _kernel32.TerminateJobObject.argtypes = [ctypes.c_void_p, wintypes.UINT]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    _ntdll.NtResumeProcess.restype = ctypes.c_long
    _ntdll.NtResumeProcess.argtypes = [ctypes.c_void_p]


class SupervisionError(Exception):
    """The process tree could not be placed under supervision."""


class ProcessTree:
    """One supervised child plus all of its descendants."""

    def __init__(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str],
        cwd: str | os.PathLike[str] | None = None,
        stdin: int | IO[Any] | None = None,
        stdout: int | IO[Any] | None = None,
        stderr: int | IO[Any] | None = None,
        max_processes: int = 64,
        memory_limit_bytes: int | None = None,
    ) -> None:
        self._job: int | None = None
        self._pgid: int | None = None
        self._closed = False
        common: dict[str, Any] = dict(
            env=dict(env), cwd=cwd, stdin=stdin, stdout=stdout, stderr=stderr, bufsize=0, shell=False, close_fds=True
        )
        if sys.platform == "win32":
            self._job = self._create_job(max_processes, memory_limit_bytes)
            try:
                self.proc = subprocess.Popen(
                    list(argv), creationflags=_CREATE_SUSPENDED | _CREATE_NEW_PROCESS_GROUP, **common
                )
            except BaseException:
                _kernel32.CloseHandle(self._job)
                self._job = None
                raise
            handle = int(self.proc._handle)  # type: ignore[attr-defined]
            if not _kernel32.AssignProcessToJobObject(self._job, handle):
                error = ctypes.get_last_error()
                self.proc.kill()
                self.proc.wait()
                _kernel32.CloseHandle(self._job)
                self._job = None
                raise SupervisionError(f"AssignProcessToJobObject failed (error {error})")
            if _ntdll.NtResumeProcess(handle) != 0:
                self.terminate()
                raise SupervisionError("NtResumeProcess failed")
        else:
            self.proc = subprocess.Popen(list(argv), start_new_session=True, **common)
            self._pgid = self.proc.pid

    # -- Windows -----------------------------------------------------------------

    @staticmethod
    def _create_job(max_processes: int, memory_limit_bytes: int | None) -> int:
        job = _kernel32.CreateJobObjectW(None, None)
        if not job:
            raise SupervisionError(f"CreateJobObjectW failed (error {ctypes.get_last_error()})")
        info = _ExtendedLimit()
        flags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | _JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        info.BasicLimitInformation.ActiveProcessLimit = max_processes
        if memory_limit_bytes:
            flags |= _JOB_OBJECT_LIMIT_JOB_MEMORY
            info.JobMemoryLimit = memory_limit_bytes
        info.BasicLimitInformation.LimitFlags = flags
        if not _kernel32.SetInformationJobObject(
            job, _JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info)
        ):
            error = ctypes.get_last_error()
            _kernel32.CloseHandle(job)
            raise SupervisionError(f"SetInformationJobObject failed (error {error})")
        return job

    def _job_active(self) -> int:
        info = _BasicAccounting()
        if not _kernel32.QueryInformationJobObject(
            self._job, _JobObjectBasicAccountingInformation, ctypes.byref(info), ctypes.sizeof(info), None
        ):
            raise SupervisionError(f"QueryInformationJobObject failed (error {ctypes.get_last_error()})")
        return int(info.ActiveProcesses)

    # -- common ------------------------------------------------------------------

    def alive(self) -> bool:
        """True while any process of the tree is still running."""
        if self._closed:
            return False
        self.proc.poll()
        if sys.platform == "win32":
            return self._job is not None and self._job_active() > 0
        try:
            os.killpg(self._pgid, 0)  # type: ignore[arg-type]
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def wait_quiescent(self, timeout: float) -> bool:
        """Wait until no process of the tree remains. False if the deadline passes."""
        deadline = time.monotonic() + timeout
        while True:
            if not self.alive():
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(_POLL_INTERVAL)

    def interrupt(self) -> bool:
        """Ask the target to stop the way a person stops a server; True if the request was delivered.

        A target reached over HTTP never sees end of input, so this is how its run ends:
        Ctrl+Break for its process group on Windows (the group the tree was created with),
        SIGTERM to the target's own process elsewhere. The tap ignores console interrupts
        and the canary runs in a group of its own, so both end when their input ends and
        the evidence closes normally (decision D-32).
        """
        if self._closed or self.proc.poll() is not None:
            return False
        try:
            if sys.platform == "win32":
                os.kill(self.proc.pid, signal.CTRL_BREAK_EVENT)
            else:
                os.kill(self.proc.pid, signal.SIGTERM)
        except OSError:
            return False
        return True

    def terminate(self) -> None:
        """Kill every process in the tree. Safe to call repeatedly."""
        if self._closed:
            return
        if sys.platform == "win32":
            if self._job is not None:
                _kernel32.TerminateJobObject(self._job, 1)
        else:
            try:
                os.killpg(self._pgid, signal.SIGKILL)  # type: ignore[arg-type]
            except (ProcessLookupError, PermissionError):
                pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()

    def close(self) -> None:
        """Terminate anything still running and release every handle."""
        if self._closed:
            return
        if self.alive():
            self.terminate()
            self.wait_quiescent(10)
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        if sys.platform == "win32" and self._job is not None:
            _kernel32.CloseHandle(self._job)
            self._job = None
        self._closed = True

    def __enter__(self) -> ProcessTree:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
