"""The job queue and the life of a finding."""

from __future__ import annotations

import threading
import time

import pytest

from permitlayer_platform import assessments, ids
from permitlayer_platform.config import Settings
from permitlayer_platform.engines import EngineResult, EngineSpec
from permitlayer_platform.errors import PlatformError
from permitlayer_platform.findings import Finding, fact, visible
from permitlayer_platform.jobs import Jobs
from permitlayer_platform.rules import RULES, rule
from permitlayer_platform.services import Services

RULE = "t/sample"
if RULE not in RULES:
    rule(RULE, "Sample", "high", "vulnerability", "firm", "recommendation", "why", "fix", owasp=("MCP05",), cwe=(78,))


def wait_for(check, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return True
        time.sleep(0.02)
    return False


# -- jobs ----------------------------------------------------------------------------------------


def test_a_job_reports_progress_and_its_result(core):
    def handler(job):
        job.progress(0.5, "halfway")
        job.log("used token=Abcd1234Efgh5678")
        return {"n": job.payload["n"] + 1}

    core.jobs.register("add", handler)
    ident = core.jobs.enqueue("add", "Add " + "x " * 90 + "ghp_" + "a1B2" * 9, {"n": 1}, "ada")
    assert core.jobs.get(ident)["state"] == "queued"
    assert core.jobs.drain() == ["succeeded"]
    job = core.jobs.get(ident)
    assert (job["result"], job["progress"], job["error"]) == ({"n": 2}, 1.0, None)
    assert "Abcd1234" not in job["log"][0]["message"] and "ghp_" not in job["title"]


def test_failures_are_recorded_and_internal_ones_stay_vague(core):
    def refuse(job):
        raise PlatformError("nope", "That is not allowed.")

    core.jobs.register("refuse", refuse)
    core.jobs.register("crash", lambda job: 1 / 0)
    a, b = core.jobs.enqueue("refuse", "R", {}, "ada"), core.jobs.enqueue("crash", "C", {}, "ada")
    assert core.jobs.drain() == ["failed", "failed"]
    assert core.jobs.get(a)["error"] == "That is not allowed."
    assert "ZeroDivisionError" in core.jobs.get(b)["error"] and "line" not in core.jobs.get(b)["error"]


def test_queued_and_running_jobs_can_be_cancelled(core):
    started = threading.Event()

    def slow(job):
        started.set()
        while True:
            job.check()
            time.sleep(0.01)

    core.jobs.register("slow", slow)
    core.jobs.start(1)
    try:
        running = core.jobs.enqueue("slow", "S", {}, "ada")
        assert started.wait(5)
        queued = core.jobs.enqueue("slow", "S", {}, "ada")
        assert core.jobs.cancel(queued) == "cancelled" and core.jobs.cancel(running) == "stopping"
        assert wait_for(lambda: core.jobs.get(running)["state"] == "cancelled")
        with pytest.raises(PlatformError):
            core.jobs.cancel(running)
    finally:
        core.jobs.stop()


def test_a_unique_job_runs_once_at_a_time(core):
    core.jobs.register("scan", lambda job: None)
    core.jobs.enqueue("scan", "S", {}, "ada", subject="srv_1", unique=True)
    core.jobs.enqueue("scan", "S", {}, "ada", subject="srv_2", unique=True)
    with pytest.raises(PlatformError) as caught:
        core.jobs.enqueue("scan", "S", {}, "ada", subject="srv_1", unique=True)
    assert caught.value.code == "already_running"
    core.jobs.drain()
    core.jobs.enqueue("scan", "S", {}, "ada", subject="srv_1", unique=True)


def test_a_job_whose_server_died_is_interrupted_not_resumed(core):
    core.jobs.register("scan", lambda job: None)
    ident = core.jobs.enqueue("scan", "S", {}, "ada")
    assert core.jobs._claim()["id"] == ident
    fresh = Jobs(core.db)
    fresh._recover()
    assert fresh.get(ident)["state"] == "running", "its heartbeat is recent: another server may be running it"
    core.db.update("jobs", {"id": ident}, {"heartbeat_at": ids.after(-120)})
    fresh._recover()
    assert fresh.get(ident)["state"] == "interrupted" and fresh.drain() == []


def test_two_workers_never_claim_the_same_job(core):
    ran: list[str] = []
    core.jobs.register("one", lambda job: ran.append(job.id))
    made = [core.jobs.enqueue("one", "O", {}, "ada") for _ in range(40)]
    core.jobs.start(4)
    try:
        assert wait_for(lambda: len(ran) >= 40)
    finally:
        core.jobs.stop()
    assert sorted(ran) == sorted(made)


# -- findings ------------------------------------------------------------------------------------


def server(core, ident="srv_1"):
    core.db.insert(
        "servers",
        {"id": ident, "identity": f"test:{ident}", "name": ident, "transport": "stdio", "status": "unreviewed", "first_seen_at": ids.now(),
         "last_seen_at": ids.now(), "created_by": "ada"},
    )  # fmt: skip
    return ident


def sample(subject="tool:a", **more):
    return Finding(RULE, subject, f"{subject} is bad", [fact("x", "y")], **more)


def test_a_finding_is_kept_across_runs_closed_and_reopened(core):
    srv = server(core)
    assert core.findings.sync(srv, "t", None, [sample(), sample("tool:b")]) == {"new": 2, "reopened": 0, "unchanged": 0, "fixed": 0}
    assert core.findings.sync(srv, "t", None, [sample()]) == {"new": 0, "reopened": 0, "unchanged": 1, "fixed": 1}
    assert core.findings.sync(srv, "t", None, [sample(), sample("tool:b")]) == {"new": 0, "reopened": 1, "unchanged": 1, "fixed": 0}
    (item,) = core.findings.search(query="tool:b")["items"]
    assert [e["kind"] for e in core.findings.get(item["id"])["history"]] == ["found", "fixed", "reopened"]


def test_a_partial_run_or_another_server_closes_nothing(core):
    one, two = server(core), server(core, "srv_2")
    core.findings.sync(one, "t", None, [sample()])
    assert core.findings.sync(one, "t", None, [], complete=False)["fixed"] == 0
    assert core.findings.sync(two, "t", None, [])["fixed"] == 0
    assert core.findings.sync(one, "other-engine", None, [])["fixed"] == 0
    assert core.findings.sync(one, "t", None, [], scope="file:")["fixed"] == 0
    assert core.findings.sync(one, "t", None, [], scope="tool:")["fixed"] == 1


def test_people_decide_and_their_decision_survives_a_rescan(core):
    srv = server(core)
    core.findings.sync(srv, "t", None, [sample()])
    ident = core.findings.search()["items"][0]["id"]
    with pytest.raises(PlatformError) as caught:
        core.findings.update(ident, "ada", state="accepted")
    assert caught.value.code == "reason_required"
    core.findings.update(ident, "ada", state="accepted", reason="isolated network", severity="low", expires_at=ids.after(60))
    core.findings.sync(srv, "t", None, [sample()])
    item = core.findings.get(ident)
    assert (item["state"], item["severity"]) == ("accepted", "low")
    core.db.update("findings", {"id": ident}, {"expires_at": ids.after(-1)})
    core.findings.sync(srv, "t", None, [sample()])
    assert core.findings.get(ident)["state"] == "open"
    core.findings.comment(ident, "bob", "looking")
    assert core.findings.get(ident)["history"][-1]["detail"] == {"text": "looking"}


def test_evidence_is_redacted_and_shows_what_is_invisible(core):
    srv = server(core)
    token = "ghp_" + "a1B2" * 9
    core.findings.sync(srv, "t", None, [Finding(RULE, "s", f"has {token}", [fact("v", f"{token} a\u200bb\u202e")])])
    item = core.findings.get(core.findings.search()["items"][0]["id"])
    assert token not in str(item)
    assert item["evidence"][0]["value"].endswith(" a\\u{200b}b\\u{202e}")
    assert visible("plain\ttext\n") == "plain\ttext\n"


def test_every_text_of_a_finding_is_redacted_and_can_be_stored(core):
    srv, token = server(core), "ghp_" + "a1B2" * 9
    odd = Finding(RULE, f"file:{token}\udcff\u202e", f"\ud800 {token}", [fact(f"l {token}", "\ud800")], {"path": f"/srv/{token}/\udcff\u200b"}, key="\udcff")
    assert core.findings.sync(srv, "t", None, [odd])["new"] == 1 and core.findings.sync(srv, "t", None, [odd])["unchanged"] == 1
    (row,) = core.findings.search()["items"]
    item = core.findings.get(row["id"])
    assert token not in str(item) and "\\u{dcff}\\u{202e}" in item["subject"] and "\\u{200b}" in item["location"]["path"]
    core.findings.update(row["id"], "ada", state="accepted", reason=f"known, see {token}")
    assert token not in str(core.findings.get(row["id"]))


def test_what_an_engine_returns_is_redacted_before_it_is_cut(tmp_path, places, monkeypatch):
    token = "ghp_" + "a1B2" * 9
    monkeypatch.setattr(assessments, "MAX_ARTIFACT", 100)
    services = Services(Settings(tmp_path / "data"), places)
    try:
        srv = server(services)
        result = EngineResult(stats={"seen": token}, artifacts=[("cut", "text/plain", "x " * 45 + token), ("odd", "text/plain", "\ud800")], notes=[token])
        monkeypatch.setitem(services.assessments.engines, "fake", EngineSpec("fake", "Fake", "", "none", False, False, lambda context: result))
        made = services.assessments.create(srv, "ada", only=["fake"])
        assert services.jobs.drain() == ["succeeded"]
        stored = [services.assessments.artifact(a["id"])["body"] for a in services.assessments.get(made["assessment"])["artifacts"]]
        assert len(stored) == 2 and all(len(body) <= 100 for body in stored)
        dump = "\n".join(str(tuple(row.values())) for t in ("artifacts", "engine_runs", "jobs", "job_log", "audit") for row in services.db.all(f"SELECT * FROM {t}"))
        assert "ghp_" not in dump, "half a credential is one too many"
    finally:
        services.close()


def test_search_orders_by_severity_then_confidence_and_filters(core):
    srv = server(core)
    core.findings.sync(srv, "t", None, [
        sample("a", severity="low"), sample("b", severity="critical", confidence="indicator"), sample("c", severity="critical", confidence="confirmed"),
    ])  # fmt: skip
    assert [i["subject"] for i in core.findings.search()["items"]] == ["c", "b", "a"]
    assert core.findings.search(severities=["critical"], confidences=["indicator"])["total"] == 1
    assert core.findings.search(states=["fixed"])["total"] == 0
    assert core.findings.search(limit=1, offset=1)["items"][0]["subject"] == "b"


def test_rules_are_checked_when_they_are_registered():
    good = ("Title", "high", "exposure", "firm", "research", "why", "fix")
    for ident, args, more in ((RULE, good, {}), ("no-slash", good, {}), ("t/x", ("T", "awful", *good[2:]), {}), ("t/y", good, {"owasp": ("MCP99",)})):
        with pytest.raises(ValueError):
            rule(ident, *args, **more)
