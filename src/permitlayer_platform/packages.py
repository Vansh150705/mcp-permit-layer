"""What a command can start, and the names of packages and images.

A name is taken apart as the program does it that will install the package:
``good@npm:evil`` is evil for npm, and ``good @ https://…`` comes from that
address for uv. A name that does not fit their rules is ``Unclear``.
"""

from __future__ import annotations

import ntpath
import posixpath
import re
from dataclasses import dataclass

from permitlayer_platform.addresses import DOTS, PERCENT_NAME, bare, fault, normal_url
from permitlayer_platform.programs import Unclear

EXACT_NPM = re.compile(r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\Z")
EXACT_PYPI = re.compile(r"\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)*(?:\+[0-9A-Za-z.]+)?\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
FROM_ROOT = re.compile(rf"[A-Za-z]:[\\/]|[\\/]|~|\$|{PERCENT_NAME}")  # nobody knows here where "$HOME/x" is, but it is not below the directory at hand
SCHEME = re.compile(r"(?i)[a-z][a-z0-9+.-]+://|(?:git\+)?https?:")
WEB = re.compile(r"(?i)https?:")
_MAX_NAME = 1000
_MAX_TOGETHER = 200  # packages in one argument
_ODD = re.compile(r"[\s$`'\"<>{}]|%(?![0-9A-Fa-f]{2})")  # has no place in an address, or stands for something that is not known here
_LATER = re.compile(rf"\A~|\$|[{{<]|{PERCENT_NAME}")  # a directory that is filled in later


@dataclass(frozen=True)
class Launch:
    runner: str  # "npx", "uvx", "docker", "python", "node", "binary", "shell", "url", …
    subject: str  # "npm:@scope/server", "pypi:name", "oci:repo/image", "path:/abs/server.py", "url:https://…", "command:name"
    ecosystem: str | None = None  # "npm", "pypi", "oci", …
    package: str | None = None
    version: str | None = None  # as written
    pinned: bool | None = None  # None: there is no version to pin
    origin: str = "registry"  # or "git", "url", "local"
    path: str | None = None  # a local script or directory
    url: str | None = None  # the remote server, also behind a bridge
    shell_text: str | None = None  # the text a shell interprets, if one does
    container: tuple[tuple[str, str], ...] = ()  # container options as (name, value)
    extras: tuple["Launch", ...] = ()  # further packages that are installed with it
    sources: tuple[tuple[str, str], ...] = ()  # (option, place): registries, directories and files that decide what is installed under these names
    loads: tuple[str, ...] = ()  # code that the runtime is told to load before the program
    variables: tuple[tuple[str, str], ...] = ()  # those that the command itself sets
    assigned: tuple[int, ...] = ()  # the positions of the arguments that do nothing but set a variable
    digest: str = ""  # of the whole command, where the subject alone does not say what starts
    unclear: str | None = None  # the word that was not understood
    rest: tuple[str, ...] = ()  # what the server itself receives

    @property
    def identity(self) -> str:
        """What entries of several clients have in common when they start the same."""
        text, kind = self.subject, self.subject.partition(":")[0]
        if self.package and kind not in ("path", "url"):
            text = "+".join([text, *sorted({extra.subject.removeprefix(f"{kind}:") for extra in self.extras})])
        if self.package and self.sources:
            text += f" from {', '.join(dict.fromkeys(place for _, place in self.sources))}"
        return f"{text}#{self.digest}" if self.digest else text


def absolute(path: str, directory: str | None) -> str:
    """*path* as seen from *directory*, by its text alone: nothing is looked up. Knows Windows and POSIX paths on either system."""
    if directory and not FROM_ROOT.match(path):
        path = f"{directory}/{path}"
    if _LATER.search(path):  # where "$X/.." is depends on X
        return re.sub(r"(?<=[^\\/][\\/])(?:\.?[\\/])+", "", path)
    form = ntpath if re.match(r"[A-Za-z]:|\\|\.{1,2}\\", path) else posixpath
    return form.normpath(path)


def file_path(text: str) -> str:
    """The path in an argument that may be written as ``file:///srv/x`` or ``file:../x``."""
    if text[:5].lower() != "file:":
        return text
    path = text[5:]
    if not path or re.search(r"[%?#]", path):  # stands for other characters, or says more than a path
        raise Unclear(text)
    return re.sub(r"\A/(?=[A-Za-z]:)", "", path[2:] if path.startswith("///") else path)


def _local(runner: str, ecosystem: str, path: str) -> Launch:
    return Launch(runner, f"path:{path}", ecosystem, origin="local", path=path)


# -- npm ---------------------------------------------------------------------------------------------


def parse_npm(spec: str) -> Launch:
    """An npm package specifier: ``name``, ``@scope/name@range``, a git or tarball address, a local path."""
    if len(spec) > _MAX_NAME:
        raise Unclear(spec)
    if _npm_elsewhere(spec):
        return _npm_source(spec)
    at = spec.find("@", 1)
    name, target = (spec[:at], spec[at + 1 :]) if at > 0 else (spec, "")
    if len(name) > 214 or not re.fullmatch(r"(?:@[A-Za-z0-9~-][\w.~-]*/)?[A-Za-z0-9~][\w.~-]*", name, re.ASCII):
        raise Unclear(spec)
    if target[:4].lower() == "npm:":  # the name is only an alias
        return parse_npm(target[4:])
    if _npm_elsewhere(target):
        return _npm_source(target)
    if target and not re.fullmatch(r"[\w.+~^<>=*|, -]+", target, re.ASCII):
        raise Unclear(spec)
    return Launch("npx", f"npm:{name}", "npm", name, target or None, bool(EXACT_NPM.match(target)))


def _npm_elsewhere(text: str) -> bool:
    """Does npm take it for an address or a path, instead of a name or a version?"""
    return bool(
        re.match(r"(?i)(?:git\+)?[a-z]+:|[^@]+@[^:.]+\.[^:]+:.|\.|~[\\/]|[\\/]", text) or re.search(r"(?i)[\\/]|\.(?:tgz|tar\.gz|tar)\Z", text.partition("@")[0])
    )


# npm reads a path as an address, and so some lead elsewhere than they seem to.
_NPM_ODD = re.compile(r"""(?xs)
    [:\#?\x00-\x1f]
    | [\\/]{2}                             # "~//x" is /x
    | [\\/]~(?:[\\/]|\Z)                  # "../~/x" is in the home directory
    | \A~.*[\\/]\.\.(?:[\\/]|\Z)        # and "~/../x" is not
    | \A/\.\.?(?:/|\Z)                    # "/./x" is below the directory at hand
    | \A(?![.~/])[^\\/]+/[^\\/]+\Z       # "a/x" is on GitHub
    | \A(?![.~/])[^@]*@ | \A~(?!/)        # an address for git, and an ordinary name
    | \A(?!\.).*\\                        # a slash for Windows, and part of a name elsewhere
""")


def _npm_path(text: str) -> Launch:
    path = file_path(text)
    if _NPM_ODD.search(re.sub(r"\A[A-Za-z]:[\\/]", "./", path)):
        raise Unclear(text)
    return _local("npx", "npm", path)


def _npm_source(text: str) -> Launch:
    if re.match(r"(?i)file:|\.|~[\\/]|[\\/]|[a-z]:", text):
        return _npm_path(text)
    text = re.sub(r"(?i)\A((?:git\+)?ssh://[^/:@]+@[^/:]+):(?!\d+(?:/|\Z))", r"\1/", text)  # git+ssh://git@github.com:a/b
    if _ODD.search(text) or DOTS.search(text) or fault(text, exact=True):
        raise Unclear(text)
    address, _, reference = text.partition("#")
    shortcut = re.fullmatch(r"(?:github|gitlab|bitbucket|gist|sourcehut):[\w.~-]+(?:/[\w.~-]+)*|[\w.~-]+/[\w.~-]+", address)
    hosted = re.fullmatch(r"(?i)https?://(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org)/[^/]+/[^/]+/?", bare(address))
    if shortcut or hosted or re.match(r"(?i)(?:git\+(?:ssh|https?|file)|git|ssh)://|[\w.-]+@[\w-]+\.[\w.-]+:[\w./~-]+\Z", address):
        address, parts = bare(address), reference.split("::")  # "#<commit>::path:tools"
        folder = "".join(f"#{part}" for part in parts if part.startswith("path:"))
        version = "::".join(part for part in parts if not part.startswith("path:"))
        return Launch("npx", f"git:{address}{folder}", "npm", address, version or None, bool(COMMIT.match(version)), "git")
    if WEB.match(address):
        return Launch("npx", f"tarball:{normal_url(text)}", "npm", normal_url(text), None, False, "url")
    return _npm_path(text)


# -- PyPI --------------------------------------------------------------------------------------------


def normal_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_pypi(spec: str, *, tool: bool = False) -> Launch:
    """A PyPI requirement: ``name``, ``name==1``, ``name @ https://…``, an address or a path. What uvx takes for a *tool* can also be ``name@1``."""
    if len(spec) > _MAX_NAME:
        raise Unclear(spec)
    text = re.sub(r"\s+", " ", spec.strip())
    if tool and (short := re.fullmatch(r"([\w.-]+)(?:\[[\w .,-]*\])?@([\w.!+]+)", text, re.ASCII)) and (short[2] == "latest" or EXACT_PYPI.match(short[2])):
        return Launch("uvx", f"pypi:{normal_pypi(short[1])}", "pypi", normal_pypi(short[1]), short[2], short[2] != "latest")
    if _pypi_elsewhere(text):
        return _pypi_source(text)
    match = re.fullmatch(r"([A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?) ?(?:\[[\w .,-]*\] ?)?(?:(@|===?|[<>~!]=?) ?([^;]*?))? ?(?:;.*)?", text, re.ASCII)
    if not match:
        raise Unclear(spec)
    name, operator, version = match.groups()
    if operator == "@":  # an address, or else a path, even if it looks like a version
        if not _pypi_elsewhere(version):
            raise Unclear(spec)
        return _pypi_source(version, name)
    if operator and not re.fullmatch(r"[\w.!+*-]+(?: ?, ?(?:===?|[<>~!]=?) ?[\w.!+*-]+)*", version, re.ASCII):
        raise Unclear(spec)
    exact = operator in ("==", "===")
    return Launch(
        "uvx", f"pypi:{normal_pypi(name)}", "pypi", normal_pypi(name), version if exact or not operator else f"{operator}{version}", bool(exact and EXACT_PYPI.match(version)),
    )  # fmt: skip


def _pypi_elsewhere(text: str) -> bool:
    return bool(
        SCHEME.match(text) or re.match(r"(?i)file:|\.|~[\\/]|[\\/]|[a-z]:[\\/]", text) or re.search(r"(?i)[\\/]|\.(?:whl|zip|tgz|tar\.\w+)\Z", text.partition("@")[0])
    )


def _pypi_source(text: str, name: str | None = None) -> Launch:
    if not SCHEME.match(text) or text[:5].lower() == "file:":
        if re.search(r"[\[\]]|\A(?![.~\\/]|[A-Za-z]:)[^\\/]*[=<>!;,]", text):  # "./x[extra]", or a version with a slash
            raise Unclear(text)
        return _local("uvx", "pypi", file_path(text))
    if _ODD.search(text) or DOTS.search(text) or fault(text, exact=True):
        raise Unclear(text)
    if re.match(r"(?i)git\+(?:https?|ssh|git|file)://", text):
        address, reference = _repository(text)
        return Launch("uvx", f"git:{address}", "pypi", name or address, reference or None, bool(COMMIT.match(reference)), "git")
    if WEB.match(text):
        return Launch("uvx", f"tarball:{normal_url(text)}", "pypi", name or normal_url(text), None, False, "url")
    raise Unclear(text)


def _repository(address: str) -> tuple[str, str]:
    """The repository and the reference in ``git+https://host/path@reference#subdirectory=dir``, without credentials."""
    scheme, mark, rest = bare(address).partition("://")
    host, slash, path = rest.partition("/")
    path, _, reference = path.rpartition("@") if "@" in path else (path, "", "")
    folder = re.search(r"[#&]subdirectory=([^&]+)", address)  # one repository can hold several packages
    return f"{scheme}{mark}{host}{slash}{path}{f'#subdirectory={folder[1]}' if folder else ''}", reference


def requirements(text: str) -> list[str]:
    """Several requirements in one argument, as uv divides them: ``a,b[c,d]>=1,<2`` are a and b."""
    parts, depth, start = [], 0, 0
    for match in re.finditer(r"[\[\],]", text):
        depth += {"[": 1, "]": -1}.get(match[0], 0)
        if match[0] == "," and depth == 0 and not re.compile(r"\s{0,80}[!=<>~]").match(text, match.end()):
            parts.append(text[start : match.start()].strip())
            start = match.end()
    parts = [part for part in [*parts, text[start:].strip()] if part]
    if len(parts) > _MAX_TOGETHER:
        raise Unclear(text)
    return parts


# -- images -------------------------------------------------------------------------------------------

_PART = r"[A-Za-z0-9]+(?:(?:[._]|__|-+)[A-Za-z0-9]+)*"
_IMAGE = re.compile(
    rf"(?P<name>(?:(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{{0,250}}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(?::\d{{1,5}})?/)?{_PART}(?:/{_PART})*)"
    r"(?::(?P<tag>\w[\w.-]{0,127}))?(?:@(?P<digest>sha(?:256|384|512):[0-9a-f]{64,128}))?",
    re.ASCII,
)


def parse_image(image: str) -> Launch:
    """A container image reference; only a digest pins it, because a tag can be moved."""
    match = _IMAGE.fullmatch(image) if len(image) <= _MAX_NAME else None
    if not match:
        raise Unclear(image)
    return Launch("docker", f"oci:{match['name'].lower()}", "oci", match["name"], match["digest"] or match["tag"], bool(match["digest"]))
