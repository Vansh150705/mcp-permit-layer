"""Find secrets in text and structures, and remove them.

Everything the platform writes (events, evidence, findings, logs, reports) and
everything it might send to an AI provider passes through ``redact`` or
``redact_obj`` first. A match is described by its kind and length, never by any
of its secret characters.

Three things give a secret away: a format that only credentials have, a name
that says so (``password=…``), and its place in an address (before the ``@``,
or in ``?key=…``). A password that looks like a word, in a place that does not
say so, cannot be recognised.
"""

from __future__ import annotations

import math
import re
import urllib.parse
from bisect import bisect_left, bisect_right
from collections import Counter
from dataclasses import dataclass
from itertools import pairwise
from typing import Any, Callable, Iterable, Iterator

MAX_SCAN = 4 * 1024 * 1024
_MARGIN = 16 * 1024  # longer than any match, so a secret that begins before a cut is seen whole
REDACTED = "[redacted {kind}, {length} chars]"


@dataclass(frozen=True)
class SecretMatch:
    kind: str  # "GitHub token"
    start: int
    end: int
    certain: bool  # a format only a real credential has, as opposed to a suspicious assignment

    @property
    def length(self) -> int:
        return self.end - self.start


# -- judging one value ---------------------------------------------------------------------------

# A name that says its value is a credential. Matched on whole words of the name.
_SECRET_NAME = re.compile(
    r"(?i)(?:^|[_\-. ])(?:api[_-]?key|apikey|access[_-]?key|auth|authorization|bearer|client[_-]?secret|cookie|credential[s]?|"
    r"creds?|pass|passwd|password|passphrase|pat|private[_-]?key|pwd|secret|secrets|session|signature|token|tokens)(?:$|[_\-. ])"
)
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
# ${VAR}, ${env:VAR}, ${input:id}, ${VAR:-text}, $VAR, %VAR%, %(var)s, {{ var }}, <placeholder>
_REFERENCE = re.compile(
    r"(?:\$\{[^{}]{1,200}\}|\$[A-Za-z_][A-Za-z0-9_]{0,100}|%[A-Za-z_][A-Za-z0-9_]{0,100}%|%\([A-Za-z_]\w{0,100}\)s|\{\{[^{}]{1,200}\}\}|<[^<>]{1,200}>)\Z"
)
_PLACEHOLDER = re.compile(
    r"(?i)(?:x{3,}|\*{3,}|\.{3,}|change[-_ ]?me|your[-_ ].{0,60}|my[-_ ](?:api|secret|token|key).{0,40}|example.{0,40}|placeholder|todo|none|null|"
    r"true|false|test|dummy|redacted|\[redacted.*|insert[-_ ].{0,40}|replace[-_ ].{0,40}|env|string|undefined)\Z"
)
# What a name like TOKEN_LIMIT, AUTH_TYPE or COOKIE_AUTH holds.
_SETTING = re.compile(
    r"(?i)(?:[0-9]{1,7}|true|false|yes|no|on|off|none|basic|bearer|digest|oauth2?|oidc|api[_-]?key|header|cookie|query|required|optional|enabled|disabled)\Z"
)
_PASSWORD_NAME = re.compile(r"(?i)pass|pwd")
_FILE_NAME = re.compile(r"(?i)(?:file|path|dir|directory)\Z")
_PATH = re.compile(r"(?:[A-Za-z]:)?[\\/]|\.{1,2}[\\/]|~")
_ADDRESS = re.compile(r"(?i)[a-z][a-z0-9+.-]{0,30}://\S+\Z")
_CODE = ("os.", "process.", "env.", "self.", "config", "settings", "args.", "getenv", "req.", "request.", "options.", "str", "http")


def _own(value: str) -> str:
    """What *value* itself gives away: nothing when it points elsewhere, only the text of ``${NAME:-text}``, otherwise all of it."""
    value = value.strip()
    if not _REFERENCE.match(value):
        return value
    text = value.partition(":-")[2][:-1] if value.startswith("${") else ""
    return _own(text) if text.strip() else ""


def is_reference(value: str) -> bool:
    """Does *value* point at a secret kept elsewhere, instead of being one? ``${NAME:-text}`` does both, so it does not count."""
    own = _own(value)
    return bool(_REFERENCE.match(value.strip())) and (not own or is_placeholder(own))


def is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.match(value.strip()))


def is_secret_name(name: str) -> bool:
    return bool(_SECRET_NAME.search(_CAMEL.sub("_", name)))


def is_generated(text: str) -> bool:
    """A long string in which capitals, small letters and digits keep alternating. People do not write those."""
    if not re.fullmatch(r"[\w~.+=/-]{24,}", text):
        return False
    kinds = [2 if char.isdigit() else int(char.isupper()) for char in text if char.isalnum()]
    return len(kinds) >= 24 and len(set(kinds)) == 3 and sum(a != b for a, b in pairwise(kinds)) >= 0.4 * len(kinds)


def entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    total = len(value)
    return -sum(n / total * math.log2(n / total) for n in Counter(value).values())


def _is_path(value: str) -> bool:
    """The place where a secret is kept. Standard base64 can begin with a slash too."""
    return bool(_PATH.match(value)) and not (is_generated(value) and not re.search(r"[._~-]", value))


def _is_setting(name: str, value: str) -> bool:
    return bool(_SETTING.match(value)) and not (value.isdigit() and _PASSWORD_NAME.search(name))


def _plausible(value: str) -> bool:
    """More likely a credential than code or prose? For places where a name or an address only hints at one."""
    if value.startswith(_CODE) or _is_path(value) or re.fullmatch(r"[A-Za-z_][A-Za-z_.]*", value):  # the last: an identifier or a word
        return False
    classes = sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    return entropy(value) >= 3.0 and classes >= 2


def _literal(value: str) -> bool:
    """For ``DB_PASSWORD=value`` in a shell or an .env file, where the name settles it unless the value is of another kind."""
    return not (value.startswith(_CODE) or _is_path(value) or _SETTING.match(value))


_SQLSERVER = r"sqlserver://[^\s/?#@:;]*(?::\d{1,5})?;\w{1,40}="  # host:1433;user=ada@host;password=…: what is in front of this "@" is no password


# -- finding them in text ------------------------------------------------------------------------

# (kind, certain, judge, pattern), from most to least specific. A named group, when present, is the secret itself. Each pattern is linear.
_PATTERNS: tuple[tuple[str, bool, Callable[[str], bool] | None, re.Pattern[str]], ...] = tuple(
    (kind, certain, judge, re.compile(pattern))
    for kind, certain, judge, pattern in (
        (
            "private key", True, None,
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----(?:(?!-----)[\s\S]){16,8192}-----END [A-Z ]{3,40}-----",
        ),
        ("GitHub token", True, None, r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
        ("GitHub token", True, None, r"\bgithub_pat_[A-Za-z0-9_]{60,255}\b"),
        ("GitLab token", True, None, r"\bglpat-[A-Za-z0-9_-]{20,64}"),
        ("Anthropic API key", True, None, r"\bsk-ant-[A-Za-z0-9_-]{24,200}"),
        ("OpenAI API key", True, None, r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,200}"),
        ("AWS access key ID", True, None, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        ("Google API key", True, None, r"\bAIza[0-9A-Za-z_-]{35}\b"),
        ("Google OAuth secret", True, None, r"\bGOCSPX-[A-Za-z0-9_-]{28}\b"),
        ("Slack token", True, None, r"\bxox[abeoprs]-[A-Za-z0-9-]{10,250}"),
        ("Slack webhook", True, None, r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,80}"),
        ("Stripe key", True, None, r"\b[rs]k_live_[A-Za-z0-9]{16,128}\b"),
        ("npm token", True, None, r"\bnpm_[A-Za-z0-9]{36}\b"),
        ("PyPI token", True, None, r"\bpypi-AgE[A-Za-z0-9_-]{40,300}"),
        ("Hugging Face token", True, None, r"\bhf_[A-Za-z0-9]{30,64}\b"),
        ("SendGrid key", True, None, r"\bSG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{32,64}\b"),
        ("JWT", True, None, r"\beyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{0,1000}"),
        ("Azure storage key", True, None, r"\bAccountKey=(?P<s>[A-Za-z0-9+/]{86}==)"),
        (
            "password in a URL", True, None,
            rf"(?i)\b(?!{_SQLSERVER})" r"[a-z][a-z0-9+.-]{1,20}://[^\s/:@'\"]{0,128}+:(?P<s>[^\s/@'\"{]{3,256}+|\$\{[^\s{}]{1,200}:-[^\s{}]{3,200}\})@",
        ),
        (
            "credential in a URL", False, _plausible,  # https://TOKEN@host, also with a filler for the password
            r"(?i)\b(?!(?:git\+)?ssh:)[a-z][a-z0-9+.-]{1,20}://(?P<s>[^\s/\\:@?#'\"<>{}]{8,256}+)(?=(?::[^\s/@'\"]{0,256}+)?@)",
        ),
        (
            "credential in a URL", False, _plausible,
            r"(?i)(?:[?&]|&amp;)(?:key|sig|signature|auth|code|pass|pwd|credentials?|session(?:[_-]?id)?|jwt|hmac)=(?P<s>[^\s&;#'\"<>{}]{8,512})",
        ),
        ("bearer token", False, None, r"(?i)\bbearer\s{1,8}(?P<s>[A-Za-z0-9._~+/-]{16,2000}=*)"),
        (
            "authorization header", False, _plausible,
            r"(?i)\bauthorization[\"']?\s{0,4}[:=]\s{0,4}[\"']?(?:[a-z][a-z0-9-]{1,30}[ \t]{1,4})?(?P<s>[^\s\"',;<>{}()\[\]$]{8,2000})",
        ),
        # NAME=value alone on a line, as in an .env file: the value runs to the end of the line.
        ("secret assignment", False, _plausible, r"(?m)^(?:export )?[A-Z][A-Z0-9_]{0,60}(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD)=(?P<s>[^\s\"']{8,512}+)$"),
        (
            "secret assignment", False, _literal,  # the same inside a command
            r"(?<![A-Za-z0-9_])[A-Z0-9_]{0,60}(?:PASSWORD|PASSWD|PASSPHRASE|_PWD|SECRET|TOKEN|(?:API|ACCESS|SECRET|PRIVATE|AUTH|SIGNING|ENCRYPTION)_?KEY)="
            r"[\"']?(?P<s>[^\s\"'`;&|()\[\]{}<>$]{6,512}+)(?=[\s\"'`;&|]|\Z)",
        ),
        (
            "secret assignment", False, _plausible,
            r"(?i)\b[a-z0-9_.-]{0,40}(?:api[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
            r"secret[_-]?key|private[_-]?key|password|passwd|secret|token)[\"']?\s{0,4}[:=]\s{0,4}"
            r"(?:\"(?P<double>[^\"\n]{8,512})\"|'(?P<single>[^'\n]{8,512})'|(?P<s>[^\s\"',;&<>{}()\[\]]{8,512}))",
        ),
    )
)  # fmt: skip


def find_secrets(text: str) -> list[SecretMatch]:
    """Matches in order of position. Where two overlap they become one, under the more specific kind."""
    text = text[:MAX_SCAN]
    found: list[SecretMatch] = []  # sorted, and no two of them overlap
    starts: list[int] = []
    ends: list[int] = []
    for kind, certain, judge, pattern in _PATTERNS:
        for match in pattern.finditer(text):
            start, end = match.span(match.lastgroup or 0)
            own = _own(text[start:end])
            if not own or is_placeholder(own) or (judge and not judge(own)):
                continue
            first, last = bisect_right(ends, start), bisect_left(starts, end)
            new = SecretMatch(kind, start, end, certain)
            if first < last:
                known = found[first:last]
                new = SecretMatch(known[0].kind, min(start, known[0].start), max(end, known[-1].end), certain or any(m.certain for m in known))
            found[first:last], starts[first:last], ends[first:last] = [new], [new.start], [new.end]
    return found


def storable(text: str) -> str:
    """*text* with halves of characters, which UTF-8 cannot express, written as escapes."""
    return text if text.isascii() else text.encode("utf-8", "backslashreplace").decode("utf-8")


def redact(text: str) -> str:
    """*text* with every secret replaced by its kind and length. What is too long to check is left out, and what cannot be stored is escaped."""
    if not text:
        return text
    text = storable(text)
    stop = len(text) if len(text) <= MAX_SCAN else MAX_SCAN - _MARGIN
    out: list[str] = []
    position = 0
    for match in find_secrets(text):
        if match.start >= stop:
            break
        out += text[position : match.start], REDACTED.format(kind=match.kind, length=match.length)
        position = match.end
    out.append(text[position:stop])
    if stop < len(text):
        out.append(f" [{len(text) - max(position, stop)} characters left out: too long to check]")
    cleaned = "".join(out)
    return _redact_address(cleaned) if _ADDRESS.match(text) else cleaned


_PARAMETER = re.compile(r"([?&;#])([^=&;#]{1,200})=([^&;#]+)")
_PARAMETER_NAMES = ("key", "sig", "code", "jwt", "hmac")  # beyond what ``is_secret_name`` knows


_USER_IN_ADDRESS = re.compile(r"://[^/\\?#@\s]+@")


def _decodings(text: str) -> Iterator[str]:
    """*text* with its percent signs resolved, once and again. Each step counts: the next one can turn a part of a password into a "/"."""
    for _ in range(4):
        text, before = urllib.parse.unquote(text), text
        if text == before:
            return
        yield text


def _redact_address(url: str) -> str:
    """A text that is one address, without its credentials: here their place alone says what they are."""

    def hide(part: str) -> str:
        return REDACTED.format(kind="credential in a URL", length=len(part))

    def parameter(match: re.Match[str]) -> str:
        lead, name, value = match.groups()
        own = _own(urllib.parse.unquote(value))
        named = is_secret_name(name) or name.lower() in _PARAMETER_NAMES
        if not own or is_placeholder(own) or not (named and not _is_setting(name, own) or is_generated(own) or re.match(r"eyJ[\w+/=-]{17,}\Z", own)):
            return match[0]
        return f"{lead}{name}={hide(value)}"

    scheme, _, rest = url.partition("://")
    if re.match(rf"(?i){_SQLSERVER}", url):
        return f"{scheme}://{_hide_settings(rest)}"
    authority, path, query = re.match(r"([^/\\?#]*)([^?#]*)(.*)\Z", rest, re.DOTALL).groups()  # a backslash ends the host for Node
    user, at, host = authority.rpartition("@")
    name, colon, password = user.partition(":")
    if _own(name) and not is_placeholder(name) and (_plausible(name) or not colon and re.search(r"(?i)https?\Z", scheme)):
        name = hide(name)
    if _own(password) and not is_placeholder(password):
        password = hide(password)
    behind = path + query
    plain = len(_USER_IN_ADDRESS.findall(behind))
    if any(len(_USER_IN_ADDRESS.findall(text)) > plain for text in _decodings(behind)):  # another address, encoded
        return f"{scheme}://{name}{colon}{password}{at}{_hide_settings(host)}{behind[0]}{hide(behind[1:])}"
    path = re.sub(r"[^/]{24,}", lambda m: hide(m[0]) if is_generated(urllib.parse.unquote(m[0])) else m[0], path)
    return f"{scheme}://{name}{colon}{password}{at}{_hide_settings(host + path)}{_PARAMETER.sub(parameter, query)}"


def redact_obj(value: Any, *, _name: str = "", _depth: int = 0) -> Any:
    """A copy of a JSON-like value: strings and names are redacted, and so is anything held under a secret-looking name."""
    if _depth > 64:
        return "[nested too deeply]"
    if isinstance(value, str):
        if is_secret_name(_name) and value and not is_reference(value) and not is_placeholder(value):
            return REDACTED.format(kind="value", length=len(value))
        return redact(value)
    if isinstance(value, dict):
        return {redact(str(k)): redact_obj(v, _name=str(k), _depth=_depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_obj(v, _name=_name, _depth=_depth + 1) for v in value]
    return value


# -- configured values and arguments -------------------------------------------------------------


@dataclass(frozen=True)
class ValueShape:
    """What may be said about a configured value without storing it."""

    given_as: str  # "literal", "reference", "placeholder" or "empty"
    secret_kind: str | None  # set when a literal looks like a credential
    length: int

    def as_dict(self) -> dict[str, Any]:
        return {"given_as": self.given_as, "secret_kind": self.secret_kind, "length": self.length}


def describe_value(name: str, value: str) -> ValueShape:
    """Classify an environment variable or header value from a configuration file.

    ``${NAME:-text}`` is a literal when the text is a credential: it is what
    the server gets whenever NAME is not set.
    """
    text = value.strip()
    if not text:
        return ValueShape("empty", None, 0)
    body = re.sub(r"(?i)^(?:bearer|basic|token)\s+", "", text)
    own = _own(body)
    given_as = "literal" if own == body else "reference"
    if not own or is_placeholder(own):
        return ValueShape("placeholder" if given_as == "literal" else "reference", None, len(value))
    kind = next((match.kind for match in find_secrets(text) if match.certain), None)
    if kind is None and _ADDRESS.match(own) and _redact_address(own) != own:
        kind = "credential in a URL"
    if kind is None and is_secret_name(name) and len(own) >= 6 and not _is_setting(name, own) and not _is_path(own):
        kind = "credential"
    return ValueShape("literal" if kind else given_as, kind, len(value))


def _judged(name: str, value: str) -> str:
    """*value* as it may be shown, given that *name* says that it is a secret."""
    shape = describe_value(name, value)
    if shape.given_as != "literal" or _is_setting(name, value.strip()) or (_FILE_NAME.search(name) and _is_path(value)):
        return value
    return REDACTED.format(kind=shape.secret_kind or "value", length=len(value))


_NAMED = re.compile(r"(-{0,2}[A-Za-z_][\w.-]{0,80})(=|:\s{1,4})(\S.*)\Z", re.DOTALL)
_FLAG = re.compile(r"-{1,2}([A-Za-z_][\w.-]*)")
_TAKES_COMMAND = re.compile(r"(?i)-[a-z]{0,6}c|/[ck]|-s|--?(?:command|call|stdio|exec|split-string)")  # bash -lc, cmd /c, env -S, npx --call
_ADDRESS_INSIDE = re.compile(r"(?i)(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{0,30}://[^\s\"'`<>|;]+")
_ADDRESS_WORD = re.compile(  # with a character that ends the one above; also X=https://… and ${X:-https://…}
    r"(?i)(?<!\S)((?:[^\s:/]*=)?(?:\$\{[^\s{}/]{1,200}?:-)*(?:jdbc:)?)([a-z][a-z0-9+.-]{0,30}://[^\s\"'`<>|;]*[\"'`<>|;]\S*)"
)
_OPTION_INSIDE = re.compile(r"(?<![\w-])(--?(?P<name>[A-Za-z][\w.-]{0,80})(?:[ \t]{1,4}|=)[\"']?)(?P<value>[^\s\"'`;|&<>-][^\s\"'`;|&<>]*)")
_HEADER_INSIDE = re.compile(
    r"(?i)((?:[\"'](?:proxy-)?authorization\s{0,4}[:=]\s{0,4}(?:[a-z][a-z0-9-]{1,30}[ \t]{1,4})?|(?<![\"'\w-])(?:proxy-)?authorization[:=]))(?P<value>[^\s\"'`;,<>{}()\[\]$|&]+)"
)


_USER_INSIDE = re.compile(  # also with quotation marks, unless they belong to the text around it: {"url":"https://a:80","to":"b@c"}
    rf"(?i)(?:(?<!sqlserver)|(?<=sqlserver)(?!{_SQLSERVER[9:]}))" r"://((?:[^\s/\\?#@:\"]|\"(?![,:;)}\]\s]))*):((?:[^\s/\\?#\"]|\"(?![,:;)}\]\s]))+)@"
)
_CONNECTION = re.compile(r"(?i)(?<![\w.-])(?:server|data source|address|host|endpoint|driver|dsn|database|initial catalog|accountname|user|username|user ?id|uid)\s{0,4}=")
_SETTING_NAME = re.compile(r"(?<![^;])\s{0,4}([A-Za-z][\w .-]{0,60}?)\s{0,4}=\s{0,4}")
_INNER = r"((?:[^;\"'{}\\]|\$\{[^;\"'{}\\]*\})*)"
_ENCLOSED = re.compile(rf"(?:\"{_INNER}\"|'{_INNER}'|\{{{_INNER}\}}|\{{\{{[^;\"'{{}}\\]*\}}\}})(?=\s*(?:;(?!;)|\Z))")
_OPEN = re.compile(r"(?![\"'{\\])((?:[^;]|;;)*)")
_SETTING_IN_SHELL = re.compile(r"(?<=;)(\s{0,4}([A-Za-z][\w .-]{0,60}?)\s{0,4}=\s{0,4})([^\s;\"'`|&<>]+)")
# A word of a command, and its quotation marks.
_SHELL_WORD = re.compile(r"(?:[^\s\"'`;|&<>()\\]|\\.|\"(?:[^\"\\]|\\.)*+\"|'[^']*+')+", re.DOTALL)
_SHELL_QUOTES = re.compile(r"\"((?:[^\"\\]|\\.)*+)\"|'([^']*+)'|\\([\s\"'`;|&<>()$\\])", re.DOTALL)


def _redact_user(match: re.Match[str]) -> str:
    user, password = match.groups()
    if not _own(password) or is_placeholder(password):
        return match[0]
    return f"://{user}:{REDACTED.format(kind='password in a URL', length=len(password))}@"


def _is_secret_setting(name: str) -> bool:
    return is_secret_name(name) and not name.lower().endswith("name")


def _hide_settings(text: str) -> str:
    """The values with secret names in ``Server=db;User Id=sa;Password=…``.

    Where a value with quotation marks or brackets ends depends on the driver.
    Unless there is only one way to read it, everything behind its name is hidden.
    """
    shown, done = [], 0
    for setting in _SETTING_NAME.finditer(text):
        name, start = setting[1], setting.end()
        if start < done or not _is_secret_setting(name):
            continue
        if value := _ENCLOSED.match(text, start) or _OPEN.match(text, start):
            start, end = value.span(value.lastindex or 0)
            hidden = _judged(name, text[start:end])
        else:
            end, hidden = len(text), REDACTED.format(kind="value", length=len(text) - start)
        shown += text[done:start], hidden
        done = end
    return "".join(shown) + text[done:]


def _redact_settings(text: str) -> str:
    """A text that is a list of settings if one of them says where to connect."""
    return _hide_settings(text) if _CONNECTION.search(text) else text


def redact_command(text: str) -> str:
    """A command for a shell. Its words are judged like a list of arguments, each with all that its quotation marks hold together."""
    previous, end = "", 0

    def judge(match: re.Match[str]) -> str:
        nonlocal previous, end
        before, end = previous if text[end : match.start()].isspace() else "", match.end()
        word = previous = _SHELL_QUOTES.sub(lambda m: re.sub(r"\\([\"\\$`])", r"\1", m[1]) if m[1] is not None else m[2] if m[2] is not None else m[3], match[0])
        if word.endswith("$") and text.startswith("(", end):  # $(cat …)
            return match[0]
        named = (flag := _FLAG.fullmatch(before)) and is_secret_name(flag[1])
        if not named and not re.search(r"[=:@\s]", word) or (shown := _redact_arg(word, before)) == word:
            return match[0]
        if word == match[0]:
            return shown
        lead = re.match(r"[\w.-]+=|", shown)[0]  # --password= stays in front of the quotation marks
        lead = lead if match[0].startswith(lead) else ""
        rest = shown[len(lead) :]
        if (quote := re.search(r"[\"']", match[0])) and quote[0] == "'" and "'" not in rest:
            return f"{lead}'{rest}'"
        return lead + '"' + re.sub(r"\"|\\(?=[\"\\$`]|\Z)", r"\\\g<0>", rest) + '"'

    return _redact_text(_SHELL_WORD.sub(judge, text))


def _redact_text(text: str) -> str:
    """One argument, or a command of which the words are judged.

    In prose the name before an ``@`` is often only a name. Here every address,
    option and authorization header is judged by its place, whatever its value looks like.
    """
    if _CONNECTION.search(text):
        text = _SETTING_IN_SHELL.sub(lambda match: match[1] + _judged(match[2], match[3]) if _is_secret_setting(match[2]) else match[0], text)
    text = _USER_INSIDE.sub(_redact_user, text)
    text = _ADDRESS_INSIDE.sub(lambda match: _redact_address(match[0]), redact(text))
    text = _OPTION_INSIDE.sub(lambda match: match[1] + _judged(match["name"], match["value"]) if is_secret_name(match["name"]) else match[0], text)
    return _HEADER_INSIDE.sub(lambda match: match[1] + _judged("authorization", match["value"]), text)


def redact_args(args: Iterable[str]) -> list[str]:
    """Command-line arguments with secrets removed, also those that only the flag or name before them gives away."""
    out: list[str] = []
    previous = ""
    for arg in map(storable, args):
        out.append(_redact_arg(arg, previous))
        previous = arg
    return out


def redact_variable(name: str, value: str) -> str:
    """The value of a variable as it may be shown."""
    return _redact_arg(storable(f"{name}={value}"), "").partition("=")[2]


def _redact_arg(arg: str, previous: str) -> str:
    flag = _FLAG.fullmatch(previous)
    if flag and is_secret_name(flag[1]) and not arg.startswith("-"):
        return _judged(flag[1], arg)
    if _TAKES_COMMAND.fullmatch(previous):  # in "TOKEN=x server" the value ends at the blank
        return redact_command(arg)
    match = _NAMED.match(arg)
    if match is None:
        return _redact_words(arg)
    name, mark, value = match.groups()
    if is_secret_name(name.lstrip("-")):  # anywhere else it is all that follows, blanks included
        if mark == "=" and (first := re.match(r"(\S+)\s", value)) and _REFERENCE.match(first[1]):  # TOKEN=$TOKEN server
            return redact_command(arg)
        return name + mark + _judged(name.lstrip("-"), value)
    if name.startswith("-") and mark == "=" and not value.startswith("-"):  # --env=NAME=value
        return f"{name}={_redact_arg(value, name)}"
    return _redact_words(name + mark + _redact_settings(value))


def _redact_words(text: str) -> str:
    """A text that no shell takes apart. There a quotation mark is a part of an address and does not end it."""
    return _redact_text(_ADDRESS_WORD.sub(lambda word: word[1] + _redact_address(word[2]), _redact_settings(text)))
