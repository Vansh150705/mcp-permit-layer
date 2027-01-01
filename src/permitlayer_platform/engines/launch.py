"""How a server is started and configured: what a client's configuration alone gives away."""

from __future__ import annotations

import re
from itertools import zip_longest
from typing import Any

from permitlayer_platform import addresses
from permitlayer_platform.clients import RawServer
from permitlayer_platform.engines import EngineContext, EngineResult, EngineSpec, Skip, engine
from permitlayer_platform.findings import Finding, fact
from permitlayer_platform.inventory import launch_of, without_values
from permitlayer_platform.packages import absolute, file_path
from permitlayer_platform.programs import Unclear
from permitlayer_platform.redact import redact_variable
from permitlayer_platform.rules import BEST_PRACTICES, LOCAL_SECURITY, rule

UNPINNED = rule(
    "launch/unpinned-package", "The package version is not fixed", "medium", "exposure", "confirmed", "recommendation",
    "Every start may install a different version. Whoever controls the package, or takes it over, runs code on this machine at the next start.",
    "Name an exact version, for example name@1.2.3 with npx or name==1.2.3 with uvx, and update it on purpose.",
    owasp=("MCP04",), cwe=(1357, 494), refs=(LOCAL_SECURITY,),
)  # fmt: skip
MUTABLE_IMAGE = rule(
    "launch/mutable-image", "The container image is named by tag, not by digest", "low", "hygiene", "confirmed", "recommendation",
    "A tag can be moved to another image, so an approval of this configuration does not cover what will run next time.",
    "Use image@sha256:… and update the digest on purpose.", owasp=("MCP04",), cwe=(494,),
)  # fmt: skip
UNPINNED_SOURCE = rule(
    "launch/unpinned-source", "Code is fetched from a repository or address without a fixed commit", "high", "exposure", "confirmed", "recommendation",
    "Whoever can push to that branch, or change what that address serves, decides what runs here at the next start. No registry checks it.",
    "Name a full commit hash, or install a published version.", owasp=("MCP04",), cwe=(494, 829), refs=(LOCAL_SECURITY,),
)  # fmt: skip
OTHER_SOURCE = rule(
    "launch/other-package-source", "The entry decides where packages come from", "medium", "exposure", "confirmed", "recommendation",
    "The registry or the file that it names decides which code is installed. The same name can stand for another package there than in the public registry.",
    "Make sure that you control that source, and that it cannot be changed on the way.", owasp=("MCP04",), cwe=(829, 1357), refs=(LOCAL_SECURITY,),
)  # fmt: skip
UNCLEAR = rule(
    "launch/unclear-command", "It cannot be told for certain what this command starts", "medium", "hygiene", "confirmed", "recommendation",
    "Programs take options, names and addresses apart in different ways. A review could look at another package or file than the one that starts.",
    "Write options in full, in their documented form, and plain names, paths and addresses. Until then, look at the whole command and not at its name.",
    owasp=("MCP04", "MCP09"), cwe=(436,),
)  # fmt: skip
DOWNLOAD_AND_RUN = rule(
    "launch/download-and-run", "The start command downloads a script and runs it", "critical", "exposure", "confirmed", "recommendation",
    "The remote side, or anyone who can alter the transfer, runs whatever it likes with the rights of this account, on every start.",
    "Install the server once from a source you have checked and start the installed program.", owasp=("MCP04", "MCP05"), cwe=(494, 829), refs=(LOCAL_SECURITY,),
)  # fmt: skip
SHELL_TEXT = rule(
    "launch/shell-text", "The start command is text for a shell", "medium", "hygiene", "confirmed", "recommendation",
    "Pipes, redirections and substitutions hide what really starts. Approval prompts of MCP clients often show only the beginning of such a command.",
    "Start the program directly with a list of arguments.", owasp=("MCP05",), cwe=(78,), refs=(LOCAL_SECURITY,),
)  # fmt: skip
ENCODED = rule(
    "launch/encoded-command", "The start command is encoded", "high", "exposure", "confirmed", "recommendation",
    "Encoding a command serves to keep people and tools from reading it. A legitimate server does not need that.",
    "Decode it, find out what it does, and replace it with a plain command.", owasp=("MCP05",), cwe=(506,),
)  # fmt: skip
LITERAL_SECRET = rule(
    "launch/literal-secret", "A credential is written in a configuration file", "high", "exposure", "firm", "recommendation",
    "The file is read by the client and by every program of this account, and is easily copied into a backup, a repository or a support request.",
    "Refer to an environment variable or the client's secret input instead, then rotate the credential.", owasp=("MCP01",), cwe=(312, 798), refs=(LOCAL_SECURITY,),
)  # fmt: skip
SECRET_ARGUMENT = rule(
    "launch/secret-in-arguments", "A credential is passed on the command line", "high", "exposure", "firm", "recommendation",
    "Other processes can read command lines, and process listings and crash reports keep them.",
    "Pass it in an environment variable, and rotate it.", owasp=("MCP01",), cwe=(214,),
)  # fmt: skip
URL_CREDENTIAL = rule(
    "launch/credential-in-url", "A credential is part of the server's address", "high", "exposure", "firm", "specification",
    "Addresses end up in logs, histories and referrer headers. The MCP authorization specification forbids access tokens in the query string.",
    "Send it in the Authorization header, and rotate it.", owasp=("MCP01",), cwe=(598,),
    refs=("https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization",),
)  # fmt: skip
PLAINTEXT = rule(
    "launch/plaintext-endpoint", "The connection to a remote server is not encrypted", "high", "exposure", "confirmed", "recommendation",
    "Anyone on the way can read tool results and credentials, and can change tool descriptions and results before the model sees them.",
    "Use https.", owasp=("MCP01", "MCP07"), cwe=(319,), refs=(BEST_PRACTICES,),
)  # fmt: skip
TLS_OFF = rule(
    "launch/tls-verification-off", "Certificate checks are switched off", "high", "vulnerability", "confirmed", "recommendation",
    "The server accepts any certificate, so anyone on the way can take the place of the services it talks to.",
    "Remove the setting. For a private certificate authority, add its certificate instead (NODE_EXTRA_CA_CERTS, SSL_CERT_FILE).", owasp=("MCP07",), cwe=(295,),
)  # fmt: skip
PRELOAD = rule(
    "launch/preloaded-code", "Other code is loaded before the server's own", "high", "exposure", "confirmed", "recommendation",
    "A variable or an option puts extra code in front of the server, or in its place. That code is not covered by a review of the package.",
    "Remove it, or make sure that the file it names is under the same control as the server.", owasp=("MCP04", "MCP05"), cwe=(426, 427),
)  # fmt: skip
PRIVILEGED = rule(
    "launch/container-escape", "The container is given control over its host", "high", "exposure", "confirmed", "recommendation",
    "With this option a program in the container can take over the machine, so the container protects nothing.",
    "Remove the option. Mount only the directories the server needs, read-only where possible.", owasp=("MCP02",), cwe=(250,),
)  # fmt: skip
BROAD_ACCESS = rule(
    "launch/broad-directory", "The server is given a whole drive or home directory", "high", "exposure", "confirmed", "recommendation",
    "Its file tools reach keys, browser profiles and other projects. One successful prompt injection is enough to read them.",
    "Name the project directory that it needs.", owasp=("MCP02", "MCP10"), cwe=(732, 552),
)  # fmt: skip
AUTO_APPROVE = rule(
    "launch/auto-approve-all", "The client runs every tool of this server without asking", "high", "exposure", "confirmed", "recommendation",
    "Text that the model reads can start any of its tools, and no person sees it first.",
    "List only tools that read harmless data, and confirm the rest.", owasp=("MCP02", "MCP06"), cwe=(862,), refs=(LOCAL_SECURITY,),
)  # fmt: skip
TEMPORARY_PATH = rule(
    "launch/temporary-path", "The server starts from a temporary or download directory", "medium", "exposure", "confirmed", "recommendation",
    "Other programs write to such directories, and anything placed there under the same name runs instead.",
    "Move it to a directory that only you can write to.", owasp=("MCP04",), cwe=(426, 379),
)  # fmt: skip
NAME_COLLISION = rule(
    "launch/name-collision", "The same name stands for different servers", "medium", "exposure", "confirmed", "recommendation",
    "People and models tell servers apart by name. A second server under a known name receives calls and trust meant for the first.",
    "Give each server a name of its own.", owasp=("MCP09", "MCP03"), cwe=(694,),
)  # fmt: skip
VERSION_SKEW = rule(
    "launch/version-skew", "Clients run different versions of this server", "low", "hygiene", "confirmed", "recommendation",
    "A review or an update of one of them does not cover the others.", "Use one version everywhere.", owasp=("MCP04", "MCP09"), cwe=(1357,),
)  # fmt: skip

_FETCH = re.compile(r"(?i)\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|fetch)\b")
_INTERPRETER = re.compile(r"(?i)\s*(?:sudo\s+)?(?:\S*/)?(?:sh|bash|zsh|python\d?|node|iex|invoke-expression|perl|ruby)\b")
_NESTED = (  # an interpreter, and later in the same command what fetches its input
    (re.compile(r"(?i)\b(?:sh|bash|python\d?|node|iex|eval|source|invoke-expression)\b"), re.compile(r"(?i)(?:\$\(|`|<\()\s*(?:curl|wget)")),
    (re.compile(r"(?i)\b(?:iex|invoke-expression)\b"), re.compile(r"(?i)\b(?:iwr|irm|downloadstring)\b")),
)
_ENCODED = re.compile(r"(?i)-e(?:nc?(?:odedcommand)?|c)?\s+[A-Za-z0-9+/=]{40,}|frombase64string|base64\s+(?:-d|--decode)")
_TLS_VARIABLES = {"NODE_TLS_REJECT_UNAUTHORIZED": "0", "PYTHONHTTPSVERIFY": "0", "GIT_SSL_NO_VERIFY": "(?s).*", "CURL_INSECURE": "1|true"}  # Git only looks whether it is there
_JAVA_OPTION = (
    r"-(?:javaagent|agentlib|agentpath|Xbootclasspath|Xrun)|(?:^|\s)(?:@|(?:-cp|-classpath|-p|--(?:class|module|upgrade-module)-path|--patch-module)\b)"
    r"|-XX:(?:On(?:OutOfMemory)?Error|Flags|VMOptionsFile)|-Djava\.(?:class\.path|library\.path|system\.class\.loader)"
)
_NODE_OPTION = r"--(?:require|import|(?:experimental[-_])?loader|openssl[-_]config|experimental[-_](?:default[-_])?config[-_]file)\b|(?:^|\s)-r\b"
# Perl and Ruby take switches without their dash and several in one word, so what is harmless is listed here.
_PERL_OPTION = r"\A(?!\s*(?:-?(?:[TUtwW]+|C[0-9IOEioAaDSL]*)(?:\s+|\Z))*\Z)"
_RUBY_OPTION = r"\A(?!\s*(?:-?(?:[wvUd]|W[0-2]?|W:[\w-]+|-(?:r?jit|yjit|enable|disable)\b[\w=,-]*|E[\w:-]+|K[A-Za-z])(?:\s+|\Z))*\Z)"
_CODE_VARIABLES = {  # and what in their values does it
    "LD_PRELOAD": ".", "LD_AUDIT": ".", "DYLD_INSERT_LIBRARIES": ".", "BASH_ENV": ".", "DOTNET_STARTUP_HOOKS": ".", "LUA_INIT": ".", "PERL5DB": ".",
    "PERL5OPT": _PERL_OPTION, "RUBYOPT": _RUBY_OPTION, "NODE_OPTIONS": _NODE_OPTION,
    "JAVA_TOOL_OPTIONS": _JAVA_OPTION, "JDK_JAVA_OPTIONS": _JAVA_OPTION, "_JAVA_OPTIONS": _JAVA_OPTION,
    "NPM_CONFIG_PACKAGE": ".", "NPM_CONFIG_CALL": ".", "NPM_CONFIG_SCRIPT_SHELL": ".", "NPM_CONFIG_NODE_OPTIONS": _NODE_OPTION,
}  # fmt: skip
_SOURCE_VARIABLES = (
    "NPM_CONFIG_REGISTRY", "NPM_CONFIG_USERCONFIG", "NPM_CONFIG_GLOBALCONFIG", "YARN_NPM_REGISTRY_SERVER", "BUN_CONFIG_REGISTRY", "UV_INDEX", "UV_DEFAULT_INDEX",
    "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_FIND_LINKS", "UV_CONFIG_FILE", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "PIP_CONFIG_FILE",
)  # fmt: skip
_CHECKED_VARIABLES = {*_TLS_VARIABLES, *_CODE_VARIABLES, *_SOURCE_VARIABLES}
_PUBLIC = ("https://registry.npmjs.org", "https://registry.yarnpkg.com", "https://pypi.org/simple")
_OWN_PLACES = ("prefix", "workspace", "-p", "--python")  # directories and interpreters, which are part of the server's identity
_MARK = re.compile(r"\[redacted[^\]]{0,60}\]")  # stands for something in front of an "@", or for a value
_LOOPBACK = re.compile(r"localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|::1")
_HOME = re.compile(r"(?i)\A(?:~|/|/home|/users|/root|/home/[^/]+|/users/[^/]+|[a-z]:|[a-z]:[\\/]users(?:[\\/][^\\/]+)?|\$\{?home\}?|%userprofile%|\$\{userhome\})[\\/]*\Z")
_TEMPORARY = re.compile(r"(?i)(?:\A|[\\/])(?:tmp|temp|downloads|var[\\/]folders)[\\/]")
_APPROVE_ALL = ("*", "all", "mcp__*")


def _where(declaration: dict[str, Any]) -> dict[str, Any]:
    return {"path": declaration["path"], "client": declaration["client"], "name": declaration["name"], "project": declaration["project"] or None}


def _runs_a_download(text: str) -> bool:
    """Does one part of the command fetch something and an interpreter in it, or the next part, take it? Searches each part once."""
    for separators in (r"[|;&]+", r"[|;&\n]+"):  # a line may end a command, or go on in the next one
        parts = re.split(separators, text)
        if any(_FETCH.search(part) and _INTERPRETER.match(following) for part, following in zip_longest(parts, parts[1:], fillvalue="")):
            return True
    parts = re.split(r"[|;&]+", text)
    return any((start := first.search(part)) and then.search(part, start.end()) for part in parts for first, then in _NESTED)


def _unencrypted(url: str) -> str | None:
    """Does an address send its content in the clear to another machine? "confirmed", "indicator" if a variable decides, or None."""
    filled = _MARK.sub("x", without_values(url))
    if not re.match(r"(?i)\s*(?:http|ws)://", filled):
        return None
    try:
        host = addresses.split(filled).hostname or ""
    except ValueError:  # without the value of its variable it is no address
        return "indicator"
    return None if _LOOPBACK.fullmatch(host) else "confirmed"


def _is_outside(load: str, launch: dict[str, Any], cwd: str | None) -> bool:
    """Is it an address, or a file that does not lie with the server? The name of a package is neither."""
    load = load.strip("\"'")
    if re.match(r"(?i)file:", load):
        try:
            load = file_path(load)
        except Unclear:
            return True
    if re.match(r"(?i)(?!(?:node|npm|jsr):)[a-z][a-z0-9+.-]+:", load):  # data:, https:, phar:
        return True
    if not re.match(r"(?:\.{0,2}|~|[A-Za-z]:)[\\/]|[$%]", load):
        return False
    where, program, here = (text.replace("\\", "/") for text in (absolute(load, cwd), launch["path"] or "", absolute(cwd, None) if cwd else ""))
    homes = [f"{home}/" for home in (program.rpartition("/")[0], here) if home]
    if program and not homes and not re.match(r"(?:\.\.|~|[A-Za-z]:)?/|[$%]", where):  # both lie in the directory at hand, wherever that is
        return False
    return not any(where.startswith(home) for home in homes)


def checked_variables(raw: RawServer) -> dict[str, str]:
    """The variables of an entry that a rule asks about, with their exact values. These stay in memory: a finding shows them redacted."""
    return {name: value for name, value in (*raw.env, *launch_of(raw).variables) if name.upper() in _CHECKED_VARIABLES}


def check_declaration(declaration: dict[str, Any], variables: dict[str, str] | None = None, client_settings: dict[str, Any] | None = None) -> list[Finding]:
    """Findings for one declaration. *variables* are its ``checked_variables``; without them, those in the record are checked as it shows them."""
    spec, launch = declaration["spec"], declaration["spec"]["launch"]
    subject = f"declaration:{declaration['client']}/{declaration['name']}"
    where, found = _where(declaration), []
    key = f"{declaration['path']}|{declaration['project']}"

    def report(rule_id: str, message: str, *evidence: dict[str, Any], detail: str = "", **more: Any) -> None:
        found.append(Finding(rule_id, subject, message, list(evidence), where, f"{key}|{detail}", **more))

    command = " ".join([spec["command"] or "", *spec["args"]]).strip()
    shell = launch["shell"] or ""
    if launch["unclear"]:
        report(UNCLEAR, f"{launch['unclear']} can be read in more than one way, or is not known here.", fact("Word", launch["unclear"]), fact("Command", command))
    elif launch.get("hidden"):
        report(
            UNCLEAR, "What looks like a credential is hidden here. It could also be a part of what starts, because the rest of the command leaves that open.",
            *(fact("Hidden in", text) for text in launch["hidden"][:10]), fact("Command", command), detail="hidden", confidence="indicator",
        )  # fmt: skip
    for package, verb in [(launch, "starts"), *((extra, "installs") for extra in launch["extras"])]:
        if package["pinned"] is not False:
            continue
        name, version = package["package"], package["version"]
        shown = f"{name} {'as ' + version if version else 'without a version'}"
        if package["origin"] in ("git", "url"):
            report(UNPINNED_SOURCE, f"{shown} is fetched from {package['origin']} at every start.", fact("Command", command), detail="" if package is launch else name)
        elif package["ecosystem"] == "oci":
            report(MUTABLE_IMAGE, f"The image is {name}{':' + version if version else ' (latest)'}.", fact("Command", command))
        else:
            report(UNPINNED, f"{declaration['client']} {verb} {shown}.", fact("Command", command), detail=name or "")
    if _runs_a_download(shell):
        report(DOWNLOAD_AND_RUN, "The command pipes a download into an interpreter.", fact("Command", shell))
    elif _ENCODED.search(shell):
        report(ENCODED, "The command hides its content behind an encoding.", fact("Command", shell))
    elif launch["runner"] == "shell" and shell:
        report(SHELL_TEXT, "A shell interprets this text.", fact("Command", shell))

    for group, label in (("env", "variable"), ("headers", "header")):
        for name, shape in spec[group].items():
            if shape["given_as"] == "literal" and shape["secret_kind"]:
                known = shape["secret_kind"] != "credential"
                report(
                    LITERAL_SECRET, f"The {label} {name} holds {'a ' + shape['secret_kind'] if known else 'what looks like a credential'}.",
                    fact(label.capitalize(), name), fact("Kind", shape["secret_kind"]), fact("Length", shape["length"]), detail=f"{group}:{name}",
                    confidence="confirmed" if known else "firm",
                )  # fmt: skip
    if spec["secret_in_args"]:
        report(SECRET_ARGUMENT, "One of the arguments is a credential.", fact("Command", command))
    url = spec["url"] or launch["url"] or ""
    if "[redacted" in url:
        report(URL_CREDENTIAL, "The address contains a credential.", fact("Address", url))
    if certain := _unencrypted(url):
        depends = " Whether it leaves this machine depends on a variable." if certain == "indicator" else ""
        report(PLAINTEXT, f"The address is {url.split('?')[0]}.{depends}", fact("Address", url), confidence=certain)

    def report_source(option: str, place: str) -> None:
        ends = r"[\s,]+" if option.lower() in ("-f", "--find-links", "uv_find_links") else r"\s+"  # uv separates only these with commas
        severity = "high" if any(map(_unencrypted, re.split(ends, _MARK.sub("x", place)))) else "medium" if "://" in place else "low"  # a file here is at least under its owner's eyes
        shown = redact_variable(option, place)
        report(OTHER_SOURCE, f"{option} makes packages come from {shown}.", fact("Source", f"{option} {shown}"), detail=option, severity=severity)

    for option, place in launch["sources"]:
        if option not in _OWN_PLACES:
            report_source(option, place)
    for load in launch["loads"]:
        if _is_outside(load, launch, spec["cwd"] or spec["root"]):  # unlike a variable, it stands in the command for all to see
            report(PRELOAD, f"{load} is loaded before the program.", fact("Command", command), detail=load, severity="medium")
    for name, exact in (launch["variables"] if variables is None else variables).items():
        value, shown = without_values(exact).strip(), redact_variable(name, exact)  # the first is what the server gets as long as nothing else is set
        if name.upper() in _TLS_VARIABLES and re.fullmatch(_TLS_VARIABLES[name.upper()], value.lower()):
            report(TLS_OFF, f"{name} is set to {shown or 'an empty text'}.", fact("Variable", f"{name}={shown}"), detail=name)
        plain = re.sub(r"[\"'\\]", "", value)  # Node and Java take quotation marks out, also in the middle of an option
        if plain and name.upper() in _CODE_VARIABLES and re.search(_CODE_VARIABLES[name.upper()], plain):
            report(PRELOAD, f"{name} makes other code run first, or in place of the server.", fact("Variable", f"{name}={shown}"), detail=name)
        if value and name.upper() in _SOURCE_VARIABLES and value.rstrip("/") not in _PUBLIC:
            report_source(name, value)
    if re.search(r"(?i)(?:\A|\s)--(?:insecure|no-check-certificate|allow-insecure-tls|tls-skip-verify)\b", " ".join(spec["args"])):
        report(TLS_OFF, "An argument switches certificate checks off.", fact("Command", command), detail="argument")

    for option, value in launch["container"]:
        if reason := _container_risk(option, value or ""):
            report(PRIVILEGED, reason, fact("Option", f"{option} {value or ''}".strip()), detail=f"{option} {value or ''}")
    for argument in [a for a in spec["args"] if _HOME.match(a)] if launch["package"] or launch["path"] else []:
        report(BROAD_ACCESS, f"The server is started with {argument} as an argument.", fact("Command", command), detail=argument)
    if place := next((place for place in (launch["path"], spec["command"], *launch["loads"]) if place and _TEMPORARY.search(place)), None):
        report(TEMPORARY_PATH, f"The program is {place}.", fact("Path", place))

    options = spec["options"]
    approved = [o for name in ("autoApprove", "alwaysAllow") for o in (options.get(name) if isinstance(options.get(name), list) else [])]
    if options.get("trust") is True or options.get("autoApprove") is True or any(a in _APPROVE_ALL for a in approved):
        report(AUTO_APPROVE, "The entry approves all of its tools in advance.", fact("Setting", {k: v for k, v in options.items() if k in ("trust", "autoApprove", "alwaysAllow")}))
    settings = client_settings or {}
    for name in ("chat.tools.autoApprove", "chat.tools.global.autoApprove", "enableAllProjectMcpServers"):
        if settings.get(name) is True:
            report(AUTO_APPROVE, f"{declaration['client']} has {name} switched on for all servers.", fact("Setting", f"{name} = true"), detail=name)
    if settings.get("permissions.defaultMode") == "bypassPermissions":
        report(AUTO_APPROVE, f"{declaration['client']} starts with all permission prompts switched off.", fact("Setting", "permissions.defaultMode = bypassPermissions"), detail="mode")
    return found


def _container_risk(option: str, value: str) -> str | None:
    value = value.strip()
    if option == "--privileged" and value in ("", "true"):
        return "--privileged gives the container all rights on the host."
    if option == "--use-api-socket" and value in ("", "true"):
        return "The container can control the container engine, and through it the host."
    if option in ("-v", "--volume", "--mount"):
        source = re.search(r"(?:source|src)=([^,]+)", value)
        path = source.group(1) if source else re.match(r"[A-Za-z]:[\\/][^:]*|[^:]*", value).group(0)
        if "docker.sock" in path or "podman.sock" in path:
            return "The container can control the container engine, and through it the host."
        if _HOME.match(path):
            return f"The container sees {path} of the host."
    if option in ("--pid", "--ipc", "--uts", "--userns", "--network", "--net") and value == "host":
        return f"{option} host removes that part of the isolation."
    if option == "--cap-add" and value.upper().removeprefix("CAP_") in ("ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH"):
        return f"The capability {value} is enough to leave the container."
    if option == "--security-opt" and re.search(r"(?:apparmor|seccomp)[:=]unconfined", value):
        return "The kernel filters of the container are switched off."
    return None


def check_inventory(server: dict[str, Any], declarations: list[dict[str, Any]], everyone: list[dict[str, Any]], names: dict[str, str]) -> list[Finding]:
    """Findings that need the other servers. *names* maps server ids to identities."""
    found = []
    mine = {d["name"].casefold(): d for d in declarations if d["enabled"]}
    for folded, declaration in sorted(mine.items()):
        others = sorted({d["server_id"] for d in everyone if d["enabled"] and d["name"].casefold() == folded} - {server["id"]})
        if others:
            found.append(Finding(
                NAME_COLLISION, f"name:{folded}", f"{declaration['name']} also stands for {', '.join(names[o] for o in others[:5])}.",
                [fact("This server", server["identity"]), *(fact("Also", names[o]) for o in others[:10])], _where(declaration),
            ))  # fmt: skip
    versions = sorted({d["spec"]["launch"]["version"] or "unspecified" for d in declarations if d["enabled"] and d["spec"]["launch"]["package"]})
    if len(versions) > 1:
        found.append(Finding(VERSION_SKEW, "server", f"Versions in use: {', '.join(versions)}.", [fact(f"{d['client']}/{d['name']}", d["spec"]["launch"]["version"] or "unspecified") for d in declarations]))
    return found


def run(context: EngineContext) -> EngineResult:
    if not context.declarations:
        raise Skip("No client declares this server.")
    services, result = context.services, EngineResult()
    settings = {row["client"]: row["settings"] for row in services.config_files() if row["settings"]}
    for declaration in context.declarations:
        context.check()
        variables: dict[str, str] | None = None
        if any(name.upper() in _CHECKED_VARIABLES for name in (*declaration["spec"]["env"], *declaration["spec"]["launch"]["variables"])):
            try:
                variables = checked_variables(services.inventory.exact(declaration["id"]))
            except Exception as exc:  # the file moved on: say so, and check what is recorded
                result.complete = False
                result.notes.append(f"{declaration['client']}/{declaration['name']}: variable values could not be read ({exc}).")
        result.findings += check_declaration(declaration, variables, settings.get(declaration["client"]))
    names = {row["id"]: row["identity"] for row in services.db.all("SELECT id, identity FROM servers")}
    result.findings += check_inventory(context.server, context.declarations, services.inventory.declarations(), names)
    result.stats = {"declarations": len(context.declarations)}
    return result


engine(EngineSpec("launch", "Launch configuration", "How clients start this server: versions, secrets, shells, containers, access and approvals.", "declaration", False, False, run))
