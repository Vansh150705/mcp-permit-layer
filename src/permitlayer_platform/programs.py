"""How programs read their own arguments.

``npx --tag a b`` starts b, and ``npx --yes a b`` starts a. What a command line
starts cannot be told without knowing which options take the next word. The
lists here come from the help, the documentation and the sources of the
programs. A word that they do not explain is ``Unclear``, and nothing behind it
is guessed.

Options that make a program run something else than its arguments say are left
out on purpose: a start-up file, another shell, another root directory. So a
command that has one of them is unclear as well. Options that decide where code
comes from are listed, and ``commands`` takes notice of them.
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, replace
from typing import Callable, Iterable


class Unclear(ValueError):
    """A word of a command line that cannot be interpreted with certainty."""

    def __init__(self, word: str) -> None:
        super().__init__(word)
        self.word = word


def _names(text: str) -> frozenset[str]:
    return frozenset(text.split())


@dataclass(frozen=True)
class Grammar:
    """The options of a program, by what they do with the word behind them."""

    flags: frozenset[str] = frozenset()  # stand alone
    values: frozenset[str] = frozenset()  # take the next word, or what follows "="
    maybe: frozenset[str] = frozenset()  # stand alone, or take what follows "="
    last: frozenset[str] = frozenset()  # what follows this option belongs to the program that it starts
    prefixes: tuple[str, ...] = ()  # options that go on in the same word: "-Xmx1g"
    letters: bool = True  # several may share one dash: "-itv /a:/b", "-p8080:80"; if not, "-tags=x" is as good as "--tags=x"
    next_word: bool = False  # the value of a letter is always the next word: for bash, "-oc x" is "-o x -c"
    spelling: Callable[[str], str] = str  # from an option as it is written to its name here, for a program that takes several spellings

    def read(self, args: Iterable[str]) -> tuple[list[tuple[str, str]], list[str]]:
        """The options in front as (name, value), and the words behind them. Raises ``Unclear``."""
        words = list(args)
        options: list[tuple[str, str]] = []
        at = 0
        while at < len(words) and words[at].startswith("-") and words[at] != "-":
            word = self.spelling(words[at])
            at += 1
            if word == "--":
                break
            name, equals, value = word.partition("=")
            long = equals and (name.startswith("--") or not self.letters)
            if word in self.flags or word in self.maybe or self.prefixes and word.startswith(self.prefixes):
                options.append((word, ""))
            elif word in self.values:
                if at == len(words):
                    raise Unclear(words[at - 1])
                options.append((word, words[at]))
                at += 1
            elif long and (name in self.values or name in self.maybe):
                options.append((name, value))
            else:
                at = self._letters(words, at, options)
            if options[-1][0] in self.last:
                break
        return options, words[at:]

    def _letters(self, words: list[str], at: int, options: list[tuple[str, str]]) -> int:
        """Reads the word in front of *at* as letters behind one dash. Returns where to go on."""
        word = words[at - 1]
        if not self.letters or word.startswith("--"):
            raise Unclear(word)
        for place, letter in enumerate(word[1:], 2):
            name = f"-{letter}"
            if name in self.values:
                if place == len(word) and at < len(words):
                    options.append((name, words[at]))
                    return at + 1
                if place == len(word) or self.next_word:
                    raise Unclear(word)
                options.append((name, word[place:].removeprefix("=")))
                return at
            if name in self.maybe and word.startswith("=", place):
                options.append((name, word[place + 1 :]))
                return at
            if name not in self.flags and name not in self.maybe:
                raise Unclear(word)
            options.append((name, ""))
        return at


# -- npm ---------------------------------------------------------------------------------------

# From the definitions that npm 10 comes with. Left out, because they make npm run something else or nothing at all: script-shell, shell, node-options, git,
# browser, editor, viewer, init-module, workspaces, usage, version, versions.
NPM_SWITCHES = _names("""
    all allow-same-version audit bin-links commit-hooks description dev diff-ignore-all-space diff-name-only diff-no-prefix diff-text dry-run engine-strict
    expect-results force foreground-scripts format-package-lock fund git-tag-version global global-style if-present ignore-scripts include-staged
    include-workspace-root install-links json legacy-bundling legacy-peer-deps link long offline omit-lockfile-registry-resolved optional package-lock
    package-lock-only parseable prefer-dedupe prefer-offline prefer-online production progress provenance read-only rebuild-bundle save save-bundle save-dev
    save-exact save-optional save-peer save-prod shrinkwrap sign-git-commit sign-git-tag strict-peer-deps strict-ssl timing unicode update-notifier yes
""")
NPM_VALUES = _names("""
    _auth access also audit-level auth-type before ca cache cache-max cache-min cafile call cert cidr cpu depth diff diff-dst-prefix diff-src-prefix diff-unified
    expect-result-count fetch-retries fetch-retry-factor fetch-retry-maxtimeout fetch-retry-mintimeout fetch-timeout globalconfig heading https-proxy include
    install-strategy key libc local-address location lockfile-version loglevel logs-dir logs-max maxsockets message noproxy omit only os otp package
    pack-destination prefix preid provenance-file proxy registry replace-registry-host save-prefix sbom-format sbom-type scope searchexclude searchlimit searchopts
    searchstaleness tag tag-version-prefix umask user-agent userconfig which workspace
""")
NPM_SHORT = {
    "enjoy-by": "before", "d": "loglevel=info", "dd": "loglevel=verbose", "ddd": "loglevel=silly", "quiet": "loglevel=warn", "q": "loglevel=warn", "s": "loglevel=silent",
    "silent": "loglevel=silent", "verbose": "loglevel=verbose", "desc": "description", "local": "no-global", "no": "no-yes", "porcelain": "parseable", "readonly": "read-only",
    "reg": "registry", "iwr": "include-workspace-root", "a": "all", "c": "call", "f": "force", "g": "global", "L": "location", "l": "long", "m": "message", "p": "parseable",
    "C": "prefix", "S": "save", "B": "save-bundle", "D": "save-dev", "E": "save-exact", "O": "save-optional", "P": "save-prod", "w": "workspace", "y": "yes",
}  # fmt: skip
_TRUTH = ("true", "false", "null")


def _is_switch(name: str) -> bool:
    return name in NPM_SWITCHES or name.removeprefix("no-") in NPM_SWITCHES


def read_npm(args: Iterable[str], *, npx: bool) -> tuple[list[tuple[str, str]], list[str]]:
    """The options by their full names, and the other words, as npm tells them apart. Raises ``Unclear``.

    npm reads options wherever they stand, up to "--". npx first puts that mark
    in front of the word that it takes for the program. It takes the word behind
    a switch such as --no-audit for its value and goes on, while npm, which
    reads the line next, counts that word among the others.
    """
    words = deque(args)
    options: list[tuple[str, str]] = []
    others: list[str] = []
    while words:
        word = words.popleft()
        if word == "--":
            return options, [*others, *words]
        if not word.startswith("-"):
            others.append(word)
            if npx:
                return options, [*others, *words]
            continue
        name, equals, value = word.lstrip("-").partition("=")
        full = {"p": "package", "no-install": "yes=false"}.get(name) if npx else None
        if npx and equals and not full and name in NPM_SHORT and (_is_switch(NPM_SHORT[name]) or value[:1] in ("", "-")):
            raise Unclear(word)  # npx makes two words of "-y=false", and runs the package "false"
        full = full or NPM_SHORT.get(name, name)
        if "=" in full:
            if equals:
                raise Unclear(word)
            name, equals, value = full.partition("=")
        else:
            name = full
        following = words[0] if words else ""
        if _is_switch(name):
            if value not in _TRUTH[:2] if equals else following in _TRUTH:
                raise Unclear(word)
            if equals and name.startswith("no-"):
                raise Unclear(word)
            if npx and name not in NPM_SWITCHES and words and not following.startswith("-"):
                others.append(words.popleft())
        elif name in NPM_VALUES:
            if not equals:
                if not following or following.startswith("-"):
                    raise Unclear(word)
                value = words.popleft()
        elif equals and re.fullmatch(r"@[\w.~-]+:registry", name):
            name = "registry"
        else:
            raise Unclear(word)
        options.append((name, value))
    return options, others


PNPM = Grammar(
    flags=_names("-s --silent --offline --prefer-offline --ignore-scripts"),
    values=_names("--package --allow-build --reporter --registry -C --dir --loglevel --cpu --os --libc --store-dir --cache-dir"),
)
YARN_DLX = Grammar(flags=_names("-q --quiet"), values=_names("-p --package"))
BUNX = Grammar(flags=_names("-b --bun --no-install --verbose --silent -y --yes"), values=_names("-p --package"))


# -- Python ------------------------------------------------------------------------------------

_UV_FLAGS = _names("""
    -n --no-cache --no-cache-dir --managed-python --no-managed-python --allow-python-downloads --no-python-downloads -q --quiet -v --verbose --system-certs
    --no-system-certs --native-tls --no-native-tls --offline --no-offline --no-progress --no-config --preview --no-preview --no-color
""")
_UV_VALUES = _names("--cache-dir --color --allow-insecure-host --trusted-host --directory --project --config-file --python-preference --python-fetch --preview-features")
_UV_INSTALL_FLAGS = _names("""
    --isolated --no-env-file --no-index -U --upgrade --no-upgrade --no-sources --reinstall --force-reinstall --no-reinstall --compile-bytecode --no-compile-bytecode
    --no-build-isolation --build-isolation --no-build --build --no-binary --binary --refresh --no-refresh --pre --show-resolution
""")
_UV_INSTALL_VALUES = _names("""
    -w --with --with-editable --with-requirements --env-file --python-platform --index --default-index -i --index-url --extra-index-url -f --find-links
    --index-strategy --keyring-provider -P --upgrade-package --upgrade-group --resolution --prerelease --fork-strategy --exclude-newer --exclude-newer-package
    --no-sources-package --reinstall-package --link-mode -C --config-setting --config-settings --config-settings-package --no-build-isolation-package
    --no-build-package --no-binary-package --refresh-package -p --python
""")
UV = Grammar(flags=_UV_FLAGS, values=_UV_VALUES)
UVX = Grammar(
    flags=_UV_FLAGS | _UV_INSTALL_FLAGS | {"--lfs"},
    values=_UV_VALUES | _UV_INSTALL_VALUES | _names("--from --torch-backend -c --constraints --constraint -b --build-constraints --build-constraint --overrides --override"),
)
UV_RUN = Grammar(
    flags=_UV_FLAGS | _UV_INSTALL_FLAGS | _names("""
        -m --module -s --script --gui-script --all-extras --no-dev --dev --no-default-groups --all-groups --only-dev --no-editable --editable --inexact --exact
        --active --no-active --no-sync --locked --frozen --all-packages --no-project
    """),
    values=_UV_VALUES | _UV_INSTALL_VALUES | _names("--extra --no-extra --group --no-group --only-group --package --max-recursion-depth"),
)  # fmt: skip
PIPX_RUN = Grammar(
    flags=_names("-q --quiet -v --verbose --no-cache --no-path-check --path --fetch-missing-python --system-site-packages -e --editable"),
    values=_names("--with --spec --python --fetch-python -i --index-url --pip-args --backend"),
)
PYTHON = Grammar(
    flags=_names("-b -B -d -E -i -I -O -P -q -R -s -S -u -v -x"), values=_names("-c -m -W -X --check-hash-based-pycs"), last=_names("-c -m"),
)  # fmt: skip
MCP_RUN = Grammar(values=_names("-t --transport"))
FASTMCP_RUN = Grammar(
    flags=_names("--no-banner --reload --no-reload --stateless --skip-env --skip-source"),
    values=_names("-t --transport --host -p --port --path -l --log-level --python --with --with-requirements --project --reload-dir"),
)


# -- other languages -----------------------------------------------------------------------------

# From ``node --help`` of Node 22, and those of V8 that people use. Left out, because they make Node run something else: snapshot-blob, entry-url, test,
# experimental-config-file, experimental-sea-config.
NODE = Grammar(
    flags=_names("""
        --abort-on-uncaught-exception --allow-addons --allow-child-process --allow-wasi --allow-worker --cpu-prof --disable-sigusr1 --disable-wasm-trap-handler
        --disallow-code-generation-from-strings --enable-etw-stack-walking --enable-fips --enable-source-maps --experimental-addon-modules
        --experimental-async-context-frame --experimental-eventsource --experimental-import-meta-resolve --experimental-inspector-network-resource
        --experimental-network-inspection --experimental-print-required-tla --experimental-test-coverage --experimental-test-module-mocks --experimental-transform-types
        --experimental-vm-modules --experimental-webstorage --experimental-worker-inspection --expose-gc --force-context-aware --force-fips
        --force-node-api-uncaught-exceptions-policy --frozen-intrinsics --heap-prof --huge-max-old-generation-size --insecure-http-parser
        --interpreted-frames-native-stack --jitless --no-addons --no-deprecation --no-experimental-detect-module --no-experimental-fetch
        --no-experimental-global-customevent --no-experimental-global-navigator --no-experimental-global-webcrypto --no-experimental-repl-await
        --no-experimental-require-module --no-experimental-sqlite --no-experimental-strip-types --experimental-strip-types --no-experimental-websocket
        --no-extra-info-on-fatal-exception --no-force-async-hooks-checks --no-global-search-paths --enable-network-family-autoselection
        --no-network-family-autoselection --no-warnings --node-memory-debug --openssl-legacy-provider --openssl-shared-config --pending-deprecation
        --experimental-permission --permission --preserve-symlinks --preserve-symlinks-main --prof --report-compact --report-exclude-env --report-exclude-network
        --report-on-fatalerror --report-on-signal --report-uncaught-exception --throw-deprecation --tls-max-v1.2 --tls-max-v1.3 --tls-min-v1.0 --tls-min-v1.1
        --tls-min-v1.2 --tls-min-v1.3 --trace-atomics-wait --trace-deprecation --trace-env --trace-env-js-stack --trace-env-native-stack --trace-exit --trace-promises
        --trace-sigint --trace-sync-io --trace-tls --trace-uncaught --trace-warnings --track-heap-objects --use-bundled-ca --use-env-proxy --use-openssl-ca
        --use-system-ca --watch --watch-preserve-output --zero-fill-buffers
    """),
    values=_names("""
        --allow-fs-read --allow-fs-write -C --conditions --cpu-prof-dir --cpu-prof-interval --cpu-prof-name --diagnostic-dir --disable-proto --disable-warning
        --dns-result-order --env-file --env-file-if-exists -e --eval -p --print -pe --run --experimental-default-type --loader --experimental-loader --heap-prof-dir
        --heap-prof-interval --heap-prof-name --heapsnapshot-near-heap-limit --heapsnapshot-signal --icu-data-dir --import --input-type --inspect-publish-uid
        --localstorage-file --max-http-header-size --max-old-space-size-percentage --network-family-autoselection-attempt-timeout --openssl-config --redirect-warnings
        --report-directory --report-dir --report-filename --report-signal -r --require --secure-heap --secure-heap-min --title --tls-cipher-list --tls-keylog
        --trace-event-categories --trace-event-file-pattern --trace-require-module --unhandled-rejections --use-largepages --v8-pool-size --watch-kill-signal --watch-path
    """),
    maybe=_names("--inspect --inspect-brk --inspect-port --inspect-wait --debug-port"),
    prefixes=(
        "--harmony", "--max-old-space-size=", "--initial-old-space-size=", "--max-semi-space-size=", "--min-semi-space-size=", "--max-heap-size=", "--initial-heap-size=",
        "--stack-size=", "--stack-trace-limit=", "--gc-interval=",
    ),
    letters=False, spelling=lambda word: re.sub(r"\A--[^=]+", lambda name: name[0].replace("_", "-"), word),
)  # fmt: skip
TSX = replace(NODE, flags=NODE.flags | {"--no-cache"}, values=NODE.values | _names("--tsconfig --include --exclude --ignore"))
TS_NODE = Grammar(
    flags=_names("""
        -s --script-mode --scriptMode --cwd-mode --cwdMode --esm --files --swc -T --transpile-only --transpileOnly --type-check --typeCheck -H --compiler-host --compilerHost
        --pretty --skip-project --skipProject --skip-ignore --skipIgnore --prefer-ts-exts --preferTsExts --log-error --logError --emit --scope
    """),
    values=_names("""
        -e --eval -p --print -r --require --cwd --dir -C --compiler -O --compiler-options --compilerOptions -P --project -D --ignore-diagnostics --ignoreDiagnostics
        -I --ignore --transpiler --scope-dir --scopeDir --experimental-specifier-resolution --experimentalSpecifierResolution
    """),
    next_word=True,
)
BUN = Grammar(
    flags=_names("""
        --silent --if-present -b --bun --smol --expose-gc --no-deprecation --throw-deprecation --zero-fill-buffers --no-addons --watch --hot --no-clear-screen
        --no-install -i --prefer-offline --prefer-latest --preserve-symlinks --preserve-symlinks-main --no-macros --use-system-ca --use-openssl-ca --use-bundled-ca
    """),
    values=_names("""
        -e --eval -p --print --elide-lines --title --unhandled-rejections --console-depth -r --preload --require --import --install --conditions --main-fields
        --extension-order --tsconfig-override -d --define --drop -l --loader --port --fetch-preconnect --max-http-header-size --dns-result-order --env-file --cwd
        -c --config
    """),
    maybe=_names("--inspect --inspect-wait --inspect-brk"),
)
DENO_RUN = Grammar(
    flags=_names("-A --allow-all --no-prompt -q --quiet --cached-only --no-remote --no-npm --no-lock --no-config --no-code-cache --no-clear-screen --unstable"),
    values=_names("-c --config --import-map --cert --location --ext --seed --preload --conditions -L --log-level"),
    maybe=_names("""
        -R --allow-read -W --allow-write -N --allow-net -E --allow-env --allow-run -S --allow-sys --allow-ffi -I --allow-import --allow-scripts --deny-read --deny-write
        --deny-net --deny-env --deny-run --deny-sys --deny-ffi --deny-import -r --reload --check --no-check --env-file --inspect --inspect-brk --inspect-wait --watch
        --watch-exclude --watch-hmr --lock --frozen --node-modules-dir --vendor --v8-flags --coverage --unsafely-ignore-certificate-errors
    """),
    prefixes=("--unstable-",),
)
JAVA = Grammar(
    flags=_names("-jar -server -client -showversion --show-version --enable-preview"),
    values=_names("-cp -classpath --class-path -p --module-path --add-modules --add-opens --add-exports --add-reads --limit-modules -m --module"),
    last=_names("-m --module"), letters=False,
    prefixes=("-X", "-D", "-ea", "-da", "-esa", "-dsa", "-enableassertions", "-disableassertions", "-agentlib:", "-agentpath:", "-javaagent:", "-verbose"),
)  # fmt: skip
RUBY = Grammar(
    flags=_names("-a -d -l -n -p -s -v -w -W0 -W1 -W2 --debug --verbose --jit --yjit --rjit"),
    values=_names("-e -I -r -C -E --encoding --external-encoding --internal-encoding --enable --disable"),
)
PHP = Grammar(flags=_names("-n -q -e -C -H"), values=_names("-d -f -t -r -B -R -F -E -S"))
GO_RUN = Grammar(
    flags=_names("-a -n -race -msan -asan -cover -v -work -x -trimpath -modcacherw -linkshared -json"),
    values=_names("-C -p -covermode -coverpkg -asmflags -buildmode -buildvcs -compiler -gccgoflags -gcflags -installsuffix -ldflags -mod -pgo -pkgdir -tags"),
    letters=False, spelling=lambda word: re.sub(r"\A--", "-", word),
)  # fmt: skip
CARGO_RUN = Grammar(
    flags=_names("-r --release --all-features --no-default-features --locked --offline --frozen -q --quiet -v --verbose --ignore-rust-version --keep-going"),
    values=_names("--manifest-path --bin -p --package --example -F --features --target --target-dir --profile -j --jobs --color --message-format"),
)
DOTNET = Grammar(
    flags=_names("-d --diagnostics"), values=_names("--additionalprobingpath --additional-deps --depsfile --fx-version --roll-forward --runtimeconfig"), letters=False,
)  # fmt: skip
DOTNET_RUN = Grammar(
    flags=_names("--no-build --no-restore --no-launch-profile --no-dependencies --interactive --no-cache --self-contained --sc --no-self-contained --force"),
    values=_names("""
        --project --file -c --configuration -f --framework -r --runtime -v --verbosity -lp --launch-profile -a --arch --os -e --environment --artifacts-path --tl
    """),
    letters=False,
)


# -- containers ------------------------------------------------------------------------------------

_SWITCHES = _names("""
    -d --detach --init -i --interactive --no-healthcheck --oom-kill-disable --privileged -P --publish-all -q --quiet --read-only --rm --sig-proxy -t --tty
    --disable-content-trust
""")
DOCKER_RUN = Grammar(
    maybe=_SWITCHES | {"--use-api-socket"},
    values=_names("""
        --add-host --annotation -a --attach --blkio-weight --blkio-weight-device --cap-add --cap-drop --cgroup-parent --cgroupns --cidfile --cpu-count --cpu-percent
        --cpu-period --cpu-quota --cpu-rt-period --cpu-rt-runtime -c --cpu-shares --cpus --cpuset-cpus --cpuset-mems --detach-keys --device --device-cgroup-rule
        --device-read-bps --device-read-iops --device-write-bps --device-write-iops --dns --dns-opt --dns-option --dns-search --domainname --entrypoint -e --env
        --env-file --expose --gpus --group-add --health-cmd --health-interval --health-retries --health-start-interval --health-start-period --health-timeout -h
        --hostname --io-maxbandwidth --io-maxiops --ip --ip6 --ipc --isolation -l --label --label-file --link --link-local-ip --log-driver --log-opt --mac-address
        -m --memory --memory-reservation --memory-swap --memory-swappiness --mount --name --net --net-alias --network --network-alias --oom-score-adj --pid
        --pids-limit --platform -p --publish --pull --restart --runtime --security-opt --shm-size --stop-signal --stop-timeout --storage-opt --sysctl --tmpfs
        --ulimit --umask -u --user --userns --uts -v --volume --volume-driver --volumes-from -w --workdir
    """),
)
# The options that decide what a container can reach. No other option of a container is recorded.
CONTAINER_RIGHTS = _names("--privileged --use-api-socket -v --volume --mount --pid --ipc --uts --userns --network --net --cap-add --security-opt")
PODMAN_RUN = Grammar(
    maybe=_SWITCHES | _names("--env-host --http-proxy --no-hostname --no-hosts --passwd --read-only-tmpfs --replace --rmi --tls-verify --unsetenv-all"),
    values=DOCKER_RUN.values | _names("""
        --arch --authfile --cert-dir --cgroup-conf --cgroups --chrootdirs --conmon-pidfile --creds --decryption-key --env-merge --gidmap --group-entry
        --health-log-destination --health-max-log-count --health-max-log-size --health-on-failure --health-startup-cmd --health-startup-interval
        --health-startup-retries --health-startup-success --health-startup-timeout --hosts-file --hostuser --image-volume --os --passwd-entry --personality
        --pidfile --pod --pod-id-file --preserve-fd --preserve-fds --rdt-class --requires --retry --retry-delay --sdnotify --seccomp-policy --secret
        --shm-size-systemd --subgidname --subuidname --systemd --timeout --tz --uidmap --unsetenv --variant
    """),
)  # fmt: skip


# -- shells, and programs that start another one -------------------------------------------------------

SHELL = Grammar(
    flags=_names("""
        -a -b -c -e -f -h -i -k -l -m -n -p -r -s -t -u -v -x -B -C -E -H -P -T -D --login --noprofile --norc --posix --restricted --verbose --noediting --pretty-print
    """),
    values=_names("-o -O"), next_word=True,
)  # fmt: skip
FISH = Grammar(flags=_names("-i --interactive -l --login -N --no-config -P --private"), values=_names("-c --command"))
CMD_SWITCHES = _names("/d /s /q /a /u /e:on /e:off /f:on /f:off /v:on /v:off")
POWERSHELL = Grammar(
    flags=_names("-noprofile -nop -noninteractive -noni -nologo -nol -noexit -noe -sta -mta -login -l"),
    values=_names("""
        -executionpolicy -ep -ex -exec -windowstyle -w -win -version -v -inputformat -in -if -outputformat -o -of -out -workingdirectory -wd
        -command -c -file -f -encodedcommand -enc -ec -e
    """),
    last=_names("-command -c -file -f -encodedcommand -enc -ec -e"), letters=False, spelling=str.lower,
)  # fmt: skip
WRAPPERS = {
    "env": Grammar(
        flags=_names("-i --ignore-environment -0 --null -v --debug --list-signal-handling"), values=_names("-u --unset -C --chdir -S --split-string"),
        maybe=_names("--block-signal --default-signal --ignore-signal"), last=_names("-S --split-string"),
    ),
    "sudo": Grammar(
        flags=_names("""
            -A --askpass -b --background -B --bell -E -H --set-home -k --reset-timestamp -n --non-interactive -N --no-update -P --preserve-groups -S --stdin -s --shell
        """),
        values=_names("-C --close-from -D --chdir -g --group -p --prompt -r --role -t --type -T --command-timeout -u --user"), maybe=_names("--preserve-env"),
    ),
    "nice": Grammar(flags=_names("-0 -1 -2 -3 -4 -5 -6 -7 -8 -9"), values=_names("-n --adjustment")),
    "time": Grammar(flags=_names("-p --portability -v --verbose -a --append -q --quiet"), values=_names("-f --format -o --output")),
    "command": Grammar(flags=_names("-p")),
    "exec": Grammar(flags=_names("-c -l"), values=_names("-a")),
    "nohup": Grammar(),
}  # fmt: skip


# -- bridges to a server elsewhere ------------------------------------------------------------------------

_GATEWAY_VALUES = """
    stdio sse streamableHttp outputTransport port host baseUrl ssePath messagePath streamableHttpPath logLevel logFormat cors healthEndpoint toolPrefix tools toolName
    healthCheck header oauth2Bearer apiKey apiKeyFile sessionTimeout protocolVersion exitWithProcess oauthClientId oauthClientSecret oauthClientSecretFile
    oauthLoginMethod oauthScopes oauthCallbackPort jwtIssuer jwtAudience
"""
SUPERGATEWAY = Grammar(
    flags=_names("--stateful --oauth"), values=frozenset(f"--{spelling}" for name in _GATEWAY_VALUES.split() for spelling in (name, re.sub("([A-Z])", r"-\1", name).lower())),
)  # fmt: skip
