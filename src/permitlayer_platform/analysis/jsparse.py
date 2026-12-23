"""A tolerant JavaScript and TypeScript parser that produces Python syntax trees.

``pyflow`` works on Python's ``ast``. Calls, assignments, conditions and
closures mean the same in both languages, so translating the tree lets one
data-flow engine serve both. Types are skipped. A statement that cannot be
parsed is dropped and counted; a file with too many of those is reported as
unreadable. JSX is not supported.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

MAX_NESTING = 150
_PUNCTUATION = sorted(
    """{ } ( ) [ ] ; , < > <= >= == != === !== + - * / % ** ++ -- << >> >>> & | ^ ! ~ && || ?? ? ?. : = += -= *= /= %= **= <<= >>= >>>= &= |= ^= &&= ||= ??= => . ... @ #""".split(),
    key=len, reverse=True,
)  # fmt: skip
_TOKEN = re.compile(
    r"(?P<space>\s+)|(?P<line>//[^\n]*)|(?P<block>/\*[\s\S]*?(?:\*/|\Z))|(?P<string>\"(?:[^\"\\\n]|\\[\s\S])*\"|'(?:[^'\\\n]|\\[\s\S])*')"
    r"|(?P<number>0[xXbBoO][0-9a-fA-F_]+n?|(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][+-]?\d+)?n?)|(?P<name>#?[A-Za-z_$\u0080-\uffff][\w$\u0080-\uffff]*)"
    r"|(?P<punct>" + "|".join(re.escape(p) for p in _PUNCTUATION) + ")"
)
_REGEX = re.compile(r"/((?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+)/([a-z]*)")
_BEFORE_REGEX = {"return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do", "await", "yield", "instanceof", "default"}
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\n": ""}
_RENAMED = {
    "startsWith": "startswith", "endsWith": "endswith", "trim": "strip", "trimStart": "lstrip", "trimEnd": "rstrip", "toLowerCase": "lower", "toUpperCase": "upper",
    "push": "append", "unshift": "append",
}  # fmt: skip
_BINARY = {
    "??": 1, "||": 2, "&&": 3, "|": 4, "^": 5, "&": 6, "==": 7, "!=": 7, "===": 7, "!==": 7, "<": 8, ">": 8, "<=": 8, ">=": 8, "instanceof": 8, "in": 8,
    "<<": 9, ">>": 9, ">>>": 9, "+": 10, "-": 10, "*": 11, "/": 11, "%": 11, "**": 12,
}  # fmt: skip
_COMPARE: dict[str, type[ast.cmpop]] = {
    "==": ast.Eq, "===": ast.Eq, "!=": ast.NotEq, "!==": ast.NotEq, "<": ast.Lt, ">": ast.Gt, "<=": ast.LtE, ">=": ast.GtE, "in": ast.In, "instanceof": ast.Is,
}  # fmt: skip
_ARITHMETIC: dict[str, type[ast.operator]] = {
    "+": ast.Add, "-": ast.Sub, "*": ast.Mult, "/": ast.FloorDiv, "%": ast.BitXor, "**": ast.Pow, "|": ast.BitOr, "^": ast.BitXor, "&": ast.BitAnd,
    "<<": ast.LShift, ">>": ast.RShift, ">>>": ast.RShift,
}  # fmt: skip
_MODIFIERS = {"public", "private", "protected", "readonly", "static", "abstract", "override", "declare", "async", "get", "set", "accessor"}


class JsSyntaxError(ValueError):
    pass


@dataclass(slots=True)
class Token:
    kind: str  # "name", "string", "number", "punct", "template", "regex", "end"
    value: Any
    line: int
    newline: bool  # a line break before it


class FnName(ast.Name):
    """A reference to a function expression, which was moved in front of the statement that contains it."""

    fn: ast.FunctionDef
    params: list[ast.arg]
    expression: ast.expr | None


def _unescape(text: str) -> str:
    def one(match: re.Match[str]) -> str:
        code = match.group(1)
        if code[0] in "ux" and len(code) > 1:
            try:
                return chr(int(code.strip("ux{}"), 16))
            except (ValueError, OverflowError):
                return ""
        return _ESCAPES.get(code, code)

    return re.sub(r"\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[\s\S])", one, text)


def tokenize(source: str, position: int = 0, line: int = 1, *, nested: bool = False) -> tuple[list[Token], int, int]:
    """Tokens from *position*. With *nested*, stops at the brace that closes a template expression."""
    tokens: list[Token] = []
    newline, depth, end = False, 0, len(source)
    while position < end:
        char = source[position]
        if char == "`":
            token, position, line = _template(source, position, line)
            token.newline = newline
            tokens.append(token)
            newline = False
            continue
        if char == "/" and source[position + 1 : position + 2] not in ("/", "*"):
            previous = tokens[-1] if tokens else None
            divides = previous is not None and (
                (previous.kind == "name" and previous.value not in _BEFORE_REGEX) or previous.kind in ("number", "string", "template", "regex") or (previous.kind == "punct" and previous.value in (")", "]", "++", "--"))
            )
            match = None if divides else _REGEX.match(source, position)
            if match:
                tokens.append(Token("regex", (match.group(1), match.group(2)), line, newline))
                position, newline = match.end(), False
                continue
        match = _TOKEN.match(source, position)
        if not match:
            if char == "#" and position == 0:  # "#!/usr/bin/env node"
                position = source.find("\n") if "\n" in source else end
                continue
            raise JsSyntaxError(f"unexpected {char!r} on line {line}")
        kind, text = match.lastgroup, match.group()
        if kind in ("space", "line", "block"):
            count = text.count("\n")
            line += count
            newline = newline or count > 0
            position = match.end()
            continue
        if nested and kind == "punct":
            if text == "{":
                depth += 1
            elif text == "}":
                if depth == 0:
                    tokens.append(Token("end", "", line, newline))
                    return tokens, match.end(), line
                depth -= 1
        if position == 0 and text == "#":
            position = source.find("\n") if "\n" in source else end
            continue
        tokens.append(Token(str(kind), _unescape(text[1:-1]) if kind == "string" else text, line, newline))
        line += text.count("\n")
        newline = False
        position = match.end()
    if nested:
        raise JsSyntaxError("a template literal does not end")
    tokens.append(Token("end", "", line, True))
    return tokens, position, line


def _template(source: str, position: int, line: int) -> tuple[Token, int, int]:
    start, parts, text = line, [], []
    position += 1
    while position < len(source):
        char = source[position]
        if char == "\\":
            text.append(source[position : position + 2])
            position += 2
        elif char == "`":
            parts.append(_unescape("".join(text)))
            return Token("template", parts, start, False), position + 1, line
        elif source.startswith("${", position):
            parts.append(_unescape("".join(text)))
            text = []
            inner, position, line = tokenize(source, position + 2, line, nested=True)
            parts.append(inner)
        else:
            line += char == "\n"
            text.append(char)
            position += 1
    raise JsSyntaxError("a template literal does not end")


def module_name(specifier: str, file: str) -> str:
    """The dotted module that an import means, seen from *file*."""
    if specifier.startswith("."):
        parts: list[str] = []
        for part in (PurePosixPath(file).parent / specifier).parts:
            if part == "..":
                parts = parts[:-1]
            elif part != ".":
                parts.append(part)
        if parts and re.search(r"\.(?:[cm]?[jt]s|tsx|jsx|json)\Z", parts[-1]):
            parts[-1] = parts[-1].rsplit(".", 1)[0]
        return ".".join(strip_source_root(parts))
    name = specifier.removeprefix("node:")
    if name in ("fs-extra", "graceful-fs"):
        name = "fs"
    if re.match(r"zod(?:/|\Z)", name):
        return "zod"
    return name if name.startswith("@") or "/" not in name else name.replace("/", ".")


def strip_source_root(parts: list[str]) -> list[str]:
    parts = parts[1:] if parts[:1] in (["src"], ["dist"], ["build"], ["lib"]) and len(parts) > 1 else parts
    return parts[:-1] if parts[-1:] == ["index"] and len(parts) > 1 else parts


class Parser:
    def __init__(self, tokens: list[Token], file: str = "", counter: list[int] | None = None) -> None:
        self.tokens = tokens
        self.i = 0
        self.file = file
        self.pre: list[ast.stmt] = []
        self.dropped = 0
        self.depth = 0
        self.counter = counter if counter is not None else [0]

    # -- tokens --------------------------------------------------------------------------

    @property
    def token(self) -> Token:
        return self.tokens[self.i]

    def peek(self, ahead: int = 1) -> Token:
        return self.tokens[min(self.i + ahead, len(self.tokens) - 1)]

    def at(self, *values: str) -> bool:
        token = self.tokens[self.i]
        return token.kind in ("punct", "name") and token.value in values

    def next(self) -> Token:
        token = self.tokens[self.i]
        if self.i < len(self.tokens) - 1:
            self.i += 1
        return token

    def take(self, *values: str) -> bool:
        if self.at(*values):
            self.next()
            return True
        return False

    def expect(self, value: str) -> Token:
        if not self.at(value):
            raise JsSyntaxError(f"expected {value!r}, found {self.token.value!r} on line {self.token.line}")
        return self.next()

    def fresh(self, stem: str) -> str:
        self.counter[0] += 1
        return f"_{stem}{self.counter[0]}"

    def mark(self, node: Any, line: int) -> Any:
        node.lineno, node.col_offset = line, 0
        return node

    def name(self, ident: str, line: int, ctx: ast.expr_context | None = None) -> ast.Name:
        return self.mark(ast.Name(ident, ctx or ast.Load()), line)

    def constant(self, value: Any, line: int) -> ast.Constant:
        return self.mark(ast.Constant(value), line)

    def skip_balanced(self) -> None:
        """Skip one bracketed group; the current token opens it."""
        depth = 0
        while True:
            token = self.next()
            if token.kind == "end":
                raise JsSyntaxError("unbalanced brackets")
            if token.kind == "punct":
                if token.value in ("(", "[", "{"):
                    depth += 1
                elif token.value in (")", "]", "}"):
                    depth -= 1
                    if depth <= 0:
                        return

    # -- types ---------------------------------------------------------------------------

    def skip_type(self, *, conditional: bool = True) -> None:
        self.take("|", "&")
        while True:
            self._type_operand()
            if self.at("|", "&"):
                self.next()
                continue
            break
        if self.at("is") and not self.token.newline:
            self.next()
            self.skip_type()
        if conditional and self.at("extends"):
            self.next()
            self.skip_type(conditional=False)
            self.expect("?")
            self.skip_type()
            self.expect(":")
            self.skip_type()

    def _type_operand(self) -> None:
        while self.at("keyof", "typeof", "readonly", "unique", "infer", "asserts", "new", "abstract") and self.peek().kind in ("name", "punct", "string") and self.peek().value not in (")", ",", ";", "|", "&", ">", "=", "]", "}", "=>", "[", ".", "is"):
            self.next()
        if self.at("<"):
            self.skip_type_arguments()
        if self.at("("):
            self.skip_balanced()
            if self.take("=>"):
                self.skip_type()
        elif self.at("{", "["):
            self.skip_balanced()
        elif self.token.kind in ("string", "number", "template"):
            self.next()
        elif self.take("-"):
            self.next()
        elif self.token.kind == "name":
            self.next()
            while self.at(".") and self.peek().kind == "name":
                self.next()
                self.next()
            if self.at("<") and not self.token.newline:
                self.skip_type_arguments()
        else:
            raise JsSyntaxError(f"expected a type on line {self.token.line}")
        while self.at("[") and not self.token.newline:
            self.skip_balanced()

    def skip_type_arguments(self) -> None:
        """Skip ``<…>``. ``>>`` closes two levels."""
        depth = 0
        while True:
            token = self.token
            if token.kind == "end" or (token.kind == "punct" and token.value in (";", ")", "]", "}")):
                raise JsSyntaxError("not type arguments")
            if token.kind == "punct" and token.value in ("(", "[", "{"):
                self.skip_balanced()
                continue
            if token.kind == "punct" and token.value in ("&&", "||", "+", "-", "*", "/", "===", "!==", "==", "!=", "?."):
                raise JsSyntaxError("not type arguments")
            self.next()
            if token.kind == "punct":
                if token.value == "<":
                    depth += 1
                elif token.value in (">", ">>", ">>>"):
                    depth -= len(token.value)
                    if depth <= 0:
                        return

    def annotation(self) -> None:
        if self.take(":"):
            self.skip_type()

    def attempt(self, action: Any) -> Any:
        """Run *action*; on failure go back and return None."""
        saved, pre = self.i, len(self.pre)
        try:
            return action()
        except JsSyntaxError:
            self.i = saved
            del self.pre[pre:]
            return None

    # -- statements ----------------------------------------------------------------------

    def program(self) -> ast.Module:
        body: list[ast.stmt] = []
        while self.token.kind != "end":
            body += self.guarded()
        return ast.Module(body, [])

    def guarded(self) -> list[ast.stmt]:
        """One statement, or nothing when it cannot be understood: then skip past it."""
        start = self.i
        outer, self.pre = self.pre, []
        try:
            made = self.statement()
            return self.pre + made
        except (JsSyntaxError, RecursionError):
            self.dropped += 1
            self.i = start
            self._recover()
            return []
        finally:
            self.pre = outer

    def _recover(self) -> None:
        first = True
        while self.token.kind != "end":
            if self.at("{", "(", "["):
                opened_brace = self.at("{")
                try:
                    self.skip_balanced()
                except JsSyntaxError:
                    return
                if opened_brace and (self.token.newline or self.at("}")):
                    return
            elif self.at("}"):
                if first:
                    self.next()
                return
            elif self.take(";"):
                return
            else:
                self.next()
            first = False
            if self.token.newline and self.at("const", "let", "var", "function", "class", "export", "import", "if", "for", "return", "async"):
                return

    def block(self) -> list[ast.stmt]:
        self.expect("{")
        body: list[ast.stmt] = []
        while not self.at("}"):
            if self.token.kind == "end":
                raise JsSyntaxError("a block does not end")
            body += self.guarded()
        self.next()
        return body

    def body(self) -> list[ast.stmt]:
        """A block, or a single statement in its place."""
        return self.block() if self.at("{") else self.guarded()

    def end_statement(self) -> None:
        if self.take(";") or self.at("}") or self.token.kind == "end" or self.token.newline:
            return
        raise JsSyntaxError(f"unexpected {self.token.value!r} on line {self.token.line}")

    def statement(self) -> list[ast.stmt]:
        token, line = self.token, self.token.line
        if token.kind == "punct":
            if token.value == ";":
                self.next()
                return []
            if token.value == "{":
                return self.block()
            if token.value == "@":
                return self.decorated()
        if token.kind == "name":
            word, following = token.value, self.peek()
            if word == "import" and not (following.kind == "punct" and following.value in ("(", ".")):
                return self.import_statement()
            if word == "export":
                return self.export_statement()
            if word in ("const", "let", "var") and (following.kind == "name" or following.value in ("{", "[")):
                if word == "const" and following.value == "enum":
                    self.next()
                    return self.skip_declaration()
                made = self.declaration()
                self.end_statement()
                return made
            if word == "function" or (word == "async" and following.value == "function" and not following.newline):
                return [self.function_declaration()]
            if word == "class" or (word == "abstract" and following.value == "class"):
                self.take("abstract")
                return [self.class_definition()]
            if word in ("interface", "enum", "namespace", "module", "declare") and following.kind in ("name", "string") and not following.newline:
                return self.skip_declaration()
            if word == "type" and following.kind == "name" and self.peek(2).value in ("=", "<"):
                self.next()
                self.next()
                if self.at("<"):
                    self.skip_type_arguments()
                self.expect("=")
                self.skip_type()
                self.end_statement()
                return []
            handler = getattr(self, f"_{word}", None) if word in ("if", "for", "while", "do", "switch", "try", "return", "throw", "break", "continue") else None
            if handler:
                self.next()
                return handler(line)
            if following.value == ":" and word not in ("default", "case") and following.kind == "punct":  # a label
                self.next()
                self.next()
                return self.statement()
        made = self.expression_statement(line)
        self.end_statement()
        return made

    def skip_declaration(self) -> list[ast.stmt]:
        while not self.at("{", ";", "=") and self.token.kind != "end":
            self.next()
        if self.at("{"):
            self.skip_balanced()
        else:
            while not self.at(";") and not self.token.newline and self.token.kind != "end":
                self.next()
            self.take(";")
        return []

    def expression_statement(self, line: int) -> list[ast.stmt]:
        value = self.expression()
        if isinstance(value, ast.NamedExpr):
            return [self.mark(ast.Assign([value.target], value.value), line)]
        if isinstance(value, _Store):
            return value.statements
        return [self.mark(ast.Expr(value), line)]

    # Statement keywords. Each is called with its keyword already consumed.

    def _if(self, line: int) -> list[ast.stmt]:
        self.expect("(")
        test = self.expression()
        self.expect(")")
        body = self.body()
        otherwise = self.body() if self.take("else") else []
        return [self.mark(ast.If(test, body or [ast.Pass()], otherwise), line)]

    def _while(self, line: int) -> list[ast.stmt]:
        self.expect("(")
        test = self.expression()
        self.expect(")")
        return [self.mark(ast.While(test, self.body() or [ast.Pass()], []), line)]

    def _do(self, line: int) -> list[ast.stmt]:
        body = self.body()
        self.expect("while")
        self.expect("(")
        test = self.expression()
        self.expect(")")
        self.take(";")
        return [*body, self.mark(ast.While(test, body or [ast.Pass()], []), line)]

    def _for(self, line: int) -> list[ast.stmt]:
        self.take("await")
        self.expect("(")
        before: list[ast.stmt] = []
        if self.at("const", "let", "var"):
            saved = self.i
            self.next()
            target, unpack = self.pattern()
            self.annotation()
            if self.at("of", "in"):
                self.next()
                items = self.expression()
                self.expect(")")
                return [self.mark(ast.For(target, items, unpack + (self.body() or [ast.Pass()]), []), line)]
            self.i = saved
            before = self.declaration()
        elif not self.at(";"):
            first = self.expression()
            if self.take("of", "in"):
                items = self.expression()
                self.expect(")")
                return [self.mark(ast.For(first, items, self.body() or [ast.Pass()], []), line)]
            before = [self.mark(ast.Expr(first), line)]
        self.expect(";")
        test = self.constant(True, line) if self.at(";") else self.expression()
        self.expect(";")
        after = [] if self.at(")") else self.expression_statement(line)
        self.expect(")")
        if isinstance(test, ast.Constant):
            test = self.name("_unknown", line)
        return [*before, self.mark(ast.While(test, [*self.body(), *after] or [ast.Pass()], []), line)]

    def _switch(self, line: int) -> list[ast.stmt]:
        self.expect("(")
        subject = self.expression()
        self.expect(")")
        self.expect("{")
        cases: list[ast.match_case] = []
        while not self.take("}"):
            if self.take("default"):
                pattern: ast.pattern = ast.MatchAs(None, None)
            else:
                self.expect("case")
                pattern = ast.MatchValue(self.expression())
            self.expect(":")
            body: list[ast.stmt] = []
            while not self.at("case", "default", "}"):
                if self.token.kind == "end":
                    raise JsSyntaxError("a switch does not end")
                body += self.guarded()
            cases.append(ast.match_case(pattern, None, body or [ast.Pass()]))
        for number in range(len(cases) - 2, -1, -1):  # an empty case shares the body of the next one
            if len(cases[number].body) == 1 and isinstance(cases[number].body[0], ast.Pass):
                cases[number].body = cases[number + 1].body
        node = self.mark(ast.Match(subject, cases), line)
        node.breakable = True
        return [node] if cases else []

    def _try(self, line: int) -> list[ast.stmt]:
        body = self.block()
        handlers: list[ast.ExceptHandler] = []
        final: list[ast.stmt] = []
        if self.take("catch"):
            name = None
            if self.take("("):
                target, _ = self.pattern()
                name = target.id if isinstance(target, ast.Name) else None
                self.annotation()
                self.expect(")")
            handlers.append(self.mark(ast.ExceptHandler(None, name, self.block() or [ast.Pass()]), line))
        if self.take("finally"):
            final = self.block()
        return [self.mark(ast.Try(body or [ast.Pass()], handlers, [], final), line)]

    def _return(self, line: int) -> list[ast.stmt]:
        value = None if self.at(";", "}") or self.token.newline or self.token.kind == "end" else self.expression()
        self.end_statement()
        return [self.mark(ast.Return(value), line)]

    def _throw(self, line: int) -> list[ast.stmt]:
        value = self.expression()
        self.end_statement()
        return [self.mark(ast.Raise(value, None), line)]

    def _break(self, line: int) -> list[ast.stmt]:
        if self.token.kind == "name" and not self.token.newline:
            self.next()
        self.end_statement()
        return [self.mark(ast.Break(), line)]

    def _continue(self, line: int) -> list[ast.stmt]:
        made = self._break(line)
        return [self.mark(ast.Continue(), line)] if made else []

    # -- declarations --------------------------------------------------------------------

    def import_statement(self) -> list[ast.stmt]:
        line = self.next().line
        if self.token.kind == "string":  # import "x"
            self.next()
            self.end_statement()
            return []
        if self.at("type") and self.peek().value != "from":
            while self.token.kind != "string" and self.token.kind != "end":
                self.next()
            self.next()
            self.end_statement()
            return []
        default, star, names = None, None, []
        if self.token.kind == "name" and not self.at("from"):
            default = self.next().value
            if self.take("="):  # import x = require("x")
                value = self.expression()
                self.end_statement()
                return [self.mark(ast.Assign([self.name(default, line)], value), line)]
            self.take(",")
        if self.take("*"):
            self.expect("as")
            star = self.next().value
        elif self.at("{"):
            names = self.import_names()
        self.expect("from")
        module = module_name(str(self.next().value), self.file)
        if self.at("with", "assert"):
            self.next()
            self.skip_balanced()
        self.end_statement()
        made: list[ast.stmt] = []
        if default or star:
            made.append(self.mark(ast.Import([ast.alias(module, default or star)]), line))
        if names:
            made.append(self.mark(ast.ImportFrom(module, [ast.alias(a, b) for a, b in names], 0), line))
        return made

    def import_names(self) -> list[tuple[str, str]]:
        self.expect("{")
        names = []
        while not self.take("}"):
            typed = self.at("type") and self.peek().kind == "name" and self.peek().value != "as"
            if typed:
                self.next()
            original = str(self.next().value)
            local = str(self.next().value) if self.take("as") else original
            if not typed:
                names.append((original, local))
            self.take(",")
        return names

    def export_statement(self) -> list[ast.stmt]:
        line = self.next().line
        if self.take("default"):
            if self.at("function", "class", "abstract") or (self.at("async") and self.peek().value == "function"):
                self.take("abstract")
                return [self.class_definition("default") if self.at("class") else self.function_declaration("default")]
            value = self.expression()
            self.end_statement()
            return self.bind(self.name("default", line, ast.Store()), value, line)
        if self.at("*"):
            while self.token.kind not in ("string", "end"):
                self.next()
            self.next()
            self.end_statement()
            return []
        if self.at("{") or (self.at("type") and self.peek().value == "{"):
            self.take("type")
            names = self.import_names()
            made: list[ast.stmt] = []
            if self.take("from"):
                module = module_name(str(self.next().value), self.file)
                made = [self.mark(ast.ImportFrom(module, [ast.alias(a, b) for a, b in names], 0), line)] if names else []
            self.end_statement()
            return made
        self.take("=")
        return self.statement()

    def declaration(self) -> list[ast.stmt]:
        """``const a = 1, {b} = c``. The keyword is the current token."""
        self.next()
        made: list[ast.stmt] = []
        while True:
            line = self.token.line
            target, unpack = self.pattern()
            self.take("!")
            self.annotation()
            if self.take("="):
                value = self.assignment()
                made += self.pre_and(self.bind(target, value, line)) + unpack
            if not self.take(","):
                return made

    def pre_and(self, made: list[ast.stmt]) -> list[ast.stmt]:
        hoisted, self.pre = self.pre, []
        return hoisted + made

    def bind(self, target: ast.expr, value: ast.expr, line: int) -> list[ast.stmt]:
        """``target = value``. A function gets the name it is assigned to; ``require`` becomes an import."""
        if isinstance(target, ast.Name):
            if isinstance(value, FnName) and value.fn.name == value.id:
                value.fn.name = value.id = target.id
                return []
            inner = value.value if isinstance(value, ast.Await) else value
            if isinstance(inner, ast.Call) and getattr(inner.func, "id", "") in ("require", "import") and inner.args and isinstance(inner.args[0], ast.Constant):
                return [self.mark(ast.Import([ast.alias(module_name(str(inner.args[0].value), self.file), target.id)]), line)]
        return [self.mark(ast.Assign([target], value), line)]

    def pattern(self) -> tuple[ast.expr, list[ast.stmt]]:
        """A binding: a name, or a temporary and the statements that unpack it."""
        line = self.token.line
        if self.token.kind == "name":
            return self.name(self.next().value, line, ast.Store()), []
        temporary = self.fresh("d")
        unpack: list[ast.stmt] = []

        def add(source: ast.expr) -> None:
            target, more = self.pattern()
            self.take("?")
            if self.take("="):
                source = self.mark(ast.BoolOp(ast.Or(), [source, self.assignment()]), line)
            unpack.append(self.mark(ast.Assign([target], source), line))
            unpack.extend(more)

        if self.take("{"):
            while not self.take("}"):
                if self.take("..."):
                    add(self.name(temporary, line))
                elif self.take("["):  # computed key
                    key = self.assignment()
                    self.expect("]")
                    self.expect(":")
                    add(self.mark(ast.Subscript(self.name(temporary, line), key, ast.Load()), line))
                else:
                    token = self.token
                    source = self.mark(ast.Subscript(self.name(temporary, line), self.constant(str(token.value), line), ast.Load()), line)
                    if self.peek().value == ":" and self.peek().kind == "punct":
                        self.next()
                        self.next()
                        add(source)
                    else:
                        add(source)
                self.take(",")
        elif self.take("["):
            index = 0
            while not self.take("]"):
                if self.take(","):
                    index += 1
                    continue
                if self.take("..."):
                    add(self.name(temporary, line))
                else:
                    add(self.mark(ast.Subscript(self.name(temporary, line), self.constant(index, line), ast.Load()), line))
                index += 1
                self.take(",")
        else:
            raise JsSyntaxError(f"expected a name on line {line}")
        return self.name(temporary, line, ast.Store()), unpack

    def parameters(self) -> tuple[list[ast.arg], list[ast.stmt], list[str]]:
        """Parameters, the statements that unpack them, and the names that become properties."""
        self.expect("(")
        made: list[ast.arg] = []
        unpack: list[ast.stmt] = []
        properties: list[str] = []
        while not self.take(")"):
            while self.at("@"):
                self.next()
                self.unary()
            is_property = False
            while self.at("public", "private", "protected", "readonly", "override") and self.peek().kind == "name":
                self.next()
                is_property = True
            self.take("...")
            line = self.token.line
            target, more = self.pattern()
            assert isinstance(target, ast.Name)
            self.take("?")
            self.annotation()
            if self.take("="):
                self.assignment()
            if target.id != "this":
                made.append(self.mark(ast.arg(target.id, None), line))
                unpack += more
                if is_property:
                    properties.append(target.id)
            self.take(",")
        return made, unpack, properties

    def make_function(self, name: str, params: list[ast.arg], unpack: list[ast.stmt], body: list[ast.stmt], line: int) -> ast.FunctionDef:
        arguments = ast.arguments(posonlyargs=[], args=params, vararg=None, kwonlyargs=[], kw_defaults=[], kwarg=None, defaults=[])
        node = ast.FunctionDef(name=name, args=arguments, body=[*unpack, *body] or [ast.Pass()], decorator_list=[], returns=None, type_comment=None)
        node.type_params = []
        return self.mark(node, line)

    def function_declaration(self, fallback: str = "") -> ast.FunctionDef:
        line = self.token.line
        self.take("async")
        self.expect("function")
        self.take("*")
        name = self.next().value if self.token.kind == "name" else fallback or self.fresh("fn")
        return self.function_rest(name, line)

    def function_rest(self, name: str, line: int, *, method: bool = False) -> ast.FunctionDef:
        if self.at("<"):
            self.skip_type_arguments()
        params, unpack, properties = self.parameters()
        self.annotation()
        if not self.at("{"):  # an overload or an abstract method
            self.end_statement()
            body: list[ast.stmt] = []
        else:
            body = self.block()
        body = [self.mark(ast.Assign([self.mark(ast.Attribute(self.name("self", line), p, ast.Store()), line)], self.name(p, line)), line) for p in properties] + body
        if method:
            params = [self.mark(ast.arg("self", None), line), *params]
        return self.make_function(name, params, unpack, body, line)

    def decorated(self) -> list[ast.stmt]:
        decorators = []
        while self.take("@"):
            decorators.append(self.unary())
        made = self.statement()
        for node in made:
            if isinstance(node, (ast.ClassDef, ast.FunctionDef)):
                node.decorator_list = decorators
        return made

    def class_definition(self, fallback: str = "") -> ast.ClassDef:
        line = self.expect("class").line
        name = self.next().value if self.token.kind == "name" and not self.at("extends", "implements") else fallback or self.fresh("class")
        while not self.at("{"):
            if self.token.kind == "end":
                raise JsSyntaxError("a class has no body")
            if self.at("<"):
                self.skip_type_arguments()
            else:
                self.next()
        self.next()
        members: dict[str, ast.stmt] = {}
        fields: list[ast.stmt] = []
        while not self.take("}"):
            if self.token.kind == "end":
                raise JsSyntaxError("a class does not end")
            if self.take(";"):
                continue
            decorators = []
            while self.take("@"):
                decorators.append(self.unary())
            while self.at(*_MODIFIERS) and self.peek().value not in ("(", "=", ";", ":", "?", "!", "}") and not self.peek().newline:
                self.next()
            if self.at("static") and self.peek().value == "{":
                self.next()
                self.skip_balanced()
                continue
            self.take("*")
            start = self.token.line
            if self.at("["):
                self.skip_balanced()
                member = self.fresh("computed")
                if self.at(":"):  # an index signature
                    self.annotation()
                    self.take(";")
                    continue
            else:
                member = str(self.next().value)
            self.take("?", "!")
            if self.at("(", "<"):
                function = self.function_rest("__init__" if member == "constructor" else member, start, method=True)
                function.decorator_list = decorators
                if function.body and not (member in members and isinstance(function.body[0], ast.Pass)):
                    members[function.name] = function
                continue
            self.annotation()
            if self.take("="):
                outer, self.pre = self.pre, []
                value = self.assignment()
                hoisted, self.pre = self.pre, outer
                if isinstance(value, FnName) and value.fn in hoisted:  # handler = async (x) => { … }
                    value.fn.name = member
                    value.fn.args.args.insert(0, self.mark(ast.arg("self", None), start))
                    members[member] = value.fn
                    hoisted.remove(value.fn)
                else:
                    fields += [*hoisted, self.mark(ast.Assign([self.mark(ast.Attribute(self.name("self", start), member, ast.Store()), start)], value), start)]
            self.end_statement()
        if fields:
            start_function = members.get("__init__")
            if isinstance(start_function, ast.FunctionDef):
                start_function.body = fields + start_function.body
            else:
                members["__init__"] = self.make_function("__init__", [self.mark(ast.arg("self", None), line)], [], fields, line)
        node = ast.ClassDef(name=name, bases=[], keywords=[], body=list(members.values()) or [ast.Pass()], decorator_list=[])
        node.type_params = []
        return self.mark(node, line)

    # -- expressions ---------------------------------------------------------------------

    def expression(self) -> ast.expr:
        value = self.assignment()
        while self.at(","):
            self.next()
            self.pre.append(self.mark(ast.Expr(value), self.token.line))
            value = self.assignment()
        return value

    def assignment(self) -> ast.expr:
        self.depth += 1
        if self.depth > MAX_NESTING:
            self.depth = 0
            raise JsSyntaxError("nested too deeply")
        try:
            return self._assignment()
        finally:
            self.depth = max(0, self.depth - 1)

    def _assignment(self) -> ast.expr:
        line = self.token.line
        arrow = self.arrow()
        if arrow is not None:
            return arrow
        if self.at("yield"):
            self.next()
            self.take("*")
            value = None if self.at(";", ")", "]", "}", ",") or self.token.newline else self.assignment()
            return self.mark(ast.Yield(value), line)
        left = self.conditional()
        if self.token.kind == "punct" and self.token.value.endswith("=") and self.token.value not in ("==", "===", "!=", "!==", "<=", ">="):
            operator = self.next().value
            right = self.assignment()
            if isinstance(left, (ast.Dict, ast.List)):  # ({a, b} = c)
                return right
            if operator == "=":
                bound = self.bind(left, right, line)
                if isinstance(left, ast.Name) and bound and isinstance(bound[0], ast.Assign):
                    return self.mark(ast.NamedExpr(left, right), line)
                return _Store(bound, right, line)
            symbol = operator[:-1]
            return _Store([self.mark(ast.AugAssign(left, _ARITHMETIC.get(symbol, ast.Add)(), right), line)], left, line)
        return left

    def conditional(self) -> ast.expr:
        line = self.token.line
        test = self.binary(0)
        if not self.take("?"):
            return test
        body = self.assignment()
        self.expect(":")
        return self.mark(ast.IfExp(test, body, self.assignment()), line)

    def binary(self, minimum: int) -> ast.expr:
        left = self.unary()
        while True:
            token = self.token
            if token.kind == "name" and token.value in ("as", "satisfies") and not token.newline:
                self.next()
                self.skip_type() if not self.take("const") else None
                continue
            precedence = _BINARY.get(token.value) if token.kind in ("punct", "name") else None
            if precedence is None or precedence <= minimum:
                return left
            self.next()
            right = self.binary(precedence - (token.value == "**"))
            if token.value in ("&&", "||", "??"):
                left = self.mark(ast.BoolOp(ast.And() if token.value == "&&" else ast.Or(), [left, right]), token.line)
            elif token.value in _COMPARE:
                left = self.mark(ast.Compare(left, [_COMPARE[token.value]()], [right]), token.line)
            else:
                left = self.mark(ast.BinOp(left, _ARITHMETIC[token.value](), right), token.line)

    def unary(self) -> ast.expr:
        token = self.token
        if token.kind == "punct" and token.value in ("!", "-", "+", "~", "++", "--"):
            self.next()
            operand = self.unary()
            if token.value == "!":
                return self.mark(ast.UnaryOp(ast.Not(), operand), token.line)
            return self.mark(ast.Call(self.name("int", token.line), [operand], []), token.line) if token.value in ("+", "-", "~") and not isinstance(operand, ast.Constant) else operand
        if token.kind == "name" and token.value in ("await", "typeof", "void", "delete") and self.peek().value not in (")", ",", ";", "=", "."):
            self.next()
            operand = self.unary()
            if token.value == "await":
                return self.mark(ast.Await(operand), token.line)
            return self.mark(ast.Call(self.name("type", token.line), [operand], []), token.line)
        if token.kind == "punct" and token.value == "<":  # <Type>value, or a generic arrow function
            made = self.attempt(lambda: (self.skip_type_arguments(), self.arrow() or self.unary())[1])
            if made is not None:
                return made
            raise JsSyntaxError("JSX is not supported")
        value = self.postfix(self.primary())
        if self.at("++", "--") and not self.token.newline:
            self.next()
        return value

    def arguments(self) -> tuple[list[ast.expr], list[ast.keyword]]:
        self.expect("(")
        made: list[ast.expr] = []
        while not self.take(")"):
            line = self.token.line
            if self.take("..."):
                made.append(self.mark(ast.Starred(self.assignment(), ast.Load()), line))
            else:
                made.append(self.assignment())
            if not self.at(")"):
                self.expect(",")
        return made, []

    def postfix(self, value: ast.expr) -> ast.expr:
        while True:
            token, line = self.token, self.token.line
            if token.kind == "template":
                self.next()
                name = getattr(value, "attr", getattr(value, "id", ""))
                text = self.template(token)
                # A tag receives the values apart from the text; sql`…` and $`…` use that to quote them.
                value = text if name in ("raw", "html", "dedent") else self.mark(ast.Call(self.name("_tagged", line), [], []), line)
                continue
            if token.kind != "punct":
                return value
            if token.value in (".", "?."):
                self.next()
                if self.at("("):
                    value = self.call(value, line)
                elif self.at("["):
                    value = self.index(value, line)
                else:
                    attribute = str(self.next().value).lstrip("#")
                    value = self.mark(ast.Attribute(value, _RENAMED.get(attribute, attribute), ast.Load()), line)
            elif token.value == "[":
                value = self.index(value, line)
            elif token.value == "(":
                value = self.call(value, line)
            elif token.value == "!" and not token.newline and self.peek().value not in ("=", "=="):
                self.next()
            elif token.value == "<" and isinstance(value, (ast.Name, ast.Attribute)):
                if self.attempt(lambda: (self.skip_type_arguments(), self.at("(") or self._fail())[1]) is None:
                    return value
            else:
                return value

    @staticmethod
    def _fail() -> bool:
        raise JsSyntaxError("not a call")

    def index(self, value: ast.expr, line: int) -> ast.expr:
        self.expect("[")
        key = self.expression()
        self.expect("]")
        return self.mark(ast.Subscript(value, key, ast.Load()), line)

    def call(self, function: ast.expr, line: int) -> ast.expr:
        """A call, rewritten where JavaScript says in a method what Python says in an operator."""
        arguments, keywords = self.arguments()
        if isinstance(function, ast.Attribute) and arguments:
            receiver, method, first = function.value, function.attr, arguments[0]
            if method in ("includes", "has") and len(arguments) == 1:
                return self.mark(ast.Compare(first, [ast.In()], [receiver]), line)
            if method == "concat" and not isinstance(first, ast.Starred):
                return self.mark(ast.BinOp(receiver, ast.Add(), first), line)
            if method == "test" and len(arguments) == 1:
                return self.mark(ast.Call(self._regex_function(receiver, line), [receiver, first], []), line)
            if method == "match" and _is_regex(first):
                return self.mark(ast.Call(self._regex_function(first, line), [first, receiver], []), line)
            if method in ("replace", "replaceAll") and _is_regex(first) and len(arguments) > 1:
                return self.mark(ast.Call(self._re("sub", line), [first, arguments[1], receiver], []), line)
            if isinstance(first, FnName) and first.expression is not None and len(first.params) >= 1:
                comprehension = [ast.comprehension(self.name(first.params[0].arg, line, ast.Store()), receiver, [], 0)]
                if method in ("some", "every"):
                    return self.mark(ast.Call(self.name("any" if method == "some" else "all", line), [self.mark(ast.GeneratorExp(first.expression, comprehension), line)], []), line)
                if method in ("map", "flatMap", "forEach", "then"):
                    return self.mark(ast.ListComp(first.expression, comprehension), line)
        return self.mark(ast.Call(function, arguments, keywords), line)

    def _re(self, name: str, line: int) -> ast.expr:
        return self.mark(ast.Attribute(self.name("re", line), name, ast.Load()), line)

    def _regex_function(self, pattern: ast.expr, line: int) -> ast.expr:
        anchored = isinstance(pattern, ast.Constant) and str(pattern.value).startswith("^") and str(pattern.value).endswith("$")
        return self._re("fullmatch" if anchored else "search", line)

    def template(self, token: Token) -> ast.JoinedStr:
        values: list[ast.expr] = []
        for part in token.value:
            if isinstance(part, str):
                if part:
                    values.append(self.constant(part, token.line))
            else:
                inner = Parser(part, self.file, self.counter)
                value = inner.expression()
                self.pre += inner.pre
                values.append(self.mark(ast.FormattedValue(value, -1, None), token.line))
        return self.mark(ast.JoinedStr(values), token.line)

    def primary(self) -> ast.expr:
        token, line = self.next(), self.tokens[self.i - 1].line
        if token.kind in ("string", "number"):
            return self.constant(token.value if token.kind == "string" else 0, line)
        if token.kind == "template":
            return self.template(token)
        if token.kind == "regex":
            node = self.constant(token.value[0], line)
            node.regex = True
            return node
        if token.kind == "name":
            word = token.value
            if word in ("true", "false", "null", "undefined"):
                return self.constant({"true": True, "false": False}.get(word), line)
            if word == "this":
                return self.name("self", line)
            if word == "function" or (word == "async" and self.at("function") and not self.token.newline):
                self.i -= 1
                return self.hoist(self.function_declaration(), None)
            if word == "class":
                self.i -= 1
                made = self.class_definition()
                self.pre.append(made)
                return self.name(made.name, line)
            if word == "new":
                if self.take("."):  # new.target
                    self.next()
                    return self.constant(None, line)
                target = self.primary()
                while self.at(".", "["):
                    target = self.mark(ast.Attribute(target, str(self.next().value), ast.Load()), line) if self.take(".") else self.index(target, line)
                if self.at("<"):
                    self.skip_type_arguments()
                arguments = self.arguments()[0] if self.at("(") else []
                return self.mark(ast.Call(target, arguments, []), line)
            if word == "import" and self.take("."):
                self.next()
                return self.name("_import_meta", line)
            return self.name(word, line)
        if token.value == "(":
            value = self.expression()
            self.expect(")")
            return value
        if token.value == "[":
            items: list[ast.expr] = []
            while not self.take("]"):
                if self.take(","):
                    continue
                start = self.token.line
                items.append(self.mark(ast.Starred(self.assignment(), ast.Load()), start) if self.take("...") else self.assignment())
                if not self.at("]"):
                    self.expect(",")
            return self.mark(ast.List(items, ast.Load()), line)
        if token.value == "{":
            return self.object_literal(line)
        if token.value == "@":
            return self.unary()
        raise JsSyntaxError(f"unexpected {token.value!r} on line {line}")

    def object_literal(self, line: int) -> ast.expr:
        keys: list[ast.expr | None] = []
        values: list[ast.expr] = []
        while not self.take("}"):
            if self.token.kind == "end":
                raise JsSyntaxError("an object does not end")
            if self.take("..."):
                keys.append(None)
                values.append(self.assignment())
            else:
                while self.at("async", "get", "set") and self.peek().value not in (",", ":", "(", "}", "="):
                    self.next()
                self.take("*")
                start = self.token
                if self.take("["):
                    key: ast.expr = self.assignment()
                    self.expect("]")
                else:
                    key = self.constant(str(self.next().value), start.line)
                keys.append(key)
                if self.take(":"):
                    values.append(self.assignment())
                elif self.at("(", "<"):
                    values.append(self.hoist(self.function_rest(self.fresh("fn"), start.line), None))
                else:
                    values.append(self.name(str(start.value), start.line))
                    if self.take("="):
                        self.assignment()
            if not self.at("}"):
                self.expect(",")
        return self.mark(ast.Dict(keys, values), line)

    # -- functions as values ---------------------------------------------------------------

    def hoist(self, function: ast.FunctionDef, expression: ast.expr | None) -> FnName:
        self.pre.append(function)
        node = self.mark(FnName(function.name, ast.Load()), function.lineno)
        node.fn, node.params, node.expression = function, function.args.args, expression
        return node

    def arrow(self) -> ast.expr | None:
        """An arrow function at the current position, or None."""
        start, line = self.i, self.token.line
        if self.at("async") and not self.peek().newline and (self.peek().kind == "name" or self.peek().value in ("(", "<")):
            self.next()
        if self.at("<"):
            if self.attempt(lambda: (self.skip_type_arguments(), self.at("(") or self._fail())[1]) is None:
                self.i = start
                return None
        if self.token.kind == "name" and self.peek().value == "=>" and self.peek().kind == "punct":
            params, unpack = [self.mark(ast.arg(self.next().value, None), line)], []
        elif self.at("(") and self._arrow_follows():
            params, unpack, _ = self.parameters()
            self.annotation()
        else:
            self.i = start
            return None
        self.expect("=>")
        outer, self.pre = self.pre, []
        try:
            if self.at("{"):
                body, expression = self.block(), None
            else:
                expression = self.assignment()
                body = [*self.pre, self.mark(ast.Return(expression), line)]
                if self.pre or unpack:
                    expression = None
        finally:
            self.pre = outer
        return self.hoist(self.make_function(self.fresh("fn"), params, unpack, body, line), expression)

    def _arrow_follows(self) -> bool:
        saved = self.i
        try:
            self.skip_balanced()
            if self.at("=>"):
                return True
            if not self.at(":"):
                return False
            self.next()
            self.skip_type()
            return self.at("=>")
        except JsSyntaxError:
            return False
        finally:
            self.i = saved


class _Store(ast.Name):
    """An assignment to something other than a name, used as an expression."""

    def __init__(self, statements: list[ast.stmt], value: ast.expr, line: int) -> None:
        super().__init__(getattr(value, "id", "_stored"), ast.Load())
        self.statements = statements
        self.lineno, self.col_offset = line, 0


def _is_regex(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and getattr(node, "regex", False)


def parse(source: str, file: str) -> tuple[ast.Module, int]:
    """The translated module and the number of statements that were dropped. Raises JsSyntaxError when little is left."""
    tokens, _, _ = tokenize(source.removeprefix("\ufeff"))
    parser = Parser(tokens, file)
    tree = parser.program()
    if parser.dropped > 3 and parser.dropped > len(tree.body):
        raise JsSyntaxError(f"{parser.dropped} statements could not be parsed")
    return tree, parser.dropped
