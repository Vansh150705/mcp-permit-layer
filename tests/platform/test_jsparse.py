"""The JavaScript and TypeScript front end, checked through the Python it produces."""

from __future__ import annotations

import ast

import pytest

from permitlayer_platform.analysis.jsparse import JsSyntaxError, module_name, parse


def lowered(source: str) -> str:
    tree, dropped = parse(source, "src/index.ts")
    assert dropped == 0, source
    return ast.unparse(ast.fix_missing_locations(tree))


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("const a = 1;", "a = 0"),
        ("let a = b ?? 'x', c = d;", "a = b or 'x'\nc = d"),
        ("const x = `a${b}c${d.e}`;", "x = f'a{b}c{d.e}'"),
        ("import { exec as run, type X } from 'node:child_process';", "from child_process import exec as run"),
        ("import fs from 'fs/promises';", "import fs.promises as fs"),
        ("import * as path from 'path'", "import path as path"),
        ("import type { A } from './a.js';", ""),
        ("const { exec } = require('child_process');", None),
        ("const cp = require('node:child_process');", "import child_process as cp"),
        ("function f(a: string, b?: number, ...c: any[]): Promise<void> { return a; }", "def f(a, b, c):\n    return a"),
        ("const f = async (a: string): Promise<string> => a.trim();", "def f(a):\n    return a.strip()"),
        ("const f = a => { g(a); };", "def f(a):\n    g(a)"),
        ("if (!a.startsWith('x') || b !== c) throw new Error('no'); else d();", "if not a.startswith('x') or b != c:\n    raise Error('no')\nelse:\n    d()"),
        ("for (const x of xs) { f(x) }", "for x in xs:\n    f(x)"),
        ("for (let i = 0; i < n; i++) f(i)", "i = 0\nwhile i < n:\n    f(i)\n    i"),
        ("while (true) { break }", "while True:\n    break"),
        ("try { a() } catch (e: any) { b(e) } finally { c() }", "try:\n    a()\nexcept as e:\n    b(e)\nfinally:\n    c()"),
        ("const ok = allowed.includes(x) && /^[a-z]+$/.test(y);", "ok = x in allowed and re.fullmatch('^[a-z]+$', y)"),
        ("const s = x.replace(/[^a-z]/g, '')", "s = re.sub('[^a-z]', '', x)"),
        ("const ok = dirs.some(d => p.startsWith(d));", None),
        ("const x = <string>y; const z = (w as unknown as Foo<Bar[]>)!.q;", "x = y\nz = w.q"),
        ("const m = new Map<string, Array<number>>();", "m = Map()"),
        ("const v = foo<Bar>(x) < 3;", "v = foo(x) < 0"),
        ("const v = a?.b?.[c]?.(d);", "v = a.b[c](d)"),
        ("interface A { x: string; y(): void }\ntype B<T> = T extends string ? 'a' : { b: T }[];\nenum C { X = 1 }\nf()", "f()"),
        ("a.b = c; x += 1; [p, q] = r;", "a.b = c\nx += 0\nr"),
        ("export default async function main() { await f() }", "def main():\n    await f()"),
        ("export const f = () => ({ a: 1, b, ...c, ['d']: 2 });", "def f():\n    return {'a': 0, 'b': b, **c, 'd': 0}"),
        ("x = a ? b : c", "x = b if a else c"),
        ("label: f()\n;[1].forEach(g)", "f()\n[0].forEach(g)"),
        ("const r = a / b / c; const q = /a\\/b/.test(s)", "r = a // b // c\nq = re.search('a\\\\/b', s)"),
        ("const t = sql`SELECT ${x}`;", "t = _tagged()"),
        ("const n = -x + +y;", "n = int(x) + int(y)"),
        ("#!/usr/bin/env node\nf()", "f()"),
        ("type F = (a: string) => void;\nconst g: F = (a) => { h(a) }", "def g(a):\n    h(a)"),
        ("abstract class A { abstract f(): void; }", "class A:\n\n    def f(self):\n        pass"),
    ],
)
def test_translation(source, expected):
    text = lowered(source)
    if expected is not None:
        assert text == expected


def test_destructuring():
    assert lowered("const { a, b: { c }, d = 1, ...rest } = x;").splitlines()[0].endswith("= x")
    text = lowered("const f = ({ path, limit = 3 }: Args) => read(path)")
    assert "path = _d1['path']" in text and "limit = _d1['limit'] or 0" in text and "return read(path)" in text


def test_a_class_keeps_its_fields_and_methods():
    text = lowered(
        "export class Git extends Base<X> implements Y {\n  private client = axios.create({ baseURL: B });\n  static n = 1;\n"
        "  constructor(private readonly root: string, x) { super(x); this.y = x; }\n  async log(ref: string): Promise<string> { return this.run(ref); }\n"
        "  run = (line: string) => exec(line);\n  get size() { return 1 }\n  #hidden() {}\n}"
    )
    for expected in ("self.client = axios.create({'baseURL': B})", "self.root = root", "self.y = x", "def log(self, ref):", "return self.run(ref)", "def run(self, line):", "return exec(line)"):
        assert expected in text


def test_a_switch_shares_bodies_of_empty_cases():
    text = lowered("switch (n) { case 'a': case 'b': f(); break; default: g() }")
    assert text.count("f()") == 2 and "case _:" in text


def test_module_names():
    assert module_name("./utils.js", "src/index.ts") == "utils"
    assert module_name("../lib/run", "src/tools/a.ts") == "lib.run"
    assert module_name("./tools/index.js", "src/index.ts") == "tools"
    assert module_name("node:fs/promises", "a.ts") == "fs.promises"
    assert module_name("@modelcontextprotocol/sdk/server/mcp.js", "a.ts") == "@modelcontextprotocol/sdk/server/mcp.js"


def test_one_bad_statement_does_not_lose_the_rest():
    tree, dropped = parse("const a = 1;\nconst ) = 3;\nfunction ok() { return 1 }\n", "a.js")
    assert dropped == 1 and "def ok" in ast.unparse(tree)


@pytest.mark.parametrize("source", ["const a = `x${", "const a = '" , "<div>{x}</div>;" * 9, "(" * 5000, "{" * 5000, "a" + "?.b" * 3 + "[" * 3000])
def test_hopeless_input_fails_cleanly(source):
    try:
        parse(source, "a.js")
    except JsSyntaxError:
        pass
