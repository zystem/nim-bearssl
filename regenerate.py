#!/usr/bin/env python3
"""Generate the raw Nim bindings in bearssl/abi/ from the BearSSL headers.

The declarations come from clang's AST as JSON (`clang -Xclang -ast-dump=json`)
and the macros from the header text, so no C-to-Nim translator is involved:
this script decides every name and type. Run it after a move of
bearssl/csources and commit what it writes; tests/test_regenerate.nim checks
that a run changes nothing.

    python3 regenerate.py            # writes bearssl/abi/*.nim
    python3 regenerate.py --check    # writes nothing, fails on a difference
    python3 regenerate.py --check --junit build/junit/regenerate.xml
    CLANG=clang-20 python3 regenerate.py

Needs: Python 3.8 or later, clang (any version with `-ast-dump=json`, 9 or later).
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.abspath(__file__))
INC = os.path.join(ROOT, "bearssl", "csources", "inc")
SRC = os.path.join(ROOT, "bearssl", "csources", "src")
ABI = os.path.join(ROOT, "bearssl", "abi")

HEADERS = [
    "bearssl", "bearssl_aead", "bearssl_block", "bearssl_ec", "bearssl_hash",
    "bearssl_hmac", "bearssl_kdf", "bearssl_kem", "bearssl_pem", "bearssl_prf",
    "bearssl_rand", "bearssl_rsa", "bearssl_ssl", "bearssl_tls13", "bearssl_x509",
]

PRAGMAS = """{.pragma: importcFunc, cdecl, gcsafe, noSideEffect, raises: [].}
{.used.}"""

NIM_KEYWORDS = {
    "addr", "and", "as", "asm", "bind", "block", "break", "case", "cast",
    "concept", "const", "continue", "converter", "defer", "discard", "distinct",
    "div", "do", "elif", "else", "end", "enum", "except", "export", "finally",
    "for", "from", "func", "if", "import", "in", "include", "interface", "is",
    "isnot", "iterator", "let", "macro", "method", "mixin", "mod", "nil", "not",
    "notin", "object", "of", "or", "out", "proc", "ptr", "raise", "ref",
    "return", "shl", "shr", "static", "template", "try", "tuple", "type",
    "using", "var", "when", "while", "xor", "yield",
}

BASE_TYPES = {
    "void": "void", "char": "char", "signed char": "cschar",
    "unsigned char": "byte", "short": "cshort", "unsigned short": "cushort",
    "int": "cint", "unsigned int": "cuint", "unsigned": "cuint",
    "long": "clong", "unsigned long": "culong", "long long": "clonglong",
    "unsigned long long": "culonglong", "size_t": "csize_t",
    "int8_t": "int8", "int16_t": "int16", "int32_t": "int32", "int64_t": "int64",
    "uint8_t": "uint8", "uint16_t": "uint16", "uint32_t": "uint32",
    "uint64_t": "uint64",
}

# Parameter names whose `ptr XxxContext` (and the like) is passed as `var`: the
# functions taking a context do not accept `nil`
VAR_PARAMS = re.compile(r"^(ctx|hc|sc|cc|kc)$")
VAR_TYPES = re.compile(r"^[A-Za-z0-9]*(Context|Keys)$|^SslSessionCacheLru$")


# ------------------------------------------------------------------------------
# Names

def nep1(s, kind):
    """c2nim's NEP-1 mangling (c2nim 0.9.18, mangler.nim), which the names of
    the bindings have followed so far; `kind` is "const", "type" or "proc"."""
    all_upper = re.fullmatch(r"[A-Z0-9_]*", s) is not None
    if all_upper and kind == "const":
        return s
    n = len(s)
    while n > 0 and s[n - 1] == "_":
        n -= 1
    i = 0
    while i < n and s[i] == "_":
        i += 1
    if i >= n:
        return ""
    out = []
    if kind == "type":
        out.append(s[i].upper())
    elif kind == "const":
        out.append(s[i])
    else:
        out.append("L" if n == 1 and s[0] == "L" else s[i].lower())
    i += 1
    while i < n:
        if s[i] == "_":
            before = i - 1
            while i < n and s[i] == "_":
                i += 1
            if before >= 0 and "A" <= s[before] <= "Z":
                out.append("_")
                out.append(s[i])
            else:
                out.append(s[i].upper())
        elif all_upper:
            out.append(s[i].lower())
        else:
            out.append(s[i])
        i += 1
    return "".join(out)


def strip_prefix(c):
    for p in ("br_", "BR_"):
        if c.startswith(p):
            return c[len(p):]
    return c


def nim_name(c, kind):
    return nep1(strip_prefix(c), kind)


def ident(name):
    return "`%s`" % name if name in NIM_KEYWORDS else name


def camel(s):
    return "".join(p[:1].upper() + p[1:] for p in s.split("_"))


# ------------------------------------------------------------------------------
# clang

def find_clang():
    for c in [os.environ.get("CLANG"), "clang"] + ["clang-%d" % v for v in range(30, 8, -1)]:
        if c and shutil.which(c):
            return c
    sys.exit("regenerate.py: clang not found (set CLANG)")


def clang_ast():
    clang = find_clang()
    out = subprocess.run(
        [clang, "-x", "c", "-std=c99", "-fsyntax-only", "-Xclang", "-ast-dump=json",
         "-I", INC, os.path.join(INC, "bearssl.h")],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
    return json.loads(out)


def decl_file(n, cur):
    loc = n.get("loc", {})
    for l in (loc, loc.get("spellingLoc", {}), loc.get("expansionLoc", {})):
        if l.get("file"):
            return l["file"]
    return cur


def header_decls(ast):
    """Top-level declarations of each BearSSL header, in source order."""
    decls = {h: [] for h in HEADERS}
    cur = None
    for n in ast["inner"]:
        cur = decl_file(n, cur)
        if cur is None or n.get("isImplicit"):
            continue
        h = os.path.splitext(os.path.basename(cur))[0]
        if os.path.dirname(os.path.abspath(cur)) == INC and h in decls:
            decls[h].append(n)
    return decls


class Source:
    """The text of a header, to read what the AST no longer has: array sizes as
    written (macro names) and the parameter names of function pointer types."""

    def __init__(self, header):
        with open(os.path.join(INC, header + ".h"), encoding="utf-8") as f:
            self.text = f.read()

    def slice(self, n):
        r = n["range"]
        b = r["begin"].get("offset", r["begin"].get("spellingLoc", {}).get("offset"))
        e = r["end"].get("offset", r["end"].get("spellingLoc", {}).get("offset"))
        tl = r["end"].get("tokLen", r["end"].get("spellingLoc", {}).get("tokLen", 0))
        return strip_comments(self.text[b:e + tl])


def strip_comments(s):
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.S)
    return re.sub(r"//[^\n]*", " ", s)


def split_top(s, sep=","):
    parts, depth, cur = [], 0, []
    for ch in s:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur or parts:
        parts.append("".join(cur))
    return [p.strip() for p in parts]


def matching_paren(s, i):
    depth = 0
    for j in range(i, len(s)):
        if s[j] == "(":
            depth += 1
        elif s[j] == ")":
            depth -= 1
            if depth == 0:
                return j
    raise ValueError("unbalanced parentheses: " + s)


def fnptr_param_names(text):
    """Names of the parameters of the function pointer declared in `text`, e.g.
    `void (*update)(const br_hash_class **ctx, const void *data, size_t len)`."""
    m = re.search(r"\(\s*\*\s*\w*\s*\)\s*\(", text)
    if not m:
        return None
    start = m.end() - 1
    params = text[start + 1:matching_paren(text, start)]
    names = []
    for p in split_top(params):
        if p in ("", "void"):
            continue
        toks = re.findall(r"\w+|\*", re.sub(r"\[[^\]]*\]\s*$", "", p))
        # the last word is the name, unless it is part of the type (`size_t *`, `int`)
        last = toks[-1] if toks else ""
        named = len(toks) > 1 and last != "*" and last not in TYPE_WORDS
        names.append(last if named else None)
    return names


TYPE_WORDS = {w for t in BASE_TYPES for w in t.split()} | {"const", "struct", "union"}


def array_dims(text):
    """Array sizes as written, e.g. `[BR_TLS13_MAX_TICKET]` or `[16 * 15]`."""
    m = re.search(r"((?:\[[^\]]*\]\s*)+)\s*;?\s*$", text)
    return re.findall(r"\[([^\]]*)\]", m.group(1)) if m else []


# ------------------------------------------------------------------------------
# Types

class Module:
    """Everything the declarations of one header turn into."""

    def __init__(self, header):
        self.header = header
        self.hfile = header + ".h"
        self.src = Source(header)
        self.consts = []      # (name, value), in source order
        self.templates = []   # text
        self.types = []       # text
        self.vars = []        # text
        self.procs = []       # text
        self.inner = 0        # count of anonymous structs and unions
        self.const_ptrs = set()  # ConstPtr* aliases used here


class Gen:
    def __init__(self, ast):
        self.decls = header_decls(ast)
        self.records = {}     # id -> RecordDecl
        self.typedefs = {}    # C typedef name -> header
        for h, ds in self.decls.items():
            for n in ds:
                self.collect_records(n)
                if n["kind"] == "TypedefDecl":
                    self.typedefs[n["name"]] = h
                if n["kind"] == "RecordDecl" and n.get("name"):
                    self.typedefs.setdefault(n["name"], h)

    def collect_records(self, n):
        if n.get("kind") == "RecordDecl":
            self.records[n["id"]] = n
        for c in n.get("inner", []):
            if isinstance(c, dict) and c.get("kind") == "RecordDecl":
                self.collect_records(c)

    # Type conversion ---------------------------------------------------------

    def const_ptr(self, mod, kind, cname):
        """The alias of a `const` pointer to `cname` (the bindings drop `const` elsewhere, as c2nim did)."""
        name = "ConstPtr" + {"cc": "ConstPtr", "pp": "Ptr", "p": ""}[kind] + camel(strip_prefix(cname))
        mod.const_ptrs.add((name, kind, cname))
        return name

    def base(self, t):
        t = t.strip()
        if t in BASE_TYPES:
            return BASE_TYPES[t]
        m = re.fullmatch(r"(?:struct |union )?(br_\w+)", t)
        if m:
            c = m.group(1)
            if c.endswith("_") and c[:-1] in self.typedefs:
                c = c[:-1]
            return nim_name(c, "type")
        raise ValueError("unknown type: %r" % t)

    def conv(self, mod, t, fnptr_param=False, dims=None, names=None):
        """Nim type for the C type `t` (clang's spelling)."""
        t = t.strip()
        # function pointer: `ret (*)(params)`
        m = re.fullmatch(r"(.*?)\s*\(\*\)\((.*)\)", t)
        if m:
            return self.proc_type(mod, m.group(1), split_top(m.group(2)), names)
        # arrays: `T[N]`, `T[N][M]`
        m = re.fullmatch(r"(.*?)((?:\[\d+\])+)", t)
        if m:
            sizes = re.findall(r"\[(\d+)\]", m.group(2))
            written = dims if dims and len(dims) == len(sizes) else sizes
            nim = self.conv(mod, m.group(1), fnptr_param)
            for d in reversed(written):
                nim = "array[%s, %s]" % (self.expr(d), nim)
            return nim
        # global rules: these `const` pointers have aliases everywhere
        if re.fullmatch(r"const void \*", t):
            return "ConstPointer"
        if re.fullmatch(r"const unsigned char \*", t):
            return "ConstPtrByte"
        if re.fullmatch(r"const char \*", t):
            return "ConstCstring"
        if re.fullmatch(r"const char \*\*", t):
            return "ptr ConstCstring"
        m = re.fullmatch(r"const (?:struct |union )?(br_\w+) \*const \*", t)
        if m:
            return self.const_ptr(mod, "cc", self.cname(m.group(1)))
        m = re.fullmatch(r"const (?:struct |union )?(br_\w+) \*\*", t)
        if m:
            return self.const_ptr(mod, "pp", self.cname(m.group(1)))
        m = re.fullmatch(r"const (?:struct |union )?(br_\w+) \*", t)
        if m and fnptr_param:
            return self.const_ptr(mod, "p", self.cname(m.group(1)))
        # pointers
        if t.endswith("*"):
            inner = t[:-1].strip()
            if inner.endswith("const"):
                inner = inner[:-5].strip()
            if re.fullmatch(r"(const )?void", inner):
                return "pointer"
            if re.fullmatch(r"(const )?char", inner):
                return "cstring"
            return "ptr " + self.conv(mod, re.sub(r"^const ", "", inner), fnptr_param)
        return self.base(re.sub(r"^const ", "", t))

    def cname(self, c):
        return c[:-1] if c.endswith("_") and c[:-1] in self.typedefs else c

    def proc_type(self, mod, ret, params, names):
        params = [p for p in params if p and p != "void"]
        if names is None or len(names) != len(params):
            names = [None] * len(params)
        ps = []
        for i, (p, n) in enumerate(zip(params, names)):
            ps.append("%s: %s" % (ident(nep1(n, "proc")) if n else "a%d" % (i + 1),
                                  self.param_type(mod, n or "", p, True)))
        r = self.ret_type(mod, ret, True)
        return "proc (%s)%s {.importcFunc.}" % ("; ".join(ps), (": " + r) if r else "")

    def ret_type(self, mod, ret, fnptr):
        ret = ret.strip()
        if ret == "void":
            return ""
        return self.conv(mod, ret, fnptr_param=fnptr)

    def param_type(self, mod, cname, t, fnptr):
        nim = self.conv(mod, t, fnptr_param=fnptr)
        m = re.fullmatch(r"ptr (\w+)", nim)
        if m and VAR_PARAMS.match(cname) and VAR_TYPES.match(m.group(1)):
            return "var " + m.group(1)
        if cname == "len" and nim == "ptr csize_t":
            return "var csize_t"
        return nim

    # Expressions of macros and array sizes -----------------------------------

    def expr(self, e, params=()):
        """Nim for a C constant expression of the headers."""
        e = e.strip()
        # ((const unsigned char *)"...") is a string literal
        m = re.fullmatch(r"\(\s*\(\s*const unsigned char\s*\*\s*\)\s*(\"(?:[^\"\\]|\\.)*\")\s*\)", e)
        if m:
            return "((%s))" % m.group(1)
        out = []
        toks = re.findall(r'"(?:[^"\\]|\\.)*"|0[xX][0-9A-Fa-f]+[uUlL]*|\d+[uUlL]*|\w+|<<|>>|\S', e)
        i = 0
        while i < len(toks):
            tk = toks[i]
            # (uint32_t)1 -> cast[uint32](1); (uint32_t)(x) -> (uint32)(x)
            if tk == "(" and i + 2 < len(toks) and toks[i + 1] in BASE_TYPES and toks[i + 2] == ")":
                ty = BASE_TYPES[toks[i + 1]]
                if i + 3 < len(toks) and re.fullmatch(r"\d+|0[xX]\w+", toks[i + 3]):
                    out.append("cast[%s](%s)" % (ty, toks[i + 3]))
                    i += 4
                    continue
                out.append("(%s)" % ty)
                i += 3
                continue
            if tk == "<<":
                out.append(" shl ")
            elif tk == ">>":
                out.append(" shr ")
            elif tk in "+-*/":
                out.append(" %s " % tk)
            elif re.fullmatch(r"\d+[uUlL]+|0[xX][0-9A-Fa-f]+[uUlL]+", tk):
                out.append(re.sub(r"[uUlL]+$", "", tk))
            elif re.fullmatch(r"[A-Za-z_]\w*", tk):
                out.append(tk if tk in params else nim_name(tk, "const"))
            else:
                out.append(tk)
            i += 1
        return "".join(out)


# ------------------------------------------------------------------------------
# Macros

def macros(header):
    """`#define`s of a header with a value, in source order: (line, name,
    params or None, value). Only the conditions the headers use are evaluated."""
    with open(os.path.join(INC, header + ".h"), encoding="utf-8") as f:
        lines = f.read().split("\n")
    res, stack, i = [], [], 0
    while i < len(lines):
        line, start = lines[i], i
        while line.endswith("\\") and i + 1 < len(lines):
            i += 1
            line = line[:-1] + " " + lines[i]
        i += 1
        s = strip_comments(line).strip()
        m = re.match(r"#\s*(ifdef|ifndef|if|else|endif|define)\b\s*(.*)", s)
        if not m:
            continue
        d, rest = m.group(1), m.group(2).strip()
        # the headers use only these: include guards and `#ifndef X` before
        # `#define X` (true), BR_DOXYGEN_IGNORE and __cplusplus (not defined)
        if d == "ifdef":
            if rest not in ("BR_DOXYGEN_IGNORE", "__cplusplus"):
                sys.exit("regenerate.py: %s.h: `#ifdef %s` is not evaluated here" % (header, rest))
            stack.append(False)
        elif d == "ifndef":
            stack.append(True)
        elif d == "if":
            sys.exit("regenerate.py: %s.h: `#if %s` is not evaluated here" % (header, rest))
        elif d == "else":
            stack[-1] = not stack[-1]
        elif d == "endif":
            stack.pop()
        elif all(stack):
            m = re.match(r"(\w+)(\(([^)]*)\))?\s*(.*)", rest)
            name, params, value = m.group(1), m.group(3), m.group(4).strip()
            if value and not name.endswith("_H__"):
                res.append((start + 1, name,
                            [p.strip() for p in params.split(",")] if m.group(2) else None,
                            value))
    return res


# ------------------------------------------------------------------------------
# Declarations

def record_ref(n, records):
    """The RecordDecl a TypedefDecl names (searched in its type nodes)."""
    stack = list(n.get("inner", []))
    while stack:
        c = stack.pop()
        if not isinstance(c, dict):
            continue
        for k in ("ownedTagDecl", "decl"):
            d = c.get(k)
            if isinstance(d, dict) and d.get("kind") == "RecordDecl":
                return records.get(d["id"], d)
        stack.extend(c.get("inner", []))
    return None


def fn_ret(qual):
    """Return type of a function type spelling `ret (params)`."""
    depth = 0
    for i in range(len(qual) - 1, -1, -1):
        if qual[i] == ")":
            depth += 1
        elif qual[i] == "(":
            depth -= 1
            if depth == 0:
                return qual[:i].strip()
    raise ValueError(qual)


class Emitter:
    def __init__(self, gen):
        self.g = gen
        self.done = set()   # ids of records already emitted
        self.fnptr_names = set()
        for h, ds in gen.decls.items():
            src = Source(h)
            for n in ds:
                if n["kind"] == "TypedefDecl" and "(*)" in n["type"]["qualType"]:
                    names = fnptr_param_names(src.slice(n))
                    if names:
                        self.fnptr_names.add(tuple(names))

    def module(self, h):
        mod = Module(h)
        events = [(n["loc"].get("line") or n["loc"].get("spellingLoc", {}).get("line") or
                   n["loc"].get("expansionLoc", {}).get("line"), 0, n) for n in self.g.decls[h]]
        # macros and declarations, in source order
        ms = [(line, 1, (name, params, value)) for line, name, params, value in macros(h)]
        last_line = 0
        for line, kind, x in sorted(events + ms, key=lambda e: (e[0] or last_line, e[1])):
            last_line = line or last_line
            if kind == 1:
                self.macro(mod, *x)
            else:
                self.decl(mod, x)
        return mod

    def macro(self, mod, name, params, value):
        if params is not None:
            body = self.g.expr(value, params)
            ps = ", ".join("%s: untyped" % p for p in params)
            mod.templates.append((nim_name(name, "proc"),
                                  "template %s*(%s): untyped =\n  %s" % (nim_name(name, "proc"), ps, body)))
            return
        if "&" in value:  # the address of a variable, e.g. BR_HKDF_NO_SALT
            return
        if re.fullmatch(r"br_\w+", value) and self.function(value):
            self.alias(mod, name, value)
            return
        mod.consts.append((nim_name(name, "const"), self.g.expr(value)))

    def function(self, cname):
        for ds in self.g.decls.values():
            for n in ds:
                if n["kind"] == "FunctionDecl" and n["name"] == cname:
                    return n
        return None

    def alias(self, mod, name, target):
        """`#define br_sha256_update br_sha224_update`: a function of its own in
        Nim, with the context type of its own name (br_sha256_context)."""
        n = self.function(target)
        own = re.match(r"(br_[a-z0-9]+)_", name).group(1)
        theirs = re.match(r"(br_[a-z0-9]+)_", target).group(1)
        mod.procs.append((nim_name(name, "proc"), self.proc(mod, n, name, own_ctx=(theirs, own))))

    def decl(self, mod, n):
        k = n["kind"]
        if k == "FunctionDecl":
            mod.procs.append((nim_name(n["name"], "proc"), self.proc(mod, n, n["name"])))
        elif k == "VarDecl":
            t = re.sub(r"^const ", "", n["type"]["qualType"])
            mod.vars.append((nim_name(n["name"], "proc"), 'var %s* {.importc: "%s", header: "%s".}: %s' % (
                nim_name(n["name"], "proc"), n["name"], mod.hfile, self.g.conv(mod, t))))
        elif k == "TypedefDecl":
            self.typedef(mod, n)
        elif k == "RecordDecl" and n.get("completeDefinition") and n.get("name"):
            c = n["name"]
            if n["id"] not in self.done and c.endswith("_") and c[:-1] in self.g.typedefs:
                self.record(mod, n, c[:-1])

    def typedef(self, mod, n):
        c = n["name"]
        q = n["type"]["qualType"]
        rec = record_ref(n, self.g.records)
        if rec is not None and re.match(r"(struct|union)\b", q):
            full = self.g.records.get(rec["id"], rec)
            if full.get("completeDefinition") and full["id"] not in self.done:
                self.record(mod, full, c)
            return
        name = nim_name(c, "type")
        if "(*)" in q:
            names = fnptr_param_names(mod.src.slice(n))
            m = re.fullmatch(r"(.*?)\s*\(\*\)\((.*)\)", q)
            t = self.g.proc_type(mod, m.group(1), split_top(m.group(2)), names)
            mod.types.append((name, '  %s* {.importc: "%s", header: "%s".} = %s' % (name, c, mod.hfile, t)))
            return
        dims = array_dims(mod.src.slice(n))
        mod.types.append((name, "  %s* = %s" % (name, self.g.conv(mod, q, dims=dims))))

    def record(self, mod, n, cname, parent=None):
        """A struct or union: anonymous ones inside come first, as types of
        their own (INNER_C_STRUCT_<module>_<n>). Their C name is never used by
        Nim; it is `<struct>::no_name`, or `no_name` in a struct that is defined
        as `struct br_x_ {...}` after a forward typedef (as the bindings had it)."""
        self.done.add(n["id"])
        name = nim_name(cname, "type") if parent is None else cname
        importc = cname if parent is None else (
            "no_name" if parent.endswith("_") else parent + "::no_name")
        union = n.get("tagUsed") == "union"
        fields, pending = [], None
        for f in n.get("inner", []):
            if f.get("kind") == "RecordDecl" and not f.get("name"):
                pending = f
                continue
            if f.get("kind") != "FieldDecl":
                continue
            q = f["type"]["qualType"]
            if "(unnamed" in q or "(anonymous" in q:
                mod.inner += 1
                iname = "INNER_C_%s_%s_%d" % ("UNION" if pending.get("tagUsed") == "union" else "STRUCT",
                                              mod.header, mod.inner)
                own = (n["name"] if n.get("name") else importc) if parent is None else parent
                self.record(mod, pending, iname, parent=own)
                t = iname
                pending = None
            else:
                text = mod.src.slice(f)
                t = self.g.conv(mod, q, fnptr_param=False, dims=array_dims(text),
                                names=fnptr_param_names(text))
            fname = nep1(f["name"], "proc")
            if mod.header == "bearssl_x509" and fname in ("decoded", "isCA") and t == "byte":
                t = "bool"  # legacy `bool` flags
            fields.append('    %s* {.importc: "%s".}: %s' % (ident(fname), f["name"], t))
        head = '  %s* {.importc: "%s", header: "%s", bycopy%s.} = object' % (
            name, importc, mod.hfile, ", union" if union else "")
        mod.types.append((name, "\n".join([head] + fields)))

    def proc(self, mod, n, cname, own_ctx=None):
        params = [p for p in n.get("inner", []) if p.get("kind") == "ParmVarDecl"]
        names = tuple(p.get("name", "") for p in params)
        # a function whose parameters have the names of those of a function
        # pointer typedef implements one: `const br_x *` becomes ConstPtrX there too
        # (as in the bindings so far, `static inline` functions are left out)
        as_fnptr = names in self.fnptr_names and not n.get("inline")
        ps = []
        for i, p in enumerate(params):
            t = p["type"]["qualType"]
            if own_ctx:
                t = t.replace(own_ctx[0] + "_context", own_ctx[1] + "_context")
            pname = p.get("name") or "a%d" % (i + 1)
            if "(*)" in t:
                m = re.fullmatch(r"(.*?)\s*\(\*\)\((.*)\)", t)
                nt = self.g.proc_type(mod, m.group(1), split_top(m.group(2)),
                                      fnptr_param_names(mod.src.slice(p)))
            else:
                nt = self.g.param_type(mod, pname, t, as_fnptr)
            ps.append("%s: %s" % (ident(nep1(pname, "proc")), nt))
        r = self.g.ret_type(mod, fn_ret(n["type"]["qualType"]), False)
        return "proc %s*(%s)%s {.importcFunc, importc: \"%s\", header: \"%s\".}" % (
            nim_name(cname, "proc"), "; ".join(ps), (": " + r) if r else "", cname, mod.hfile)


# ------------------------------------------------------------------------------
# Modules

def compile_all(d):
    """Every C file of bearssl/csources/src/<d>/ (not its subdirectories)."""
    files = sorted(f for f in os.listdir(os.path.join(SRC, d)) if f.endswith(".c"))
    return ['{.compile: bearSrcPath & "%s/%s".}' % (d, f) for f in files]


def compile_files(*paths):
    return ['{.compile: bearSrcPath & "%s".}' % p for p in paths]


SSL_EXTRA = """
func toSizeT(len: int): csize_t =
  doAssert len >= 0 and uint64(len) <= uint64(high(csize_t))
  csize_t(len)

template sslClientSetSingleRsa*(cc: var SslClientContext; chain: ptr X509Certificate;
                               chainLen: int; sk: ptr RsaPrivateKey;
                               irsasign: RsaPkcs1Sign) =
  sslClientSetSingleRsa(cc, chain, toSizeT(chainLen), sk, irsasign)

template sslClientSetSingleEc*(cc: var SslClientContext; chain: ptr X509Certificate;
                              chainLen: int; sk: ptr EcPrivateKey;
                              allowedUsages: cuint; certIssuerKeyType: cuint;
                              iec: ptr EcImpl; iecdsa: EcdsaSign) =
  sslClientSetSingleEc(cc, chain, toSizeT(chainLen), sk, allowedUsages,
                       certIssuerKeyType, iec, iecdsa)

template sslSessionCacheLruInit*(cc: var SslSessionCacheLru; store: ptr byte;
                                storeLen: int) =
  sslSessionCacheLruInit(cc, store, toSizeT(storeLen))
"""

# header -> (Nim module, prelude: imports and the C files to compile)
MODULES = {
    "bearssl": ("config", ["import ./[consttypes, csources]", "", PRAGMAS, ""] +
                compile_files("settings.c")),
    "bearssl_aead": ("bearssl_aead", ["import ./[bearssl_block, bearssl_hash, consttypes, csources]",
                                      "", PRAGMAS, ""] + ["@aead"]),
    "bearssl_block": ("bearssl_block", ["import ./[consttypes, csources, intx]", "", PRAGMAS, ""] +
                      ["@symcipher"]),
    "bearssl_ec": ("bearssl_ec", ["import ./[bearssl_hash, bearssl_rand, consttypes, csources, intx]",
                                  "", PRAGMAS, ""] + ["@ec"]),
    "bearssl_hash": ("bearssl_hash", ["import ./[consttypes, csources, inner]", "", PRAGMAS, ""] +
                     ["@hash"]),
    "bearssl_hmac": ("bearssl_hmac", ["import ./[bearssl_hash, consttypes, csources, inner]",
                                      "", PRAGMAS, ""] + ["@mac"]),
    "bearssl_kdf": ("bearssl_kdf", ["import ./[bearssl_hash, bearssl_hmac, consttypes, csources]",
                                    "", PRAGMAS, ""] + ["@kdf"]),
    # ML-KEM-768: mlkem768.c includes src/pq/mlkem-native/ as one unit; those
    # files are never compiled on their own, so the file is named, not globbed
    "bearssl_kem": ("bearssl_kem", ["import ./[consttypes, csources]", "", PRAGMAS, ""] +
                    compile_files("pq/mlkem768.c")),
    "bearssl_pem": ("bearssl_pem", ["import ./[consttypes, csources]", "export consttypes", "",
                                    PRAGMAS, ""] +
                    compile_files("codec/pemdec.c", "codec/pemenc.c")),
    "bearssl_prf": ("bearssl_prf", ["import ./[consttypes, csources]", "", PRAGMAS, ""] +
                    compile_files("ssl/prf.c", "ssl/prf_md5sha1.c", "ssl/prf_sha256.c",
                                  "ssl/prf_sha384.c")),
    "bearssl_rand": ("bearssl_rand", ["import ./[bearssl_hash, bearssl_hmac, consttypes, csources]",
                                      "", PRAGMAS, ""] +
                     compile_files("rand/hmac_drbg.c", "rand/sysrng.c")),
    "bearssl_rsa": ("bearssl_rsa", ["import ./[bearssl_hash, bearssl_rand, consttypes, csources, intx]",
                                    "", PRAGMAS, "",
                                    "# TODO Compile only the relevant backends for each platform",
                                    '{.compile: currentSourceDir() & "/bearssl_rsa.c".} # includes i62',
                                    '{.compile: currentSourceDir() & "/bearssl_rsa_i15.c".}',
                                    '{.compile: currentSourceDir() & "/bearssl_rsa_i31.c".}',
                                    '{.compile: currentSourceDir() & "/bearssl_rsa_i32.c".}']),
    "bearssl_ssl": ("bearssl_ssl", [
        "import",
        "  ./[",
        "    bearssl_aead, bearssl_block, bearssl_ec, bearssl_hash, bearssl_hmac, bearssl_kem,",
        "    bearssl_prf, bearssl_rand, bearssl_rsa, bearssl_tls13, bearssl_x509, consttypes,",
        "    csources,",
        "  ]",
        "", PRAGMAS, "",
        '{.compile: currentSourceDir() & "/bearssl_ssl.c".}',
        "",
        "# Unity conflicts",
    ] + compile_files("ssl/ssl_ccert_single_rsa.c", "ssl/ssl_hs_server.c",
                      "ssl/ssl_scert_single_rsa.c", "ssl/ssl_tls13_hs.c",
                      "ssl/ssl_engine_mlkem.c")),
    "bearssl_tls13": ("bearssl_tls13", ["import ./[bearssl_block, bearssl_hash, consttypes, csources]",
                                        "", PRAGMAS, ""] +
                      compile_files("ssl/ssl_rec13_chapol.c", "ssl/ssl_rec13_gcm.c",
                                    "ssl/ssl_tls13_ks.c")),
    "bearssl_x509": ("bearssl_x509", ["import ./[bearssl_ec, bearssl_hash, bearssl_rsa, consttypes, csources]",
                                      "", PRAGMAS, ""] + ["@x509"]),
}

# Items left out: (header, regex on the Nim name)
LEFT_OUT = [
    ("bearssl_pem", r"^pemDecoderSetdest$"),   # bearssl/pem.nim has `setdest`
    ("bearssl_rand", r"[Aa]esctrDrbg"),        # aesctr_drbg.c is not compiled
]

# Names kept from earlier versions of the bindings (whole words, all modules)
LEGACY = [
    (r"\bConstPtrPtrPrngClass\b", "PrngClassPointerConst"),
    (r"\bConstPtrConstPtrX509Class\b", "X509ClassPointerConstConst"),
    (r"\bConstPtrPtrX509Class\b", "X509ClassPointerConst"),
    (r"\bConstPtrPtrSslSessionCacheClass\b", "SslSessionCacheClassPointerConst"),
]
LEGACY_IN = {
    # `bearssl/pem.nim` wraps the decoder context
    "bearssl_pem": [(r"\bPemDecoderContext\b", "RawPemDecoderContext")],
    "bearssl_rsa": [(r"\brsa_Kbuf_(Priv|Pub)_Size\b", r"rsaKbuf\1Size")],
    "bearssl_ssl": [(r"\bptr ConstCstring\b", "ProtocolNamesPointerConst"),
                    # Nim emits `ptr array[N, T]` as `T *`: the C `br_suite_translated *`
                    # points into `client_suites[BR_MAX_CIPHER_SUITES]`
                    (r"(proc sslServerGetClientSuites\*.*\): )ptr SuiteTranslated",
                     r"\1ptr array[MAX_CIPHER_SUITES, SuiteTranslated]")],
    "bearssl_rand": [(r"\bptr ConstCstring\b", "constCstringArray")],
}
# `const char **` (its legacy name in each module that uses it)
CSTRING_ARRAY = {"bearssl_ssl": "ProtocolNamesPointerConst", "bearssl_rand": "constCstringArray"}
EXTRA = {"bearssl_ssl": SSL_EXTRA}

BRSSL = '''import ./[csources, bearssl_block, bearssl_pem, bearssl_x509]

{.pragma: importcFunc, cdecl, gcsafe, noSideEffect, raises: [].}
{.used.}

{.compile: currentSourceDir & "/brssl.c".}

type
  X509NoanchorContext* {.importc: "x509_noanchor_context", header: "brssl_cpp.h", bycopy.} = object
    vtable* {.importc: "vtable".}: ptr X509Class
    inner* {.importc: "inner".}: X509ClassPointerConst

proc x509NoanchorInit*(xwc: var X509NoanchorContext; inner: X509ClassPointerConst) {.
    importcFunc, importc: "x509_noanchor_init", header: "brssl_cpp.h".}

proc initNoAnchor*(xwc: var X509NoanchorContext, inner: X509ClassPointerConst) {.
     importcFunc, importc: "x509_noanchor_init", header: "brssl_cpp.h", deprecated: "x509NoanchorInit".}
'''


WIDTH = 100


def wrap(line):
    """Break a long line after `; ` or `, ` inside brackets (where Nim lets a
    line go on), the next lines indented 4 more."""
    if len(line) <= WIDTH or line.endswith("= pointer"):
        return line
    indent = len(line) - len(line.lstrip())
    pad = " " * (indent + 4)
    points, depth, quoted = [], 0, False
    for i, ch in enumerate(line):
        if ch == '"':
            quoted = not quoted
        elif not quoted:
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif ch in ";," and depth > 0 and line[i + 1:i + 2] == " ":
                points.append(i + 2)
    out, start, width = [], 0, WIDTH
    while len(line) - start > width:
        fit = [q for q in points if start < q <= start + width]
        if not fit:
            break
        out.append(line[start:fit[-1]].rstrip())
        start = fit[-1]
        width = WIDTH - len(pad)
    out.append(line[start:])
    return ("\n" + pad).join(out)


def wrap_all(text):
    return "\n".join(wrap(l) for l in text.split("\n"))


def render(gen, em):
    mods = {h: em.module(h) for h in HEADERS}
    # the `const` pointer aliases are defined in the module of the type they
    # point to, so that every module that sees the type sees them too
    owner = {}
    for h, mod in mods.items():
        for name, _ in mod.types:
            owner[name] = h
    aliases = {h: {} for h in HEADERS}
    for mod in mods.values():
        for name, kind, cname in mod.const_ptrs:
            target = nim_name(cname, "type")
            spell = {"cc": "const %s *const *", "pp": "const %s**", "p": "const %s *"}[kind] % cname
            aliases[owner.get(target, mod.header)][name] = spell
    out = {}
    for h in HEADERS:
        mod = mods[h]
        nimmod, prelude = MODULES[h]
        lines = []
        for p in prelude:
            lines.extend(compile_all(p[1:]) if p.startswith("@") else [p])
        left_out = [re.compile(r) for hh, r in LEFT_OUT if hh == h]
        keep = lambda name: not any(r.search(name) for r in left_out)
        body = []
        type_lines = ['  %s* {.importc: "%s", header: "%s", bycopy.} = pointer' % (n, s, mod.hfile)
                      for n, s in sorted(aliases[h].items())]
        if h in CSTRING_ARRAY and any("ptr ConstCstring" in t for _, t in mod.procs + mod.types):
            type_lines.append('  %s* {.importc: "const char **", header: "%s", bycopy.} = pointer' % (
                CSTRING_ARRAY[h], mod.hfile))
            type_lines.sort(key=lambda l: l.split("*")[0].strip())
        consts = [(n, v) for n, v in mod.consts if keep(n)]
        if consts:
            body.append("const\n" + "\n".join("  %s* = %s" % c for c in consts))
        for n, t in mod.templates:
            if keep(n):
                body.append(t)
        types = [t for n, t in mod.types if keep(n)]
        if type_lines or types:
            # an object is set apart by a blank line; aliases and proc types are not
            parts, prev_obj = ["\n".join(type_lines)] if type_lines else [], False
            for t in types:
                obj = t.rstrip().endswith("= object") or "\n" in t
                if parts and (obj or prev_obj):
                    parts.append("\n" + t)
                else:
                    parts.append(t)
                prev_obj = obj
            body.append("type\n" + "\n".join(parts))
        vs = [t for n, t in mod.vars if keep(n)]
        if vs:
            body.append("\n".join(vs))
        body.extend(t for n, t in mod.procs if keep(n))
        text = "\n\n".join(body)
        for pat, rep in LEGACY + LEGACY_IN.get(h, []):
            text = re.sub(pat, rep, text)
        out[nimmod] = "\n".join(lines) + "\n\n" + wrap_all(text) + "\n" + EXTRA.get(h, "")
    out["brssl"] = BRSSL
    return out


def write_junit(path, results):
    """One test case per generated file; a file that differs is a failure."""
    suite = ET.Element("testsuite", name="regenerate", tests=str(len(results)),
                       failures=str(sum(1 for _, ok in results if not ok)))
    for name, ok in results:
        case = ET.SubElement(suite, "testcase", classname="regenerate",
                             name="bearssl/abi/%s.nim is what regenerate.py writes" % name)
        if not ok:
            ET.SubElement(case, "failure", message="out of date: run python3 regenerate.py")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    root = ET.Element("testsuites")
    root.append(suite)
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def main():
    ap = argparse.ArgumentParser(description="Generate bearssl/abi/*.nim from the BearSSL headers.")
    ap.add_argument("--check", action="store_true", help="write nothing; fail when a file differs")
    ap.add_argument("--junit", metavar="FILE", help="with --check: write the result as JUnit XML")
    args = ap.parse_args()
    gen = Gen(clang_ast())
    files = render(gen, Emitter(gen))
    results = []
    for name, text in sorted(files.items()):
        path = os.path.join(ABI, name + ".nim")
        old = open(path, encoding="utf-8").read() if os.path.exists(path) else None
        results.append((name, old == text))
        if old != text and not args.check:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
    differ = [n for n, ok in results if not ok]
    if args.junit:
        write_junit(args.junit, results)
    if args.check and differ:
        sys.exit("regenerate.py: out of date: " + ", ".join("bearssl/abi/%s.nim" % n for n in differ))
    print("regenerate.py: %d files, %d %s" % (len(files), len(differ), "differ" if args.check else "written"))


if __name__ == "__main__":
    main()
