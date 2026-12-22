#!/usr/bin/env python3
"""Differential test: compare oxshark's field values with tshark's.

usage: tools/compare.py PROTO[,PROTO...] CAPTURE... [-v] [-d RULE] [-o PREF]
       tools/compare.py --names          check every registered field name against `tshark -G fields`

PROTO is a field-name prefix such as "dns" or "tcp".
"""
import collections, os, sys
import guard

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "target"))
OX = next((p for p in (f"{TARGET}/release/oxshark", f"{TARGET}/debug/oxshark") if os.path.exists(p)), "oxshark")


def out(cmd):
    r = guard.run(cmd, 300)
    if r is None: sys.exit(f"stopped, out of time or memory: {' '.join(cmd)[:200]}")
    return r[0].decode("utf8", "replace"), r[1].decode("utf8", "replace"), r[2]


def ref_fields():
    names = {}
    for l in out(["tshark", "-G", "fields"])[0].splitlines():
        p = l.split("\t")
        names[p[2]] = p[3] if p[0] == "F" else "FT_PROTOCOL"
    return names


def ours():
    return [l.split("\t")[0] for l in out([OX, "-G", "fields"])[0].splitlines() if l]


def norm(v):
    v = v.strip()
    return {"True": "1", "False": "0"}.get(v, v).lower()


def main():
    args = sys.argv[1:]
    ref = ref_fields()
    if args[:1] == ["--names"]:
        bad = sorted({n for n in ours() if n not in ref and not n.startswith("_ws")})
        print("\n".join(bad))
        print(f"{len(bad)} names unknown to tshark", file=sys.stderr)
        return
    verbose = "-v" in args
    extra, files, i = [], [], 0
    args = [a for a in args if a != "-v"]
    protos = args.pop(0).split(",")
    while i < len(args):
        if args[i] in ("-d", "-o"):
            extra += args[i:i + 2]; i += 2
        else:
            files.append(args[i]); i += 1
    names = sorted({n for n in ours() if n in ref and any(n == p or n.startswith(p + ".") for p in protos)})
    tot = collections.Counter()
    for f in files:
        miss, wrong, more, good, shown = collections.Counter(), collections.Counter(), collections.Counter(), 0, collections.Counter()
        for k in range(0, len(names), 200):
            ns = names[k:k + 200]
            flags = [x for n in ns for x in ("-e", n)] + ["-E", "separator=\x01", "-E", "aggregator=\x02", "-n"] + extra
            a, e, rc = out([OX, "-r", f, "-T", "fields"] + flags)
            if rc:
                print(f"{f}: oxshark failed: {e.strip()[-400:]}"); break
            b = out(["tshark", "-2", "-r", f, "-T", "fields"] + flags)[0]
            for no, (x, y) in enumerate(zip(a.split("\n"), b.split("\n")), 1):
                for n, p, q in zip(ns, x.split("\x01"), y.split("\x01")):
                    if ref[n] in ("FT_PROTOCOL", "FT_NONE"):
                        p, q = bool(p), bool(q)
                    else:
                        p, q = [norm(v) for v in p.split("\x02")], [norm(v) for v in q.split("\x02")]
                    if p == q:
                        good += bool(p) and p != [""]; continue
                    c = miss if p in (False, [""]) else more if q in (False, [""]) else wrong
                    c[n] += 1
                    shown[n] += 1
                    if verbose and shown[n] <= 2:
                        print(f"  #{no} {n}: ours={str(p)[:120]} tshark={str(q)[:120]}")
        print(f"{os.path.basename(f)}: ok={good} missing={sum(miss.values())} wrong={sum(wrong.values())} extra={sum(more.values())}")
        for t, c in (("missing", miss), ("wrong", wrong), ("extra", more)):
            if c and verbose:
                print(f"  {t}: " + ", ".join(f"{n}×{k}" for n, k in c.most_common(12)))
        tot.update(ok=good, missing=sum(miss.values()), wrong=sum(wrong.values()), extra=sum(more.values()))
    if len(files) > 1:
        print("total:", dict(tot))


main()
