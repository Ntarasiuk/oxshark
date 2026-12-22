#!/usr/bin/env python3
"""Counts packets whose Protocol and Info columns equal tshark's over a folder of captures.

usage: tools/parity.py FOLDER [native|both] [PROTOCOL]

With PROTOCOL, lists the most common Info differences for it instead of the totals.
"""
import collections, concurrent.futures, glob, hashlib, os, pickle, re, sys
import guard

BIN = os.environ.get("OXSHARK", "target/release/oxshark")
LIMIT = int(os.environ.get("LIMIT", 15))
CACHE = os.environ.get("CACHE")  # Folder for tshark's answers, which do not change between runs.
FIELDS = ["-T", "fields", "-e", "frame.number", "-e", "_ws.col.protocol", "-e", "_ws.col.info"]
os.environ.setdefault("OXSHARK_HELPER_SECS", str(LIMIT - 3))
def rows(cmd):
    # Some test captures send tshark into an endless loop; those are left out.
    r = guard.run(cmd, LIMIT)
    return r and [l.split("\t", 2) for l in r[0].decode("utf8", "replace").split("\n") if l.count("\t") >= 2]

def tshark(f):
    at = CACHE and os.path.join(CACHE, hashlib.sha1(f.encode()).hexdigest())
    if at and os.path.exists(at): return pickle.load(open(at, "rb"))
    r = rows(["tshark", "-2", "-n", "-r", f, *FIELDS])
    if at: pickle.dump(r, open(at, "wb"))
    return r

def one(f):
    want = tshark(f)
    return f, want, want and rows([BIN, "--engine", ENGINE, "-n", "-r", f, *FIELDS])

folder, ENGINE = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "native"
only = sys.argv[3] if len(sys.argv) > 3 else None
files = [f for f in sorted(glob.glob(folder + "/*")) if not f.endswith((".key", ".keys", ".md"))]
total, proto, both, skipped, failed = 0, 0, 0, [], []
wrong, info, seen = collections.Counter(), collections.Counter(), {}
with concurrent.futures.ThreadPoolExecutor(3) as pool:
    for f, want, got in pool.map(one, files):
        name = os.path.basename(f)
        if want is None: skipped.append(name); continue
        if want and not got: failed.append(name)
        mine = {r[0]: r for r in got or []}
        for n, p, i in want:
            g = mine.get(n, ["", "(none)", ""])
            total += 1
            if g[1] != p: wrong[p, g[1]] += 1; seen.setdefault((p, g[1]), name); continue
            proto += 1
            if g[2].rstrip() == i.rstrip(): both += 1; continue
            info[p] += 1
            if p == only:
                k = tuple(re.sub(r"\d+", "#", x)[:90] for x in (i, g[2])); wrong[k] += 1; seen.setdefault(k, (name, n, i[:170], g[2][:170]))
            else: seen.setdefault(p, (name, n, i[:100], g[2][:100]))
print(f"{len(files) - len(skipped)} captures, {total} packets, engine {ENGINE}: Protocol equal {100 * proto / total:.2f}%, Protocol and Info equal {100 * both / total:.2f}%")
print(f"tshark did not finish: {len(skipped)}; oxshark gave nothing: {len(failed)} {failed[:8]}")
if only:
    for k, c in [x for x in wrong.most_common() if isinstance(seen[x[0]], tuple)][:20]: print(c, *seen[k], sep="\n    ")
else:
    for k, c in wrong.most_common(40): print(c, "tshark", k[0] or "-", "| oxshark", k[1] or "-", "|", seen[k])
    print("--- Info")
    for k, c in info.most_common(30): print(c, k, *seen[k], sep=" | ")
