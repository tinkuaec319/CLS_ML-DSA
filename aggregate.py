"""Aggregate repeated benchmark runs: per cell, median across runs (and min/max)."""
import csv
import statistics
import sys

COLS = ["run", "alg", "digest", "pk", "sk", "sig", "ibs_sig", "cls_sig", "upk", "cls_sig_upk", "usk",
        "kg", "sg", "vf", "ibs_ex", "ibs_sg", "ibs_vf", "cls_ssv", "cls_ppk", "cls_setk",
        "cls_sg", "cls_vf", "cls_vf_cached", "cls_val", "legacy_accepts", "bound_rejects"]
TIMES = COLS[11:24]

rows = [dict(zip(COLS, r)) for r in csv.reader(open(sys.argv[1] if len(sys.argv) > 1 else "runs.csv"))]
out = {}
for r in rows:
    key = (r["alg"], int(r["digest"]))
    out.setdefault(key, []).append(r)

print("alg,digest," + ",".join(TIMES))
for key in sorted(out):
    rs = out[key]
    meds = [statistics.median(float(r[c]) for r in rs) for c in TIMES]
    print(f"{key[0]},{key[1]}," + ",".join(f"{m:.0f}" for m in meds))
print()
print("spread (min-max across runs):")
for key in sorted(out):
    rs = out[key]
    print(key, {c: (min(float(r[c]) for r in rs), max(float(r[c]) for r in rs)) for c in ["sg", "vf", "cls_sg", "cls_vf", "cls_vf_cached"]})
print("legacy verifier accepted KGC-minted signature in all runs:", all(r["legacy_accepts"] == "1" for r in rows))
print("upk-bound verifier rejected it in all runs:", all(r["bound_rejects"] == "1" for r in rows))

# Mode-independent operations pooled over both modes (10 runs per parameter set);
# mode-dependent CLS Sign/Verify reported per mode.
print()
print("POOLED (median over all runs) for mode-independent ops:")
indep = ["kg", "sg", "vf", "ibs_ex", "ibs_sg", "ibs_vf", "cls_ssv", "cls_ppk", "cls_setk", "cls_val"]
dep = ["cls_sg", "cls_vf", "cls_vf_cached"]
for alg in sorted({r["alg"] for r in rows}):
    rs = [r for r in rows if r["alg"] == alg]
    d = {c: statistics.median(float(r[c]) for r in rs) for c in indep}
    for mode in (0, 1):
        rm = [r for r in rs if int(r["digest"]) == mode]
        for c in dep:
            d[f"{c}_{mode}"] = statistics.median(float(r[c]) for r in rm)
    print(alg, {k: round(v) for k, v in d.items()})
