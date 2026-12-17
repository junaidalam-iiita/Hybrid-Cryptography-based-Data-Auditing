#!/usr/bin/env python3
"""Plot measured results produced by run_experiments.sh.

Writes, into the results directory:
  fig2_measured.pdf / .png   six panels laid out like the manuscript's Fig. 2
                             (this implementation only; no baseline curves)
  summary.md                 tables of every measured value, including
                             communication, memory and detection probability
Points are means with one sample standard deviation (the statistic used in the
manuscript, Sec. 7.2); the dashed line is the median, which is robust to the
occasional slow run on a shared machine.
"""
import csv
import os
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

PANELS = [
    ("fig2a_tag_vs_n.csv", "n", "Number of blocks n", "(a) Tag Generation, s = 100"),
    ("fig2b_tag_vs_s.csv", "s", "Sectors per block s", "(b) Tag Generation, n = 5000"),
    ("fig2c_prove_vs_C.csv", "C", "Challenged blocks C", "(c) Proof Generation, s = 100"),
    ("fig2d_prove_vs_s.csv", "s", "Sectors per block s", "(d) Proof Generation, C = 200"),
    ("fig2e_verify_vs_C.csv", "C", "Challenged blocks C", "(e) Proof Verification, s = 100"),
    ("fig2f_verify_vs_s.csv", "s", "Sectors per block s", "(f) Proof Verification, C = 200"),
]


def load(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def sig(v, digits=4):
    v = float(v)
    return "0" if v == 0 else f"{v:.{digits}g}"


def fmt_bytes(b):
    b = int(b)
    for unit in ("B", "KB", "MB", "GB"):
        if b < 1000 or unit == "GB":
            return f"{b:.0f} {unit}" if unit == "B" else f"{b:.2f} {unit}"
        b /= 1000.0
    return str(b)


def main(out):
    fig, axes = plt.subplots(3, 2, figsize=(9, 10.5))
    for ax, (fname, xkey, xlabel, title) in zip(axes.flat, PANELS):
        path = os.path.join(out, fname)
        if not os.path.exists(path):
            ax.set_visible(False)
            continue
        rows = load(path)
        x = [int(r[xkey]) for r in rows]
        y = [float(r["mean_ms"]) for r in rows]
        e = [float(r["std_ms"]) for r in rows]
        med = [float(r["median_ms"]) for r in rows]
        ax.errorbar(x, y, yerr=e, marker="o", ms=4, lw=1.5, capsize=3, color="#1f4e79",
                    label="Mean ± sd (as in Sec. 7.2)")
        ax.plot(x, med, marker="s", ms=3, lw=1, ls="--", color="#c0504d", label="Median")
        ax.set_title(title, fontsize=10)
        ax.set_xlabel(xlabel)
        ax.set_ylabel("Time (ms)")
        ax.set_ylim(bottom=0)
        ax.grid(alpha=0.3)
        ax.legend(fontsize=8, frameon=False)
    reps = load(os.path.join(out, PANELS[0][0]))[0]["reps"] if os.path.exists(os.path.join(out, PANELS[0][0])) else "?"
    fig.suptitle(f"Measured computation cost of this implementation ({reps} runs per point); "
                 "secp256r1, Crypto++", fontsize=10)
    fig.tight_layout(rect=(0, 0, 1, 0.97))
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(out, f"fig2_measured.{ext}"), dpi=200)

    lines = ["# Measured results", ""]
    env = os.path.join(out, "environment.txt")
    if os.path.exists(env):
        lines += ["## Environment", "", "```", open(env).read().strip(), "```", ""]
    tables = [p[0] for p in PANELS] + ["phase1_params_vs_s.csv", "phase3_challenge.csv",
                                       "phase6_audit_vs_rounds.csv"]
    for fname in tables:
        path = os.path.join(out, fname)
        if not os.path.exists(path):
            continue
        rows = load(path)
        lines += [f"## {fname}", "",
                  "| phase | n | s | C | rounds | mean ms | sd ms | median ms | derived file size | "
                  "comm bytes | peak RSS | P(detect), 1% corrupt |",
                  "|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for r in rows:
            lines.append(
                f"| {r['phase']} | {r['n']} | {r['s']} | {r['C']} | {r['rounds']} | "
                f"{sig(r['mean_ms'])} | {sig(r['std_ms'])} | {sig(r['median_ms'])} | "
                f"{fmt_bytes(r['file_bytes'])} | {r['comm_bytes']} | "
                f"{int(r['peak_rss_kb']) / 1024:.1f} MiB | {float(r['p_detect_1pct']):.4f} |")
        lines.append("")
    prim = os.path.join(out, "primitives.csv")
    if os.path.exists(prim):
        lines += ["## Primitive operations (per operation)", "", "| operation | mean ms | sd ms |",
                  "|---|---|---|"]
        for r in load(prim):
            lines.append(f"| {r['phase'][5:]} | {sig(r['mean_ms'])} | {sig(r['std_ms'])} |")
        lines.append("")
    with open(os.path.join(out, "summary.md"), "w") as f:
        f.write("\n".join(lines))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: plot_results.py RESULTS_DIR")
    main(sys.argv[1])
