#!/usr/bin/env bash
# Reproduce the evaluation (manuscript Section 7, Fig. 2) plus the additional
# measurements listed in docs/EXPERIMENTS.md. Every number written by this
# script is measured by running the implementation; nothing is modelled.
#
#   scripts/run_experiments.sh [--reps K] [--quick] [--out DIR]
#
#   --reps K   timed repetitions per configuration (default 50, as in Sec. 7.2)
#   --quick    3 repetitions and a reduced grid (smoke test, ~1 minute)
#   --out DIR  output directory (default results/<hostname>-<UTC date>)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BENCH="$ROOT/build/fogaudit_bench"
REPS=50
QUICK=0
OUT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --reps) REPS="$2"; shift 2 ;;
    --quick) QUICK=1; REPS=3; shift ;;
    --out) OUT="$2"; shift 2 ;;
    *) echo "unknown option $1" >&2; exit 1 ;;
  esac
done
[[ -x "$BENCH" ]] || "$ROOT/scripts/build.sh"
OUT="${OUT:-$ROOT/results/$(hostname)-$(date -u +%Y%m%d)}"
mkdir -p "$OUT"
"$ROOT/scripts/collect_env.sh" > "$OUT/environment.txt"
echo "reps_per_config: $REPS" >> "$OUT/environment.txt"

if [[ $QUICK -eq 1 ]]; then
  N_GRID="1000 5000 10000"; S_GRID="20 100 200"; C_GRID="40 200 400"; R_GRID="1 10"
else
  N_GRID="$(seq -s ' ' 1000 1000 10000)"; S_GRID="$(seq -s ' ' 20 20 200)"
  C_GRID="$(seq -s ' ' 40 40 400)";       R_GRID="1 5 10 20 50 100"
fi

run() {  # run FILE ARGS... : append one measured row to FILE
  local f="$1"; shift
  [[ -s "$f" ]] || "$BENCH" --header > "$f"
  "$BENCH" "$@" --reps "$REPS" --warmup 1 >> "$f"
  tail -1 "$f" | cut -d, -f1-7
}

# Fig. 2 grid as specified in Section 7.4 (n = 5000 where the manuscript does not fix n).
for n in $N_GRID; do run "$OUT/fig2a_tag_vs_n.csv"     --phase tag    --n "$n"  --s 100 --C 200; done
for s in $S_GRID; do run "$OUT/fig2b_tag_vs_s.csv"     --phase tag    --n 5000  --s "$s" --C 200; done
for c in $C_GRID; do run "$OUT/fig2c_prove_vs_C.csv"   --phase prove  --n 5000  --s 100 --C "$c"; done
for s in $S_GRID; do run "$OUT/fig2d_prove_vs_s.csv"   --phase prove  --n 5000  --s "$s" --C 200; done
for c in $C_GRID; do run "$OUT/fig2e_verify_vs_C.csv"  --phase verify --n 5000  --s 100 --C "$c"; done
for s in $S_GRID; do run "$OUT/fig2f_verify_vs_s.csv"  --phase verify --n 5000  --s "$s" --C 200; done

# Additional measurements: Phase 1, Phase 3, Phase 6 (scalability in rounds), primitives.
for s in $S_GRID; do run "$OUT/phase1_params_vs_s.csv"   --phase param     --n 5000 --s "$s" --C 200; done
run "$OUT/phase3_challenge.csv" --phase challenge --n 5000 --s 100 --C 200
for r in $R_GRID; do run "$OUT/phase6_audit_vs_rounds.csv" --phase audit --n 5000 --s 100 --C 200 --rounds "$r"; done
"$BENCH" --header > "$OUT/primitives.csv"
"$BENCH" --phase primitives --reps "$REPS" >> "$OUT/primitives.csv"

python3 "$ROOT/scripts/plot_results.py" "$OUT"
echo "results written to $OUT"
