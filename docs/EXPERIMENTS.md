# Experiments

## What is measured

| Output file | Phase | Varied | Fixed | Manuscript |
|---|---|---|---|---|
| `fig2a_tag_vs_n.csv` | Tag Generation (CSP) | n = 1k…10k | s = 100 | Fig. 2(a) |
| `fig2b_tag_vs_s.csv` | Tag Generation (CSP) | s = 20…200 | n = 5000 | Fig. 2(b) |
| `fig2c_prove_vs_C.csv` | Proof Generation (Auditee) | C = 40…400 | s = 100, n = 5000 | Fig. 2(c) |
| `fig2d_prove_vs_s.csv` | Proof Generation (Auditee) | s = 20…200 | C = 200, n = 5000 | Fig. 2(d) |
| `fig2e_verify_vs_C.csv` | Proof Verification (Auditor) | C = 40…400 | s = 100, n = 5000 | Fig. 2(e) |
| `fig2f_verify_vs_s.csv` | Proof Verification (Auditor) | s = 20…200 | C = 200, n = 5000 | Fig. 2(f) |
| `phase1_params_vs_s.csv` | Parameter Generation (CSP) | s = 20…200 | | additional |
| `phase3_challenge.csv` | Challenge Generation (Auditor) | | C = 200 | additional |
| `phase6_audit_vs_rounds.csv` | Audit Verification (CSP) | rounds = 1…100 | n = 5000, s = 100, C = 200 | additional (scalability) |
| `primitives.csv` | single operations | | | Sec. 7.3 |

Every row records:

- `mean_ms`, `std_ms`, `median_ms`, `min_ms`, `max_ms`: wall-clock time of the phase over `reps` runs, after one warm-up run.
- `file_bytes`: the derived file size *n · s · 31* bytes.
- `comm_bytes`: bytes put on the wire for that phase, using the formats in `src/messages.cpp`.
  - Tag Generation: data-file message plus tags message.
  - Proof Generation and Verification: challenge (41 B) plus proof (38 B).
  - Audit Verification: the report.
- `peak_rss_kb`: peak resident memory of the measuring process.
- `p_detect_1pct`: exact probability that C challenged blocks hit at least one of ⌈n/100⌉ corrupted blocks.

Timed regions contain only the phase itself. Generating the random data and computing the inputs of later phases are excluded.

## Running

```bash
scripts/build.sh
scripts/run_experiments.sh                 # full grid, 50 reps per point (Sec. 7.2), about 10 min on x86-64
scripts/run_experiments.sh --quick         # reduced grid, 3 reps, under 1 min
scripts/run_experiments.sh --reps 20 --out results/my-run
```

The script writes the CSV files, `environment.txt` (CPU, OS, compiler, Crypto++ version, source hash), `fig2_measured.pdf/png` and `summary.md` into the output directory.

## Reproducing on the manuscript's testbed

Table 5 assigns roles to devices: CSP on the Xeon server, Auditor and Auditee on laptops, IoT devices on Raspberry Pi 4. Each phase runs on exactly one entity, so the per-role cost is obtained by running the benchmark on the device that plays that role:

| Device | Run | Use these files |
|---|---|---|
| CSP server | `scripts/run_experiments.sh --out results/csp-xeon` | `fig2a`, `fig2b`, `phase1`, `phase6` |
| Auditee laptop / Pi | `scripts/run_experiments.sh --out results/auditee-<device>` | `fig2c`, `fig2d` |
| Auditor laptop / Pi | `scripts/run_experiments.sh --out results/auditor-<device>` | `fig2e`, `fig2f`, `phase3` |

On a Raspberry Pi 4 the full grid takes considerably longer. Use `--reps 10` for a first pass, and keep the same value on all devices.

To exercise the distributed deployment over the network (the Auditee on one machine, the Auditor on another), see `docs/DEPLOYMENT.md`. The Auditor prints the round-trip time and the bytes exchanged.

## Notes for comparing with the manuscript

- The group is secp256r1 (256-bit order). The manuscript's Sec. 7.3 numbers were for a 1024-bit ℤ_p* group with a 160-bit subgroup, so absolute times will differ.
- Proof Generation costs *s* variable-base scalar multiplications, plus *C·s* products in ℤ_p. Proof Verification costs one fixed-base scalar multiplication plus *C* products. Tag Generation costs *n·s* products and no group operations.
- Crypto++'s fixed-base precomputation for P-256 gives only a modest speed-up (about 15% in our measurements), so fixed-base and variable-base scalar multiplication have similar costs.
- Baseline curves for schemes [2] and [10] are not produced (see `docs/KNOWN_ISSUES.md`, B8).
