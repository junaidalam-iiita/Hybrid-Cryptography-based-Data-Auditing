#!/usr/bin/env bash
# Five-minute walkthrough: all entities on one machine, using the CLI.
set -euo pipefail
BIN="${BIN:-$(cd "$(dirname "$0")/.." && pwd)/build/fogaudit}"
W="$(mktemp -d)"; cd "$W"; echo "working in $W"

head -c 200000 /dev/urandom > sensor_data.bin                       # IoT data at the CSP
"$BIN" csp-setup --sectors 50 --params-out params.bin --secret-out csp_secret.bin   # Phase 1
"$BIN" csp-tag --params params.bin --secret csp_secret.bin --input sensor_data.bin \
               --file-out auditee_file.bin --tags-out auditor_tags.bin              # Phase 2

for round in 1 2 3; do
  "$BIN" auditor-challenge --size 20 --out chal.bin                                 # Phase 3
  "$BIN" auditee-prove --params params.bin --file auditee_file.bin \
                       --challenge chal.bin --out proof.bin                         # Phase 4
  "$BIN" auditor-verify --tags auditor_tags.bin --challenge chal.bin \
                        --proof proof.bin --report report.bin                       # Phase 5
done
"$BIN" csp-audit-verify --tags auditor_tags.bin --report report.bin                # Phase 6

echo; echo "Same protocol, in-process simulation with a corrupted storage node:"
"$BIN" simulate --n 2000 --s 50 --C 460 --rounds 5 --corrupt 20
