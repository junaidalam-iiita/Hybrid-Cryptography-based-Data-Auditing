#!/usr/bin/env bash
# End-to-end test of the fogaudit CLI: file mode for every entity, then TCP mode.
set -euo pipefail
BIN="$1"
W="$(mktemp -d)"
trap 'kill ${SRV:-0} 2>/dev/null || true; rm -rf "$W"' EXIT
cd "$W"

head -c 50000 /dev/urandom > data.bin

"$BIN" csp-setup --sectors 16 --params-out params.bin --secret-out secret.bin
"$BIN" csp-tag --params params.bin --secret secret.bin --input data.bin \
       --file-out auditee_file.bin --tags-out tags.bin
[ "$(stat -c %a secret.bin)" = "600" ] || { echo "secret file not 0600"; exit 1; }

# file mode: three honest rounds
for r in 1 2 3; do
  "$BIN" auditor-challenge --size 20 --out chal.bin --entropy 0a0b0c
  "$BIN" auditee-prove --params params.bin --file auditee_file.bin --challenge chal.bin --out proof.bin
  "$BIN" auditor-verify --tags tags.bin --challenge chal.bin --proof proof.bin --report report.bin
done
"$BIN" csp-audit-verify --tags tags.bin --report report.bin
"$BIN" info --file report.bin | grep -q "rounds=3"

# a corrupted copy must be rejected when every block is challenged
python3 - "$W/auditee_file.bin" <<'PY'
import sys
p=sys.argv[1]; b=bytearray(open(p,'rb').read()); b[100]^=0xFF; open(p+'.bad','wb').write(b)
PY
N=$("$BIN" info --file auditee_file.bin | sed -n 's/.*n=\([0-9]*\).*/\1/p')
"$BIN" auditor-challenge --size "$N" --out chal_all.bin
"$BIN" auditee-prove --params params.bin --file auditee_file.bin.bad --challenge chal_all.bin --out bad.bin
set +e
"$BIN" auditor-verify --tags tags.bin --challenge chal_all.bin --proof bad.bin
rc=$?
set -e
[ "$rc" -eq 2 ] || { echo "expected REJECT (exit 2), got $rc"; exit 1; }

# TCP mode on an ephemeral port
"$BIN" auditee-serve --params params.bin --file auditee_file.bin --port 0 --port-file port.txt --once &
SRV=$!
for _ in $(seq 1 100); do [ -s port.txt ] && break; sleep 0.05; done
PORT=$(cat port.txt)
"$BIN" auditor-audit --tags tags.bin --host 127.0.0.1 --port "$PORT" --size 20 --rounds 4 --report tcp_report.bin
wait "$SRV"
"$BIN" csp-audit-verify --tags tags.bin --report tcp_report.bin
echo "cli_end_to_end: OK"
