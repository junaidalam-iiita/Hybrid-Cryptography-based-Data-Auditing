# Running the entities on separate machines

The `fogaudit` binary has one subcommand per entity action. State is kept in files whose formats are the protocol's wire formats (`src/messages.cpp`), so any file can be copied between machines.

## 1. CSP (data owner)

```bash
fogaudit csp-setup --sectors 100 --params-out params.bin --secret-out csp_secret.bin
fogaudit csp-tag   --params params.bin --secret csp_secret.bin --input sensor_data.bin \
                   --file-out auditee_file.bin --tags-out auditor_tags.bin
```

Copy `params.bin` and `auditee_file.bin` to the Auditee, and `auditor_tags.bin` to the Auditor. Keep `csp_secret.bin` (mode 0600) and a copy of `auditor_tags.bin` on the CSP.

## 2. Auditee (storage node), TCP mode

```bash
fogaudit auditee-serve --params params.bin --file auditee_file.bin --port 7400
```

The node answers every challenge frame on a connection with a proof frame. Without `--once` it keeps accepting connections.

## 3. Auditor, TCP mode

```bash
fogaudit auditor-audit --tags auditor_tags.bin --host <auditee-ip> --port 7400 \
                       --size 200 --rounds 10 --report report.bin
```

For each round it prints the verdict and the round-trip time, and at the end it prints the bytes sent and received (frames carry a 4-byte length prefix). Each round is appended to `report.bin`.

## 4. CSP, Audit Verification

Copy `report.bin` to the CSP, then run:

```bash
fogaudit csp-audit-verify --tags auditor_tags.bin --report report.bin
```

## File mode (no network)

```bash
fogaudit auditor-challenge --size 200 --out chal.bin [--entropy <hex public randomness>]
fogaudit auditee-prove --params params.bin --file auditee_file.bin --challenge chal.bin --out proof.bin
fogaudit auditor-verify --tags auditor_tags.bin --challenge chal.bin --proof proof.bin --report report.bin
```

Exit codes: 0 means success or ACCEPT, 2 means REJECT, 1 means error.

## Security note

TCP mode carries no authentication or encryption, because the manuscript specifies none. Use it only on a trusted test network. See `docs/ASSUMPTIONS.md` and `docs/KNOWN_ISSUES.md`.
