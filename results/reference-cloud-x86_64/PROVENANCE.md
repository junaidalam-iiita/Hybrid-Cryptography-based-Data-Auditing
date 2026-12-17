# Provenance of this results set

- Measured on a shared cloud VM (see `environment.txt`), not on the
  manuscript's testbed. Do not report these numbers as testbed measurements.
- `environment.txt` records the hash of the measured source tree
  (`source_sha256: 04b605a9…63b27d3`). The tree in this repository differs
  from it by a single comment line (the first line of
  `include/fogaudit/protocol.hpp`), so the compiled code is identical.
- To verify, restore that comment in a temporary copy and recompute the hash.
  The output should be the value in `environment.txt`:

  ```bash
  T=$(mktemp -d) && cp -r CMakeLists.txt include src apps bench "$T" && cd "$T" &&
  sed -i '1s/.*/\/\/ The six protocol phases of Section 5, implemented exactly as published/' include/fogaudit/protocol.hpp &&
  find CMakeLists.txt include src apps bench -type f | LC_ALL=C sort | xargs sha256sum | sha256sum
  ```
