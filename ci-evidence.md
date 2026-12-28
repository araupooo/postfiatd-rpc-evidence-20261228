# CI evidence

Workflows:

- `.github/workflows/ci.yml` - reruns the harness and diffs both
  outputs byte-for-byte against `logs/`, checks the passed count and
  full JSON digest, verifies `MANIFEST.sha256`, clones postfiatd,
  checks out pinned commit
  `0085a1ff885d6a446369cf73a4430f75af22be55`, runs
  `bash evidence/2026-12-27-rpc/scripts/verify-upstream-pin.sh` on it,
  and repeats the harness rerun from a clean clone of this repository.
- `.github/workflows/tamper-abort.yml` - appends one byte to a copy of
  `REPORT.md` and requires `sha256sum -c MANIFEST.sha256` to fail.

Local rerun record (2026-12-27):

- Harness: passed 56/56, sha256
  `79f014eea03a59b02416ebe10eca579317cc5bbb0be4b77b8664dbcaf85dec07`.
- Upstream pin script against the pinned checkout:
  `PIN VERIFICATION PASSED` (12 file digests, 17 anchor lines).
- Manifest: 7 OK. One-byte tamper copy: manifest check exit 1.
- Clean clone rerun: `harness.json` and `harness.log` byte-identical
  (see `evidence/2026-12-27-rpc/clean-clone-transcript.txt`).

Synthetic model; does not execute postfiatd.
