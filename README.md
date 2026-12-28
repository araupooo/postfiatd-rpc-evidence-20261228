# postfiatd RPC layer: RPCHandler, role/permissions, command dispatch

Pinned upstream commit: `0085a1ff885d6a446369cf73a4430f75af22be55`.

Contents:

- `evidence/2026-12-27-rpc/REPORT.md` - handler table (74 methods:
  51 USER, 23 ADMIN), API-version gating, `requestRole` precedence,
  `fillHandler` dispatch gate order, `conditionMet` gates, with pinned
  line citations.
- `evidence/2026-12-27-rpc/harness/model.py` - synthetic stdlib-only
  decision model of that branch structure. It does not execute
  postfiatd and contains no upstream code.
- `evidence/2026-12-27-rpc/logs/` - unedited harness output:
  passed 56/56, sha256
  `79f014eea03a59b02416ebe10eca579317cc5bbb0be4b77b8664dbcaf85dec07`.
- `evidence/2026-12-27-rpc/scripts/verify-upstream-pin.sh` - verifies
  a read-only checkout against the pinned commit by file digest and
  anchor line.
- `evidence/2026-12-27-rpc/MANIFEST.sha256` - manifest of the 7
  evidence files.
- `ci-evidence.md` - CI workflow description and local rerun record.

Run:

```sh
python3 evidence/2026-12-27-rpc/harness/model.py /tmp/harness.json
diff evidence/2026-12-27-rpc/logs/harness.json /tmp/harness.json
cd evidence/2026-12-27-rpc && sha256sum -c MANIFEST.sha256
bash evidence/2026-12-27-rpc/scripts/verify-upstream-pin.sh /path/to/postfiatd-checkout
```
