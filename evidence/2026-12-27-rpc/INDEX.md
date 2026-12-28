# Index: 2026-12-27-rpc

Technical subject: postfiatd RPC layer (RPCHandler, role/permissions,
command dispatch) at pinned commit
`0085a1ff885d6a446369cf73a4430f75af22be55`.

- `REPORT.md` - handler table, role resolution, dispatch gate order,
  condition gates, with pinned line citations.
- `harness/model.py` - synthetic stdlib-only decision model; does not
  execute postfiatd. Run: `python3 harness/model.py /tmp/harness.json`
- `logs/harness.json`, `logs/harness.log` - unedited harness output:
  passed 56/56, sha256
  `79f014eea03a59b02416ebe10eca579317cc5bbb0be4b77b8664dbcaf85dec07`.
- `scripts/verify-upstream-pin.sh` - digest and anchor-line check of
  the 12 cited upstream files against a read-only checkout:
  `bash scripts/verify-upstream-pin.sh /path/to/postfiatd-checkout`
- `clean-clone-transcript.txt` - clean-clone rerun record,
  byte-identical outputs.
- `MANIFEST.sha256` - SHA-256 manifest of the 7 files above
  (excluding itself): `sha256sum -c MANIFEST.sha256`
