# postfiatd RPC layer: RPCHandler, role/permissions, command dispatch

Pinned upstream commit: `0085a1ff885d6a446369cf73a4430f75af22be55`.
All line citations were read from that pinned checkout with `grep -n` /
numbered file reads. No upstream code was executed. The harness in
`harness/model.py` is a synthetic, stdlib-only decision model of the
branch structure described below; it does not execute postfiatd and
contains no upstream code. Handler bodies, network state, ledger state
and the job queue are model inputs.

## 1. Entry points

`src/xrpld/rpc/RPCHandler.h:32-36` declares the two public functions:
`doCommand(RPC::JsonContext&, Json::Value&)` and
`roleRequired(unsigned int version, bool betaEnabled, std::string const& method)`.
`JsonContext` (`src/xrpld/rpc/Context.h:38-66`) carries the journal,
application, load charge, network ops, ledger master, resource consumer,
the resolved `Role`, coroutine, subscription pointer, API version, the
JSON params, and HTTP header data (`user`, `forwardedFor`).

Callers resolve the role before dispatch. On the websocket path,
`src/xrpld/rpc/detail/ServerHandler.cpp:471-504` computes
`required = RPC::roleRequired(...)`, then
`role = requestRole(required, port, params, remoteIp, user)`; a
`Role::FORBID` result yields an `rpcFORBIDDEN` result and `doCommand`
is not called. On the HTTP path (`ServerHandler.cpp:703-772` region),
the same pair is computed from the JSON-RPC `method` and the first
params object (or an empty object); `FORBID` yields HTTP 403, and the
resource consumer is unlimited only when `isUnlimited(role)`, otherwise
an inbound endpoint flagged as proxy only for `Role::PROXY`.

## 2. Handler table and API-version gating

`Handler` (`src/xrpld/rpc/detail/Handler.h:45-57`) is
`{name_, valueMethod_, role_, condition_, minApiVer_, maxApiVer_}` with
defaults `minApiVer_ = apiMinimumSupportedVersion` (1) and
`maxApiVer_ = apiMaximumValidVersion` (3). Version constants are in
`include/xrpl/protocol/ApiVersion.h:55-62`: invalid 0, minimum
supported 1, maximum supported 2, beta 3, maximum valid 3.

The static table `handlerArray` (`src/xrpld/rpc/detail/Handler.cpp:83-200`)
holds 72 entries; the constructor then adds two class-based handlers,
`addHandler<LedgerHandler>()` and `addHandler<VersionHandler>()`
(`Handler.cpp:248-249`), for 74 registered methods. Counted from the
pinned source: 51 `Role::USER` and 23 `Role::ADMIN`; conditions split
63 `NO_CONDITION`, 8 `NEEDS_CURRENT_LEDGER`, 2
`NEEDS_NETWORK_CONNECTION`, 1 `NEEDS_CLOSED_LEDGER`. The commented-out
`profile` entry (`Handler.cpp:148-149`) is not registered. Only
`ledger_header` (line 135) and `tx_history` (line 181) narrow their
range to API version 1 only; every other entry accepts the default
1..3 range, so version 3 reaches them only when beta is enabled (see
lookup below). `ledger` (`src/xrpld/rpc/handlers/LedgerHandler.h:63-73`)
and `version` (`src/xrpld/rpc/handlers/Version.h:49-57`) are both
`Role::USER`, `NO_CONDITION`, 1..3.

The table is a `std::multimap<std::string, Handler>`; construction
rejects a handler whose API range overlaps an existing handler of the
same name (`Handler.cpp:202-250`). Lookup
(`Handler.cpp:260-277`) first rejects `version < 1` or
`version > (betaEnabled ? 3 : 2)`, then returns the same-name entry
whose `[minApiVer_, maxApiVer_]` contains the version, else null.
`roleRequired` (`src/xrpld/rpc/detail/RPCHandler.cpp:260-269`) maps a
null lookup to `Role::FORBID` and otherwise returns the handler's
`role_`; an unknown or version-gated method therefore presents as
forbidden at the transport layer before dispatch.

## 3. Roles and permission resolution

`Role` is `{GUEST, USER, IDENTIFIED, ADMIN, PROXY, FORBID}`
(`src/xrpld/rpc/Role.h:44`). `requestRole`
(`src/xrpld/rpc/detail/Role.cpp:94-119`) resolves in strict order:

1. `isAdmin` (`Role.cpp:84-92`): remote IP inside a configured admin
   net AND admin credentials satisfied. Credential check
   (`Role.cpp:29-43`): required only when `admin_user` or
   `admin_password` is configured non-empty; when required, both
   `admin_user` and `admin_password` params must be strings exactly
   equal to the configured values. Result: `ADMIN`, regardless of the
   required role.
2. If the method requires `ADMIN` and step 1 failed: `FORBID`.
3. If the remote IP is inside a secure-gateway net: `IDENTIFIED` when
   a non-empty user string is present, else `PROXY`.
4. Otherwise `GUEST`.

`Role::USER` is a handler-table requirement level; `requestRole` never
returns it. A guest may still call USER methods: the only role gate in
dispatch is the ADMIN check in section 4. `isUnlimited`
(`Role.cpp:124-128`) is true exactly for `ADMIN` and `IDENTIFIED`;
`requestInboundEndpoint` (`Role.cpp:141-154`) gives those an unlimited
resource endpoint and everyone else an inbound endpoint with the proxy
flag set only for `PROXY`. `ipAllowed` (`Role.cpp:45-82`) converts the
remote address to a /32 (IPv4) or /128 (IPv6) network and tests subnet
membership against the configured nets of the same family.

`forwardedFor` (`Role.cpp:261-312`) prefers the `Forwarded` header
(first case-insensitive `for=` value, terminated by `,` or `;`) over
`X-Forwarded-For` (first comma-separated entry), and
`extractIpAddrFromField` (`Role.cpp:156-259`) trims spaces, strips one
pair of surrounding quotes, unwraps bracketed IPv6, and strips an
appended port from non-IPv6 values. This value feeds resource
accounting for proxy endpoints; it does not grant a role.

## 4. Dispatch: fillHandler gate order

`doCommand` (`RPCHandler.cpp:221-258`) calls `fillHandler`
(`RPCHandler.cpp:129-177`); on error it injects the error and returns
it, on success it invokes `handler->valueMethod_` through `callMethod`,
and a null method yields `rpcUNKNOWN_COMMAND`. Gate order in
`fillHandler`:

1. Backpressure: if the role is not unlimited and the job-queue count
   at `jtCLIENT` priority or higher exceeds
   `Tuning::maxJobQueueClients = 500`
   (`src/xrpld/rpc/detail/Tuning.h:64`), return `rpcTOO_BUSY`. This
   precedes even command-presence validation.
2. Neither `command` nor `method` member: `rpcCOMMAND_MISSING`.
3. Both present but unequal: `rpcUNKNOWN_COMMAND`. The command name is
   then `command` if present, else `method`.
4. Table lookup by (apiVersion, beta flag, name); null:
   `rpcUNKNOWN_COMMAND`.
5. Handler role `ADMIN` and caller role not `ADMIN`:
   `rpcNO_PERMISSION`. This is a second, independent admin gate behind
   the transport-layer `FORBID` of section 3.
6. `conditionMet(handler->condition_, context)`; non-success is
   returned unchanged.

`callMethod` (`RPCHandler.cpp:179-217`) assigns a monotonically
increasing request id, records perf-log start/finish, creates a
`jtGENERIC` load event named `cmd:<name>`, and on exception records a
perf-log error, upgrades a `feeReferenceRPC` load type to
`feeExceptionRPC`, injects `rpcINTERNAL`, and returns it.

## 5. Conditions

`Condition` (`Handler.h:38-43`) is a bitmask:
`NO_CONDITION = 0`, `NEEDS_NETWORK_CONNECTION = 1`,
`NEEDS_CURRENT_LEDGER = 2`, `NEEDS_CLOSED_LEDGER = 4`. Every gate in
`conditionMet` (`Handler.h:78-139`) tests `condition != NO_CONDITION`
rather than the specific bit, so any non-zero condition triggers all
gates, in this order:

1. Amendment-blocked: `rpcAMENDMENT_BLOCKED`.
2. UNL-blocked: `rpcEXPIRED_VALIDATOR_LIST`.
3. Operating mode below `SYNCING`: `rpcNO_NETWORK` (API 1) or
   `rpcNOT_SYNCED` (API 2+).
4. Unless standalone: validated-ledger age over
   `Tuning::maxValidatedLedgerAge` (2 minutes, `Tuning.h:65`), or
   current ledger index + 10 < valid ledger index:
   `rpcNO_CURRENT` (API 1) or `rpcNOT_SYNCED` (API 2+).
5. No closed ledger: `rpcNO_CLOSED` (API 1) or `rpcNOT_SYNCED` (API 2+).

`NO_CONDITION` methods skip all five gates, including
amendment/UNL blockage. Standalone mode skips only gate 4.

## 6. Harness results

`harness/model.py` encodes sections 2-5 as pure functions and checks
56 cases: table counts, version/beta lookup, `roleRequired` FORBID
mapping, `requestRole` precedence, credential and subnet checks,
unlimited/endpoint selection, `fillHandler` gate order (including the
500-job boundary and permission-before-condition), `conditionMet`
order and API-1/API-2 error split (including the 2-minute and
+10-ledger boundaries and the non-specific-bit behaviour), `doCommand`
null-method/exception outcomes, and forwarded-for extraction.

Unedited output is in `logs/harness.log` and `logs/harness.json`:
passed 56/56, sha256
`79f014eea03a59b02416ebe10eca579317cc5bbb0be4b77b8664dbcaf85dec07`
(full digest of the JSON payload, printed by the harness itself).
Synthetic model; does not execute postfiatd.

## 7. Verification

- `scripts/verify-upstream-pin.sh <checkout>` checks SHA-256 digests
  and anchor lines for the 12 cited upstream files; reads text only.
- `MANIFEST.sha256` covers the 7 evidence files in this directory;
  `sha256sum -c MANIFEST.sha256` must report 7 OK, and a one-byte
  change to any covered file must make it fail.
- `clean-clone-transcript.txt` records a clean-clone rerun producing
  byte-identical `harness.json` and `harness.log`.
