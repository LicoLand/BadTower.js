# Status

Last updated: 2026-12-25. Source version: `0.0.0-preview.0`
(`package.json`; see `CHANGELOG.md`). Native contract version: `1.0`
(`GET /v1/native/version`).

This file separates six questions that are often collapsed into one
"done" claim: what the product intends, what is implemented, what was
actually verified, what is released, what is supported, and what is
operated. A later section being weak does not invalidate an earlier one,
and an earlier section being strong does not prove a later one.

## 1. 意图 (Intent)

BadTower.js is a protocol-neutral, invitation-gated communication
Station: one permanent mailbox per mailbox id, opaque packets stored
until the recipient settles them or the operator revokes the mailbox.
The Station is untrusted infrastructure. It is not an identity provider,
a trust authority, a protocol implementation, or a client. Its native
contract is complete without any compatibility plugin, and plugins are
separately packaged listeners that drive the contract through the core's
published API.

The product boundary is stated in `PRODUCT.md`; terminology and
ownership are in `CONTEXT.md`. The intended invariants are protocol
neutrality, opacity, permanent storage, bounded resources, fail-closed
overload, and plugin isolation.

## 2. 实现 (Implementation)

Implemented in this repository:

- `packages/station-core` — admission credentials, per-mailbox SQLite
  store, native HTTP binding, Pactium-backed `BlindRoomStore`, health,
  capacity, revocation, contract version query.
- `packages/plugin-cordinary` — the Cordinary `cordinary.mailbox.v1`
  and `cordinary.room.v1` WebSocket listeners: canonical CBOR frames,
  Ed25519 challenge/hello and blind-token room admission, SEND/RESULT,
  DELIVER/ACK, DRAINED, room append/sync/snapshot, close codes,
  hibernatable sockets.
- `apps/station` — the deployable Worker and the composed `Mailbox` and
  `BlindRoom` Durable Objects; the only place core and plugin are wired
  together.
- `scripts/station.mjs` — offline key/invitation/TLS/deploy CLI.
- `scripts/check-version.mjs` — single version source check.
- `scripts/interop.mjs` — local two-endpoint interop harness.
- Native contract version `1.0`, served at `GET /v1/native/version` and
  documented in `API.md` and `NATIVE-CONTRACT.md`.
- Implementation-neutral native-contract conformance cases
  (`test/conformance/*.json`, format in `test/conformance/README.md`)
  driven against the core harness.
- Plan-aware limits: `BADTOWER_PLAN` selects the explicit Free/Paid
  platform ceilings; mailbox capacity above the plan's per-object
  limit refuses to run.
- Measured capacity accounting: submit judges the post-insert
  `databaseSize` inside a transaction (row overhead and page growth
  counted), and `SQLITE_FULL` maps to the transient `mailbox-full`.
- Aggregate cost meters at `GET /v1/metrics` (station-key or
  metrics-only bearer): Worker/DO requests, DO active duration, SQLite
  rows read/written and stored bytes, labelled only by
  `operation`/`direction`/`plan`.

Not implemented in this repository:

- Any compatibility listener beyond `cordinary.mailbox.v1` and `cordinary.room.v1`.
- Multi-node clustering, replication, failover, or a runtime plugin host.

## 3. 验证 (Verification)

Local verification checks available in this repository:

| Check | Command | Scope |
| --- | --- | --- |
| Version source | `npm run check:version` | Verifies `0.0.0-preview.0` matches across root manifest, 3 workspace manifests, lockfile and CHANGELOG |
| TypeScript | `npm run typecheck` | Typechecks source and test projects |
| Native contract | `npm run test:core` | Native suite plus the 16 data-file conformance cases from `test/conformance/` |
| Full repository check | `npm run check` | Version, typecheck, script syntax, generated types, all tests, wrangler dry-run |
| Two-endpoint interop | `node scripts/interop.mjs` | Local HTTPS two-endpoint scenario with `cordinary-client 0.2.0` and `wrangler dev --local` |

Not verified: Cloudflare invoice amounts, a production deployment, or
free-plan limit behavior under load.

## 4. 发布 (Release)

- The only version source is the root `package.json` version,
  `0.0.0-preview.0`. Workspace manifests and `package-lock.json` must
  match it; `CHANGELOG.md` must contain exactly one matching heading.
  The bump procedure is in `VERSIONING.md`.
- There is **no tagged release, no published image, and no hosted
  deployment** claimed by this repository state. The version is a source
  identifier, not a release artifact.
- The native contract version (`1.0`) is independent of the package
  version. Its change rules are in `NATIVE-CONTRACT.md`.

## 5. 支持 (Support)

- Scope: the native contract, the `cordinary.mailbox.v1` listener, the
  Worker composition, the operator CLI and the documented checks.
- No SLA, no availability target, no compatibility guarantee beyond the
  documented contract and `cordinary.mailbox.v1` listener.
- Security disclosure: see `SECURITY.md`. Do not put secrets, invitation
  tokens, mailbox ids, packet bodies, or private deployment data in an
  issue.

## 6. 运营 (Operations)

- Deployment paths: Cloudflare Worker (`station cloudflare-deploy`),
  self-hosted Docker (`station docker-deploy`), and local TLS
  (`wrangler dev --local` with a private CA). See `OPERATIONS.md`.
- `wrangler.jsonc` sets `observability.enabled: false` and
  `logs.enabled: false`. There is no per-mailbox inventory. Aggregate
  cost meters are exported at `GET /v1/metrics` for the holder of the
  station key or the metrics-only key.
- Cost inputs and formulas are documented in `COST.md`; no invoice,
  spend forecast, or free-tier guarantee is claimed.
- Per-mailbox measured capacity, the 16-packet in-flight window, one
  live socket per mailbox, and `btm1` admission are enforced; see
  `ABUSE-CAPACITY.md`.
