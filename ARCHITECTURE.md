# Architecture

BadTower.js is a permanent-mailbox relay with three ownership layers:

- `packages/station-core` — the protocol-neutral core: admission
  credential verification, the per-mailbox store, and the native HTTP
  binding. Core never imports, loads or executes plugin code, never
  stores protocol descriptors or plugin-specific state, and never widens
  its contract for one listener.
- `packages/plugin-cordinary` — the Cordinary compatibility plugin: the
  `cordinary.mailbox.v1` (`/v1/mailbox`) and `cordinary.room.v1`
  (`/v1/rooms/<roomId>`) WebSocket listeners, subprotocol checks,
  canonical CBOR frame codecs, Ed25519 / epoch-blind-token handshakes,
  and close codes. It drives the core store APIs and reaches nothing
  beneath them.
- `apps/station` — the deployable Worker (`src/worker.ts`) and the
  composed SQLite Durable Object classes `Mailbox` (`src/mailbox.ts`)
  and `BlindRoom` (`src/room.ts`), the only place that wires core and
  plugin together.

## Trust split

- **Worker (edge)**: terminates TLS, refuses non-https requests
  (`BADTOWER_ALLOW_PLAINTEXT` opts in for local development only),
  verifies the `btm1` admission credential (HMAC-SHA256 under
  `BADTOWER_STATION_KEY`, constant-time compare) and forwards verified
  requests. `POST /v1/revoke` verifies a separate `btr1`-domain HMAC
  body and calls `revoke()`.
- **Mailbox DO (per mailbox id)**: the core `MailboxStore` owns the
  SQLite tables `meta` (bound opaque subject identifier, revoked flag,
  the transport the mailbox bound through), `alloc` (durable
  non-reusing packet sequence) and `packet` (sequence, handle, body).
  The plugin session owns the WebSocket attachments; all session state
  lives there, so the object hibernates freely. Core and plugin share
  no tables.
- **Offline minting**: `scripts/station.mjs` creates credentials —
  `btm1.<base64url>` = mailboxId ‖ notAfter ‖ HMAC(key, "btm1" ‖ …), and
  the revoke body = mailboxId ‖ HMAC(key, "btr1" ‖ mailboxId). `notAfter`
  bounds only the first binding; a bound subject stays admitted until
  revocation.

## Semantics

- A mailbox exists after the first successful binding stores ONE
  fixed-size opaque subject identifier supplied by the caller — the core
  does not know it is an Ed25519 key; a different identifier thereafter
  is refused (the Cordinary listener surfaces this as close code 4003).
- The native contract is Reserve → Submit → Claim → Settle over fixed
  opaque binary fields (`/v1/native/…`, same `btm1` admission), plus
  health, capacity, contract version and revocation. It works with no
  plugin installed. The contract version is `1.0`, queried at
  `GET /v1/native/version` and governed by `docs/NATIVE-CONTRACT.md`.
- Delivery is at-least-once with a 16-packet in-flight window; settle
  deletes the row. Unsettled packets replay in sequence order. When
  nothing is stored and nothing is in flight, the listener signals
  drained. Sequences come from a durable, non-reusing allocator bumped
  inside the packet transaction, starting above every sequence a
  pre-allocator mailbox could have issued, and the listener settles
  only sequences it delivered on the live connection — a delayed,
  retried or forged settle can never remove a newer packet.
- Recipient operations are scoped to the binding transport: the first
  binding records whether the mailbox bound natively or through a
  compatibility listener. A listener-bound mailbox answers 403 to
  native claim, settle and capacity — the `btm1` credential alone is
  not the bound owner — and a natively bound mailbox refuses the
  listener's session before READY. A mailbox bound before records
  existed carries no transport: submissions and recipient operations
  refuse on both surfaces until a verified re-bind records one,
  preserving the queued packets. Submit stays open cross-transport
  for every receivable mailbox.
- Submit targets any mailbox id (the first 16 handle bytes); the store
  rejects unbound/revoked mailboxes and answers transient mailboxFull
  when the measured `ctx.storage.sql.databaseSize` after the insert
  would exceed `BADTOWER_MAILBOX_CAPACITY_BYTES` — the insert runs in a
  transaction so row overhead and page growth are judged on real bytes,
  and a platform `SQLITE_FULL` maps to the same transient answer.
- `BADTOWER_PLAN` (`free`/`paid`, default `free`) selects the platform
  limit set validated at startup (per-object 1 GB / 10 GB); a mailbox
  capacity above the plan's per-object limit refuses to run.
- Every Worker request and mailbox operation feeds the aggregate cost
  meters exported to the operator at `GET /v1/metrics` (station-key or
  metrics-only bearer): request, duration, row and storage aggregates
  by `operation`
  and `plan` only — never a mailbox id, handle, subject or content.
- The Cordinary (`cordinary.mailbox.v1`) listener admits one live connection per mailbox: a new
  READY supersedes older ready sockets (4000). Revocation deletes
  everything and closes sockets (4001).
- Frame errors: text frames, non-canonical CBOR, unknown/duplicate
  labels, out-of-range sizes, trailing bytes → close 1002; state or
  limit violations and bad signatures → 1008.

## Cost shape

Idle connected devices cost no Durable Object duration: the object
hibernates, WebSocket Ping/Pong never reaches it, and there are no
alarms, no polling, no leases and no rate-limit buckets. That is a
compute statement, not a total-cost statement. Storage is a separate
meter: a bound mailbox has a SQLite database even when empty (about 12 KB
on Cloudflare's published figure), and every stored packet is billed
until Settle or Revocation. Request, duration, row and storage formulas
are in `docs/COST.md`; abuse and capacity bounds are in
`docs/ABUSE-CAPACITY.md`.
