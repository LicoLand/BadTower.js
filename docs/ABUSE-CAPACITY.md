# Abuse and capacity boundaries

This document describes the abuse model, implemented bounds, and
Cloudflare billing effects of BadTower.js.

## The threat model

Any party holding a valid `btm1` admission credential can submit packets
to any bound mailbox whose 16-byte id it knows, without binding that
mailbox or knowing its subject, content, or owner.

That is intentional routing behavior: Submit does not require ownership
of the target mailbox so a sender can reach a recipient it does not
control.

## Assumptions

- Mailbox ids are 16 random bytes minted by the operator. They are not
  enumerable from the Station; an attacker must obtain one out of band or
  guess it. This document does not assume secrecy of a handle once a
  legitimate peer has it.
- A delivery handle is 32 bytes: mailbox id (16) plus a plugin-owned tag
  (16). The Station routes only by the mailbox id.
- Packets are 1 to 524288 bytes. The Station does not inspect content.
- The Station has no per-sender identity. The admission credential proves
  only that the Station key signed a mailbox id and a first-bind deadline;
  it does not prove a person, endpoint, or application.
- Permanent storage means an accepted packet remains until Settle or
  Revocation. There is no expiry, polling, alarm, or background sweep.

## Implemented bounds

- **Per-mailbox measured capacity**: Submit inserts inside a transaction
  and evaluates the measured post-insert `ctx.storage.sql.databaseSize`
  against `BADTOWER_MAILBOX_CAPACITY_BYTES` (so row overhead and SQLite
  page growth are counted in real bytes). Exceeding the bound rolls back
  and answers transient `mailboxFull`; a platform `SQLITE_FULL` maps to
  the same fail-closed transient answer.
- **Plan-aware startup ceiling**: `BADTOWER_PLAN` (`free`/`paid`)
  validates `BADTOWER_MAILBOX_CAPACITY_BYTES` against the platform's
  per-object ceiling (1 GB free, 10 GB paid) at startup and refuses to
  run if configured above it.
- **Connection and in-flight bounds**: one live connection per mailbox
  and a 16-packet in-flight delivery window bound each WebSocket session.
- **Operator revocation**: `POST /v1/revoke` verifies an offline
  `btr1` HMAC body, deletes all stored packets in the mailbox, closes
  live sockets, and permanently prevents re-binding.
- **Aggregate cost meters**: `GET /v1/metrics` exports per-isolate
  request, duration, SQLite row, and stored-byte aggregates with closed
  `operation`, `direction`, and `plan` labels only.

## Abuse scenarios

### 1. Mailbox stuffing

An admitted sender submits maximum-size packets to a target mailbox until
it answers `mailboxFull` (transient). Legitimate senders then also
receive `mailboxFull`, and the recipient cannot receive new packets until
it claims and settles. The sender learns only accepted/rejected/transient
and the failure class; it does not learn content, subject, or owner.

Impact: availability of one mailbox; no confidentiality loss.

### 2. Storage cost amplification

An admitted sender spreads packets across known mailbox ids. Every
accepted packet becomes stored data and a row write; every claim/settle
adds reads and writes. Because storage is permanent, stored bytes remain
billed until Settle or Revocation.

Impact: recurring storage usage until settled or revoked; free-plan
accounts hit the 5 GB total Durable Object storage limit and fail closed.

### 3. Connection and request amplification

One live connection per mailbox and a 16-packet in-flight window bound a
single socket. An admitted party can still open connections to its own
mailboxes or send many small submits, consuming requests, rows, and
active duration.

### 4. What is not a threat here

- The Station cannot read plaintext, so packet content is not an abuse
  surface for the core.
- Mailbox ids are random; there is no directory to enumerate.
- Revocation is operator-only and HMAC-verified; an admitted sender
  cannot revoke another mailbox.
- A Station signal is not evidence; an attacker cannot turn `accepted`
  into a claim that a person received or approved anything.

## Cloudflare billing impact

Every accepted packet has four billable effects:

1. **Worker request** — the inbound `/v1/native/submit` or WebSocket
   message that carries it.
2. **Durable Object request** — the RPC session into the target mailbox
   (`submit`) or the WebSocket message that drives it.
3. **Row write** — the `INSERT` into `packet`.
4. **Stored data** — the packet row and SQLite overhead, billed monthly
   until Settle or Revocation.

Claim adds Worker and DO requests plus row reads; Settle adds Worker and
DO requests plus row writes (deletes count as rows written). A filled
mailbox therefore costs storage every month even when nobody connects.
The exact rates and included allowances are in `COST.md`; they are not
duplicated here so there is one source of truth.

## Non-goals

- No content inspection, no sender identity, no reputation score, no
  address book.
- No automatic expiry of undelivered packets. Reclaiming storage is an
  explicit Settle or Revocation.
