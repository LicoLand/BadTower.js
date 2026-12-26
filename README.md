# BadTower.js

An invitation-gated opaque mailbox relay on Cloudflare Workers: one
Worker in front of one SQLite-backed Durable Object class (`Mailbox`),
one permanent mailbox per mailbox id. Undelivered packets never expire —
a stored packet leaves only on the recipient's settle or on revocation.

The protocol-neutral core (`packages/station-core`) serves a native
Reserve → Submit → Claim → Settle HTTP contract and Pactium-backed
`BlindRoomStore` on its own; the Cordinary compatibility plugin
(`packages/plugin-cordinary`) implements both the `cordinary.mailbox.v1`
and `cordinary.room.v1` WebSocket listeners; `apps/station` composes
them into the deployable Worker.

## Properties

- **Opaque**: the Worker routes 32-byte delivery handles to mailboxes; it
  never sees plaintext, identities, sessions or sizes beyond packet bytes.
- **Invitation-gated**: a mailbox exists after the first valid `btm1`
  admission credential binds. Credentials are minted offline by
  `scripts/station.mjs`; the only operator endpoint is `POST /v1/revoke`,
  which verifies a fixed-size offline-HMAC body.
- **Idle cost**: hibernatable WebSockets — client pings never wake the
  object, so an idle connection costs zero requests and zero object time.

## Deploy to Cloudflare

```sh
npm ci
npm run station -- init --dir <private-dir>
npm run station -- cloudflare-deploy --dir <private-dir> [--domain <name>]
```

`init` creates the 32-byte station key, the metrics-only key and
`.dev.vars` in your private directory; `cloudflare-deploy` uploads
them as the `BADTOWER_STATION_KEY` and `BADTOWER_METRICS_KEY` secrets
and deploys the Worker in one step.

Or deploy with the button:

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/LicoLand/BadTower.js)

The button flow requires both `BADTOWER_STATION_KEY` and
`BADTOWER_METRICS_KEY` secrets (each a 32-byte base64url string —
`station init` generates both).

Or run it self-hosted in the container: see `docs/OPERATIONS.md`.

## Wire (summary)

Native: `https://<station>/v1/native/{reserve,submit,claim,settle}` with
`Authorization: Bearer btm1.<…>` and fixed binary bodies. The native
contract is version `1.0`; `GET /v1/native/version` returns
`major(u16) ‖ minor(u16) ‖ revision(u16) ‖ reserved(u16)`. Cordinary:
`wss://<station>/v1/mailbox` with `Sec-WebSocket-Protocol:
cordinary.mailbox.v1`; frames are deterministic-CBOR closed maps:
CHALLENGE/HELLO/READY, SEND/RESULT, DELIVER/ACK, DRAINED. Full contracts
in `docs/API.md`; contract change rules in `docs/NATIVE-CONTRACT.md`;
semantics in `ARCHITECTURE.md`.

## Operations

`npm run station -- <command>`: `init`, `invite`, `revoke`, `tls`,
`cloudflare-deploy`, `docker-deploy`, `health`. Private material stays in
an operator directory you pass with `--dir`; nothing private is tracked.
See `docs/OPERATIONS.md`.

## Development

```sh
npm ci
npm run check   # version + typecheck + script lint + generated types + vitest + wrangler dry-run
```

`npm run interop` runs the two-endpoint Cordinary (`cordinary.mailbox.v1`)
scenario against a local Station; it needs the published `cordinary-client 0.2.0` binary and
`openssl`. CI runs the same script.

## Documentation

Start with `docs/PRODUCT.md`, `docs/CONTEXT.md` and `docs/STATUS.md`.
The wire contract is `docs/API.md`; its version and change rules are
`docs/NATIVE-CONTRACT.md`. Cost and abuse/capacity documentation are in
`docs/`.

License: AGPL-3.0-or-later. See `SECURITY.md` for disclosure.
