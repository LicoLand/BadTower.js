/**
 * Multi-party `cordinary.room.v1` blind-room suite against the real composed
 * `BlindRoom` Durable Object (`pactium/storage/do-sqlite` in `workerd`):
 *
 * - 3 participants (Alice, Bob, Carol) connect over hibernatable WebSockets
 *   (`GET /v1/rooms/<roomIdHex>`, `Sec-WebSocket-Protocol: cordinary.room.v1`)
 * - Edge verification of HMAC-SHA256 epoch blind write tokens (blocking
 *   forged tokens without knowing author identity or holding decryption keys)
 * - Causal Hash-DAG parent checks (rejecting missing parents / forks)
 * - Broadcast delivery + `ROOM_SYNC_REQ` catch-up + `ROOM_ACK`
 * - End-compacted encrypted snapshot with `(prevStateRoot, deltaMerkleRoot,
 *   nextStateRoot)` consistency proof + `2-of-3` ML-DSA-87 quorum signature
 *   (rejecting tampered roots and under-quorum commits)
 * - Direct DO SQLite inspection proving 0% plaintext leakage
 * - Bounded-label metrics check proving 0 room IDs or secrets in `/v1/metrics`
 */
import { env, runInDurableObject, SELF } from "cloudflare:test";
import { createCipheriv, createHmac, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  PACTIUM_CRYPTO_SUITE,
  PACTIUM_SIGNATURE_ALGORITHM,
  bytesToHex,
  canonicalString,
  concatBytes,
  encodeStandardBase64,
  generateMlDsa87KeyPair,
  hmacSha256Bytes,
  sha256Bytes,
  signMlDsa87,
  utf8Encode,
  type EligibleSigner,
} from "pactium";
import {
  computeBinaryDagEventHash,
  computeBinaryMerkleRoot,
  computeBinaryNextStateRoot,
} from "@badtower/station-core";
import {
  CORDINARY_ROOM_TOKEN_DOMAIN,
  ROOM_FAILURE_CLASS,
  ROOM_OUTCOME,
  ROOM_SUBPROTOCOL,
  decodeRoomStationFrame,
  encodeRoomClientFrame,
  type RoomStationFrame,
} from "@badtower/plugin-cordinary";

const stationKey = () => Buffer.from(env.BADTOWER_STATION_KEY, "base64url");

function invite(mailboxId: Buffer): string {
  const notAfter = Buffer.alloc(8);
  notAfter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000) + 3600));
  const mac = createHmac("sha256", stationKey())
    .update(Buffer.concat([Buffer.from("btm1"), mailboxId, notAfter]))
    .digest();
  return `btm1.${Buffer.concat([mailboxId, notAfter, mac]).toString("base64url")}`;
}

function u64be(value: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), false);
  return out;
}

function deriveRoomBlindToken(
  writeTokenKey: Uint8Array,
  roomIdHex: string,
  epoch: number,
  stateRoot: Uint8Array,
): Uint8Array {
  const input = concatBytes(
    CORDINARY_ROOM_TOKEN_DOMAIN,
    utf8Encode(roomIdHex),
    new Uint8Array([0]),
    u64be(epoch),
    stateRoot,
  );
  return hmacSha256Bytes(writeTokenKey, input);
}

type Msg = { type: "frame"; data: RoomStationFrame } | { type: "close"; code: number };

function frameQueue() {
  const queue: Msg[] = [];
  let resolve: ((m: Msg) => void) | null = null;
  const take = (): Promise<Msg> =>
    queue.length > 0 ? Promise.resolve(queue.shift()!) : new Promise((r) => { resolve = r; });
  return {
    queue,
    take,
    push(m: Msg) {
      if (resolve) {
        const fn = resolve;
        resolve = null;
        fn(m);
      } else {
        queue.push(m);
      }
    },
  };
}

async function connectRoom(
  roomId: Uint8Array,
  token: string,
  epoch: number,
  stateRoot: Uint8Array,
  blindToken: Uint8Array,
) {
  const roomIdHex = bytesToHex(roomId);
  const res = await SELF.fetch(`https://station.test/v1/rooms/${roomIdHex}`, {
    headers: {
      Upgrade: "websocket",
      "Sec-WebSocket-Protocol": ROOM_SUBPROTOCOL,
      Authorization: `Bearer ${token}`,
    },
  });
  expect(res.status).toBe(101);
  expect(res.headers.get("Sec-WebSocket-Protocol")).toBe(ROOM_SUBPROTOCOL);
  const ws = res.webSocket!;
  const events = frameQueue();
  ws.addEventListener("message", (event) => {
    void (async () => {
      const buf = event.data instanceof Blob ? await event.data.arrayBuffer() : (event.data as ArrayBuffer);
      events.push({ type: "frame", data: decodeRoomStationFrame(new Uint8Array(buf)) });
    })();
  });
  ws.addEventListener("close", (e) => events.push({ type: "close", code: e.code }));
  ws.accept();
  ws.send(
    encodeRoomClientFrame({
      kind: "room_hello",
      roomId,
      epoch,
      stateRoot,
      blindToken,
    }),
  );
  const first = await events.take();
  return { ws, events, first };
}

function buildWrappedSnapshotEnvelope(
  domain: string,
  core: Record<string, unknown>,
  signers: Array<{ keyId: string; publicKey: Uint8Array; secretKey: Uint8Array }>,
) {
  const signingInput = utf8Encode(`${domain}\0${canonicalString(core)}`);
  return {
    v: 1,
    cryptoSuite: PACTIUM_CRYPTO_SUITE,
    domain,
    core,
    signatures: signers.map((s) => ({
      alg: PACTIUM_SIGNATURE_ALGORITHM,
      keyId: s.keyId,
      pubkey: encodeStandardBase64(s.publicKey),
      sig: encodeStandardBase64(signMlDsa87(signingInput, s.secretKey)),
    })),
  };
}

describe("cordinary.room.v1 BlindRoom Durable Object", () => {
  it("runs a 3-party blind room with blind-token gating, Hash-DAG sync, 2-of-3 quorum snapshot, and 0% plaintext leakage", async () => {
    const roomId = new Uint8Array(randomBytes(32));
    const roomIdHex = bytesToHex(roomId);
    const writeTokenKey = new Uint8Array(randomBytes(32));
    const initialStateRoot = new Uint8Array(32).fill(0x01);

    const aliceKey = generateMlDsa87KeyPair(new Uint8Array(32).fill(0xa1));
    const bobKey = generateMlDsa87KeyPair(new Uint8Array(32).fill(0xb2));
    const carolKey = generateMlDsa87KeyPair(new Uint8Array(32).fill(0xc3));
    const eligibleSigners: EligibleSigner[] = [
      { keyId: "alice", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(aliceKey.publicKey), roles: ["member"] },
      { keyId: "bob", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(bobKey.publicKey), roles: ["member"] },
      { keyId: "carol", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(carolKey.publicKey), roles: ["member"] },
    ];

    const bearerA = invite(Buffer.from(randomBytes(16)));
    const bearerB = invite(Buffer.from(randomBytes(16)));
    const bearerC = invite(Buffer.from(randomBytes(16)));

    // 1. Configure blind room policy + one-way writeTokenKey (zero decryption keys)
    const cfgRes = await SELF.fetch(`https://station.test/v1/rooms/${roomIdHex}/config`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${bearerA}`,
      },
      body: JSON.stringify({
        epoch: 0,
        stateRootHex: bytesToHex(initialStateRoot),
        writeTokenKeyHex: bytesToHex(writeTokenKey),
        quorumPolicy: {
          mode: "threshold",
          minSigners: 2,
          eligibleSigners,
        },
        snapshotPolicy: {
          enabled: true,
          requireConsistencyProof: true,
          requireQuorumSignature: true,
          pruneIntermediateDeltas: true,
        },
      }),
    });
    expect(cfgRes.status).toBe(200);

    // 2. Unauthorized intruder with forged blind token is closed 1008 on HELLO
    const intruder = await connectRoom(
      roomId,
      bearerA,
      0,
      initialStateRoot,
      new Uint8Array(32).fill(0x99),
    );
    expect(intruder.first).toEqual({ type: "close", code: 1008 });

    // 3. Alice and Bob connect with valid epoch blind token -> ROOM_READY
    const validToken0 = deriveRoomBlindToken(writeTokenKey, roomIdHex, 0, initialStateRoot);
    const alice = await connectRoom(roomId, bearerA, 0, initialStateRoot, validToken0);
    expect(alice.first.type).toBe("frame");
    if (alice.first.type !== "frame" || alice.first.data.kind !== "room_ready") {
      throw new Error("expected room_ready for alice");
    }
    expect(alice.first.data.epoch).toBe(0);
    expect(alice.first.data.headHashes).toEqual([]);

    const bob = await connectRoom(roomId, bearerB, 0, initialStateRoot, validToken0);
    expect(bob.first.type).toBe("frame");
    if (bob.first.type !== "frame" || bob.first.data.kind !== "room_ready") {
      throw new Error("expected room_ready for bob");
    }

    // Client-side E2EE helper (DEK never leaves client)
    const SECRET_CANARY = "BLIND_ROOM_E2EE_CANARY_DO_NOT_LEAK_42";
    const dek = randomBytes(32);
    const seal = (plain: string) => {
      const iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", dek, iv);
      const ct = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
      const blob = new Uint8Array(Buffer.concat([iv, cipher.getAuthTag(), ct]));
      return { blob, payloadCid: sha256Bytes(blob) };
    };

    // 4. Forged blind token on ROOM_APPEND is rejected with InvalidBlindToken (1)
    const ev1 = seal(`${SECRET_CANARY}:msg-1-from-alice`);
    alice.ws.send(
      encodeRoomClientFrame({
        kind: "room_append",
        requestId: 1,
        epoch: 0,
        blindToken: new Uint8Array(32).fill(0xde),
        parentHashes: [],
        payloadCid: ev1.payloadCid,
        encryptedEvent: ev1.blob,
      }),
    );
    const forgedAppendRes = await alice.events.take();
    if (forgedAppendRes.type !== "frame" || forgedAppendRes.data.kind !== "room_result") {
      throw new Error("expected room_result");
    }
    expect(forgedAppendRes.data.outcome).toBe(ROOM_OUTCOME.rejected);
    expect(forgedAppendRes.data.failureClass).toBe(ROOM_FAILURE_CLASS.invalidBlindToken);

    // 5. Alice appends event 1 -> Accepted + broadcast to Bob with deterministic eventHash
    alice.ws.send(
      encodeRoomClientFrame({
        kind: "room_append",
        requestId: 2,
        epoch: 0,
        blindToken: validToken0,
        parentHashes: [],
        payloadCid: ev1.payloadCid,
        encryptedEvent: ev1.blob,
      }),
    );
    const r1 = await alice.events.take();
    if (r1.type !== "frame" || r1.data.kind !== "room_result") throw new Error("expected result");
    expect(r1.data.outcome).toBe(ROOM_OUTCOME.accepted);
    const expectedHash1 = computeBinaryDagEventHash(0, 1, [], ev1.payloadCid);
    expect(r1.data.eventHash).toEqual(expectedHash1);

    const bobEv1 = await bob.events.take();
    if (bobEv1.type !== "frame" || bobEv1.data.kind !== "room_event") throw new Error("expected broadcast");
    expect(bobEv1.data.deliverySequence).toBe(1);
    expect(bobEv1.data.eventHash).toEqual(expectedHash1);
    bob.ws.send(encodeRoomClientFrame({ kind: "room_ack", deliverySequence: 1 }));

    // 6. Fork/orphan parent attempt rejected with ForkOrParentConflict (3)
    const ev2 = seal(`${SECRET_CANARY}:msg-2-from-bob`);
    bob.ws.send(
      encodeRoomClientFrame({
        kind: "room_append",
        requestId: 3,
        epoch: 0,
        blindToken: validToken0,
        parentHashes: [new Uint8Array(32).fill(0xaa)],
        payloadCid: ev2.payloadCid,
        encryptedEvent: ev2.blob,
      }),
    );
    const forkRes = await bob.events.take();
    if (forkRes.type !== "frame" || forkRes.data.kind !== "room_result") throw new Error("expected result");
    expect(forkRes.data.outcome).toBe(ROOM_OUTCOME.rejected);
    expect(forkRes.data.failureClass).toBe(ROOM_FAILURE_CLASS.forkOrParentConflict);

    // 7. Bob appends valid event 2 linking event 1
    bob.ws.send(
      encodeRoomClientFrame({
        kind: "room_append",
        requestId: 4,
        epoch: 0,
        blindToken: validToken0,
        parentHashes: [expectedHash1],
        payloadCid: ev2.payloadCid,
        encryptedEvent: ev2.blob,
      }),
    );
    const r2 = await bob.events.take();
    if (r2.type !== "frame" || r2.data.kind !== "room_result") throw new Error("expected result");
    expect(r2.data.outcome).toBe(ROOM_OUTCOME.accepted);
    const expectedHash2 = computeBinaryDagEventHash(0, 2, [expectedHash1], ev2.payloadCid);
    expect(r2.data.eventHash).toEqual(expectedHash2);
    const aliceEv2 = await alice.events.take();
    expect(aliceEv2.type === "frame" && aliceEv2.data.kind === "room_event").toBe(true);

    // 8. Carol joins late and runs ROOM_SYNC_REQ -> catches up both events + ROOM_SYNC_DONE
    const carol = await connectRoom(roomId, bearerC, 0, initialStateRoot, validToken0);
    expect(carol.first.type).toBe("frame");
    carol.ws.send(
      encodeRoomClientFrame({
        kind: "room_sync_req",
        requestId: 9,
        knownHeads: [],
        fromEpoch: 0,
        limit: 16,
      }),
    );
    const c1 = await carol.events.take();
    const c2 = await carol.events.take();
    const cDone = await carol.events.take();
    expect(c1.type === "frame" && c1.data.kind === "room_event" && c1.data.deliverySequence === 1).toBe(true);
    expect(c2.type === "frame" && c2.data.kind === "room_event" && c2.data.deliverySequence === 2).toBe(true);
    expect(cDone.type === "frame" && cDone.data.kind === "room_sync_done" && cDone.data.requestId === 9).toBe(true);

    // 9. Compacted encrypted snapshot with (prevStateRoot, deltaMerkleRoot, nextStateRoot) + 2-of-3 ML-DSA-87 quorum
    const snap = seal(`${SECRET_CANARY}:folded-workcard-snapshot`);
    const deltaCids = [ev1.payloadCid, ev2.payloadCid];
    const deltaMerkleRoot = computeBinaryMerkleRoot(deltaCids);
    const nextStateRoot = computeBinaryNextStateRoot(initialStateRoot, deltaMerkleRoot, snap.payloadCid);
    const snapCore = {
      roomId: roomIdHex,
      epoch: 0,
      prevStateRoot: bytesToHex(initialStateRoot),
      deltaMerkleRoot: bytesToHex(deltaMerkleRoot),
      nextStateRoot: bytesToHex(nextStateRoot),
      snapshotCid: bytesToHex(snap.payloadCid),
      foldedEventCount: 2,
    };

    // 9a. Under-quorum (1-of-3) snapshot rejected with InvalidProof (4)
    const underQuorumProof = utf8Encode(
      JSON.stringify({
        prevStateRoot: [...initialStateRoot],
        deltaMerkleRoot: [...deltaMerkleRoot],
        nextStateRoot: [...nextStateRoot],
        snapshotCid: [...snap.payloadCid],
        deltaCids: deltaCids.map((c) => [...c]),
        envelope: buildWrappedSnapshotEnvelope("pactium.snapshot.v1", snapCore, [
          { keyId: "alice", publicKey: aliceKey.publicKey, secretKey: aliceKey.secretKey },
        ]),
      }),
    );
    alice.ws.send(
      encodeRoomClientFrame({
        kind: "room_snapshot_commit",
        requestId: 10,
        epoch: 0,
        blindToken: validToken0,
        prevStateRoot: initialStateRoot,
        deltaMerkleRoot,
        nextStateRoot,
        snapshotCid: snap.payloadCid,
        encryptedSnapshot: snap.blob,
        pactiumProofJson: underQuorumProof,
      }),
    );
    const uqRes = await alice.events.take();
    if (uqRes.type !== "frame" || uqRes.data.kind !== "room_result") throw new Error("expected result");
    expect(uqRes.data.outcome).toBe(ROOM_OUTCOME.rejected);
    expect(uqRes.data.failureClass).toBe(ROOM_FAILURE_CLASS.invalidProof);

    // 9b. Tampered nextStateRoot snapshot rejected with InvalidProof (4)
    const tamperedNext = new Uint8Array(32).fill(0xee);
    const validQuorumProof = utf8Encode(
      JSON.stringify({
        prevStateRoot: [...initialStateRoot],
        deltaMerkleRoot: [...deltaMerkleRoot],
        nextStateRoot: [...nextStateRoot],
        snapshotCid: [...snap.payloadCid],
        deltaCids: deltaCids.map((c) => [...c]),
        envelope: buildWrappedSnapshotEnvelope("pactium.snapshot.v1", snapCore, [
          { keyId: "alice", publicKey: aliceKey.publicKey, secretKey: aliceKey.secretKey },
          { keyId: "bob", publicKey: bobKey.publicKey, secretKey: bobKey.secretKey },
        ]),
      }),
    );
    alice.ws.send(
      encodeRoomClientFrame({
        kind: "room_snapshot_commit",
        requestId: 11,
        epoch: 0,
        blindToken: validToken0,
        prevStateRoot: initialStateRoot,
        deltaMerkleRoot,
        nextStateRoot: tamperedNext,
        snapshotCid: snap.payloadCid,
        encryptedSnapshot: snap.blob,
        pactiumProofJson: validQuorumProof,
      }),
    );
    const tampRes = await alice.events.take();
    if (tampRes.type !== "frame" || tampRes.data.kind !== "room_result") throw new Error("expected result");
    expect(tampRes.data.outcome).toBe(ROOM_OUTCOME.rejected);
    expect(tampRes.data.failureClass).toBe(ROOM_FAILURE_CLASS.invalidProof);

    // 9c. Valid 2-of-3 quorum snapshot accepted and broadcast to Bob & Carol
    alice.ws.send(
      encodeRoomClientFrame({
        kind: "room_snapshot_commit",
        requestId: 12,
        epoch: 0,
        blindToken: validToken0,
        prevStateRoot: initialStateRoot,
        deltaMerkleRoot,
        nextStateRoot,
        snapshotCid: snap.payloadCid,
        encryptedSnapshot: snap.blob,
        pactiumProofJson: validQuorumProof,
      }),
    );
    const okSnapRes = await alice.events.take();
    if (okSnapRes.type !== "frame" || okSnapRes.data.kind !== "room_result") throw new Error("expected result");
    expect(okSnapRes.data.outcome).toBe(ROOM_OUTCOME.accepted);
    expect(okSnapRes.data.stateRoot).toEqual(nextStateRoot);

    const carolSnap = await carol.events.take();
    if (carolSnap.type !== "frame" || carolSnap.data.kind !== "room_snapshot") {
      throw new Error("expected room_snapshot broadcast for carol");
    }
    expect(carolSnap.data.nextStateRoot).toEqual(nextStateRoot);

    // 10. Direct DO SQLite inspection proves native BLOB storage, pruned event GC, and 0% plaintext leakage
    const stub = env.BLIND_ROOM.getByName(roomIdHex);
    await runInDurableObject(stub, async (_instance, state) => {
      const blocks = state.storage.sql
        .exec("SELECT cid, kind, typeof(payload) AS payload_type, payload FROM pactium_blocks")
        .toArray();
      expect(blocks.length).toBe(2);
      for (const row of blocks) {
        expect(row.payload_type).toBe("blob");
        const rawPayload: unknown = row.payload;
        const bytes =
          rawPayload instanceof ArrayBuffer
            ? new Uint8Array(rawPayload)
            : new Uint8Array(rawPayload as Uint8Array);
        const raw = new TextDecoder().decode(bytes);
        expect(raw).not.toContain(SECRET_CANARY);
      }
      const objs = state.storage.sql
        .exec("SELECT scope, key, value_json FROM pactium_objects")
        .toArray();
      for (const row of objs) {
        expect(String(row.value_json)).not.toContain(SECRET_CANARY);
      }
    });

    // 11. Operator metrics stay bounded-label and never leak room IDs or keys
    const metricsRes = await SELF.fetch("https://station.test/v1/metrics", {
      headers: { Authorization: `Bearer ${env.BADTOWER_METRICS_KEY}` },
    });
    expect(metricsRes.status).toBe(200);
    const metricsBody = await metricsRes.text();
    expect(metricsBody).toMatch(/badtower_worker_requests_total\{operation="room_ws",plan="free"\} [1-9]/);
    expect(metricsBody).not.toContain(roomIdHex);
    expect(metricsBody).not.toContain(SECRET_CANARY);

    // 12. Operator room revocation closes all live room sockets with 4001
    const revokeRes = await SELF.fetch(`https://station.test/v1/rooms/${roomIdHex}/revoke`, {
      method: "POST",
      headers: { Authorization: `Bearer ${env.BADTOWER_STATION_KEY}` },
    });
    expect(revokeRes.status).toBe(204);
    const closed = await alice.events.take();
    expect(closed).toEqual({ type: "close", code: 4001 });
    bob.ws.close();
    carol.ws.close();
  }, 30_000);
});
