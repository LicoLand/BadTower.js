/**
 * The `cordinary.room.v1` hibernatable WebSocket listener: drives the
 * protocol-neutral `BlindRoomStore` in `station-core` with deterministic-CBOR
 * frames (`ROOM_HELLO/ROOM_READY`, `ROOM_APPEND/ROOM_RESULT/ROOM_EVENT`,
 * `ROOM_SYNC_REQ/ROOM_SYNC_DONE`, `ROOM_SNAPSHOT_COMMIT/ROOM_SNAPSHOT`,
 * `ROOM_ACK`).
 *
 * All durable per-socket state lives in the WebSocket attachment so the
 * Durable Object hibernates cleanly at zero idle compute cost.
 */
import type { BlindRoomFailureClass, BlindRoomStore } from "@badtower/station-core";
import { toHex } from "@badtower/station-core";
import { CborError } from "./transport/cbor";
import {
  ROOM_FAILURE_CLASS,
  ROOM_OUTCOME,
  decodeRoomClientFrame,
  encodeRoomStationFrame,
  type RoomClientFrame,
  type RoomStationFrame,
} from "./room-frames";

export const ROOM_SUBPROTOCOL = "cordinary.room.v1";
export const CORDINARY_ROOM_TOKEN_DOMAIN = new TextEncoder().encode(
  "CORDINARY-V1/EPOCH/BLIND-TOKEN\0",
);

const MAX_OUTSTANDING_OPS = 16;
const CLOSE_MALFORMED = 1002;
const CLOSE_POLICY = 1008;
const CLOSE_REVOKED = 4001;

type RoomAttachment =
  | { state: "awaiting-hello"; roomIdHex: string }
  | { state: "ready"; roomIdHex: string; lastAckSeq: number };

export interface CordinaryRoomDeps {
  readonly ctx: DurableObjectState;
  readonly store: BlindRoomStore;
  roomId(): Uint8Array;
}

export function isRoomUpgrade(request: Request): boolean {
  if (request.headers.get("Upgrade") !== "websocket") return false;
  const protocols = request.headers.get("Sec-WebSocket-Protocol") ?? "";
  return protocols.split(",").map((part) => part.trim()).includes(ROOM_SUBPROTOCOL);
}

function mapFailureClass(failure: BlindRoomFailureClass): number {
  switch (failure) {
    case "invalid-request":
      return ROOM_FAILURE_CLASS.invalidRequest;
    case "invalid-blind-token":
      return ROOM_FAILURE_CLASS.invalidBlindToken;
    case "epoch-mismatch":
      return ROOM_FAILURE_CLASS.epochMismatch;
    case "fork-or-parent-conflict":
      return ROOM_FAILURE_CLASS.forkOrParentConflict;
    case "invalid-proof":
      return ROOM_FAILURE_CLASS.invalidProof;
    case "payload-too-large":
      return ROOM_FAILURE_CLASS.payloadTooLarge;
    case "internal-unavailable":
      return ROOM_FAILURE_CLASS.internalUnavailable;
  }
}

export class CordinaryRoom {
  private pendingOps = 0;

  constructor(private readonly deps: CordinaryRoomDeps) {}

  private attachment(ws: WebSocket): RoomAttachment {
    return ws.deserializeAttachment() as RoomAttachment;
  }

  private send(ws: WebSocket, frame: RoomStationFrame): void {
    try {
      ws.send(encodeRoomStationFrame(frame));
    } catch {
      this.close(ws, 1011);
    }
  }

  private close(ws: WebSocket, code: number): void {
    try {
      ws.close(code, "");
    } catch {
      // Already closed.
    }
  }

  private broadcast(frame: RoomStationFrame, exclude?: WebSocket): void {
    const encoded = encodeRoomStationFrame(frame);
    for (const ws of this.deps.ctx.getWebSockets()) {
      if (ws === exclude) continue;
      const att = this.attachment(ws);
      if (att.state !== "ready") continue;
      try {
        ws.send(encoded);
      } catch {
        this.close(ws, 1011);
      }
    }
  }

  accept(): Response {
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    this.deps.ctx.acceptWebSocket(server, [ROOM_SUBPROTOCOL]);
    server.serializeAttachment({
      state: "awaiting-hello",
      roomIdHex: toHex(this.deps.roomId()),
    } satisfies RoomAttachment);
    return new Response(null, {
      status: 101,
      webSocket: client,
      headers: { "Sec-WebSocket-Protocol": ROOM_SUBPROTOCOL },
    });
  }

  revoked(): void {
    for (const ws of this.deps.ctx.getWebSockets()) {
      this.close(ws, CLOSE_REVOKED);
    }
  }

  async onMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message === "string") {
      this.close(ws, CLOSE_MALFORMED);
      return;
    }
    let frame: RoomClientFrame;
    try {
      frame = decodeRoomClientFrame(new Uint8Array(message));
    } catch (error) {
      this.close(ws, error instanceof CborError ? CLOSE_MALFORMED : CLOSE_POLICY);
      return;
    }
    const att = this.attachment(ws);
    try {
      if (att.state === "awaiting-hello") {
        await this.onAwaitingHello(ws, att, frame);
      } else {
        await this.onReady(ws, att, frame);
      }
    } catch {
      this.close(ws, CLOSE_POLICY);
    }
  }

  private async onAwaitingHello(
    ws: WebSocket,
    att: RoomAttachment & { state: "awaiting-hello" },
    frame: RoomClientFrame,
  ): Promise<void> {
    if (frame.kind !== "room_hello") {
      this.close(ws, CLOSE_POLICY);
      return;
    }
    if (toHex(frame.roomId) !== att.roomIdHex) {
      this.close(ws, CLOSE_POLICY);
      return;
    }
    const admitted = await this.deps.store.admitHello({
      roomId: frame.roomId,
      epoch: frame.epoch,
      stateRoot: frame.stateRoot,
      blindToken: frame.blindToken,
    });
    if (!admitted.ok) {
      this.close(ws, admitted.reason === "room revoked" ? CLOSE_REVOKED : CLOSE_POLICY);
      return;
    }
    ws.serializeAttachment({
      state: "ready",
      roomIdHex: att.roomIdHex,
      lastAckSeq: 0,
    } satisfies RoomAttachment);
    this.send(ws, {
      kind: "room_ready",
      roomId: frame.roomId,
      epoch: admitted.epoch,
      headHashes: admitted.headHashes,
      stateRoot: admitted.stateRoot,
    });
  }

  private async onReady(
    ws: WebSocket,
    att: RoomAttachment & { state: "ready" },
    frame: RoomClientFrame,
  ): Promise<void> {
    if (frame.kind === "room_ack") {
      if (frame.deliverySequence > att.lastAckSeq) {
        ws.serializeAttachment({
          ...att,
          lastAckSeq: frame.deliverySequence,
        } satisfies RoomAttachment);
      }
      return;
    }

    const active = this.pendingOps++;
    if (active >= MAX_OUTSTANDING_OPS) {
      this.pendingOps -= 1;
      this.close(ws, CLOSE_POLICY);
      return;
    }
    try {
      switch (frame.kind) {
        case "room_append": {
          const outcome = await this.deps.store.appendBinaryEvent({
            epoch: frame.epoch,
            blindToken: frame.blindToken,
            parentHashes: frame.parentHashes,
            payloadCid: frame.payloadCid,
            encryptedEvent: frame.encryptedEvent,
            ...(frame.pactiumEnvelopeJson !== undefined
              ? { pactiumEnvelopeJson: frame.pactiumEnvelopeJson }
              : {}),
          });
          if (!outcome.ok) {
            this.send(ws, {
              kind: "room_result",
              requestId: frame.requestId,
              outcome:
                outcome.failure === "internal-unavailable"
                  ? ROOM_OUTCOME.transient
                  : ROOM_OUTCOME.rejected,
              failureClass: mapFailureClass(outcome.failure),
            });
            return;
          }
          this.send(ws, {
            kind: "room_result",
            requestId: frame.requestId,
            outcome: ROOM_OUTCOME.accepted,
            eventHash: outcome.event.eventHash,
            stateRoot: outcome.stateRoot,
          });
          this.broadcast(
            {
              kind: "room_event",
              deliverySequence: outcome.event.deliverySequence,
              eventHash: outcome.event.eventHash,
              epoch: outcome.event.epoch,
              parentHashes: [...outcome.event.parentHashes],
              payloadCid: outcome.event.payloadCid,
              encryptedEvent: outcome.event.encryptedEvent,
              stateRoot: outcome.event.stateRoot,
              ...(outcome.event.pactiumEnvelopeJson !== undefined
                ? { pactiumEnvelopeJson: outcome.event.pactiumEnvelopeJson }
                : {}),
            },
            ws,
          );
          return;
        }
        case "room_sync_req": {
          const synced = await this.deps.store.syncBinary({
            knownHeads: frame.knownHeads,
            fromEpoch: frame.fromEpoch,
            limit: frame.limit,
          });
          if (synced.snapshot !== null) {
            this.send(ws, {
              kind: "room_snapshot",
              epoch: synced.snapshot.epoch,
              prevStateRoot: synced.snapshot.prevStateRoot,
              deltaMerkleRoot: synced.snapshot.deltaMerkleRoot,
              nextStateRoot: synced.snapshot.nextStateRoot,
              snapshotCid: synced.snapshot.snapshotCid,
              encryptedSnapshot: synced.snapshot.encryptedSnapshot,
              pactiumProofJson: synced.snapshot.pactiumProofJson,
            });
          }
          for (const ev of synced.events) {
            this.send(ws, {
              kind: "room_event",
              deliverySequence: ev.deliverySequence,
              eventHash: ev.eventHash,
              epoch: ev.epoch,
              parentHashes: [...ev.parentHashes],
              payloadCid: ev.payloadCid,
              encryptedEvent: ev.encryptedEvent,
              stateRoot: ev.stateRoot,
              ...(ev.pactiumEnvelopeJson !== undefined
                ? { pactiumEnvelopeJson: ev.pactiumEnvelopeJson }
                : {}),
            });
          }
          this.send(ws, {
            kind: "room_sync_done",
            requestId: frame.requestId,
            headHashes: synced.headHashes,
            stateRoot: synced.stateRoot,
          });
          return;
        }
        case "room_snapshot_commit": {
          const outcome = await this.deps.store.commitBinarySnapshot({
            epoch: frame.epoch,
            blindToken: frame.blindToken,
            prevStateRoot: frame.prevStateRoot,
            deltaMerkleRoot: frame.deltaMerkleRoot,
            nextStateRoot: frame.nextStateRoot,
            snapshotCid: frame.snapshotCid,
            encryptedSnapshot: frame.encryptedSnapshot,
            pactiumProofJson: frame.pactiumProofJson,
          });
          if (!outcome.ok) {
            this.send(ws, {
              kind: "room_result",
              requestId: frame.requestId,
              outcome:
                outcome.failure === "internal-unavailable"
                  ? ROOM_OUTCOME.transient
                  : ROOM_OUTCOME.rejected,
              failureClass: mapFailureClass(outcome.failure),
            });
            return;
          }
          this.send(ws, {
            kind: "room_result",
            requestId: frame.requestId,
            outcome: ROOM_OUTCOME.accepted,
            eventHash: outcome.snapshot.snapshotCid,
            stateRoot: outcome.stateRoot,
          });
          this.broadcast(
            {
              kind: "room_snapshot",
              epoch: outcome.snapshot.epoch,
              prevStateRoot: outcome.snapshot.prevStateRoot,
              deltaMerkleRoot: outcome.snapshot.deltaMerkleRoot,
              nextStateRoot: outcome.snapshot.nextStateRoot,
              snapshotCid: outcome.snapshot.snapshotCid,
              encryptedSnapshot: outcome.snapshot.encryptedSnapshot,
              pactiumProofJson: outcome.snapshot.pactiumProofJson,
            },
            ws,
          );
          return;
        }
        default:
          this.close(ws, CLOSE_POLICY);
      }
    } finally {
      this.pendingOps -= 1;
    }
  }
}
