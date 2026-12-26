/**
 * `cordinary.room.v1` deterministic-CBOR closed integer-map frame codec.
 *
 * Wire-identical to `cordinary::blind_room::{RoomClientFrame, RoomStationFrame}`:
 * - Client frames: 32=ROOM_HELLO, 33=ROOM_APPEND, 34=ROOM_SYNC_REQ,
 *                  35=ROOM_SNAPSHOT_COMMIT, 36=ROOM_ACK
 * - Station frames: 48=ROOM_READY, 49=ROOM_RESULT, 50=ROOM_EVENT,
 *                   51=ROOM_SNAPSHOT, 52=ROOM_SYNC_DONE
 */
import { CborError, CborReader, CborWriter } from "./transport/cbor";

export const MAX_ROOM_PARENTS = 16;
export const MAX_ROOM_EVENT_BYTES = 524_288;
export const MAX_ROOM_SNAPSHOT_BYTES = 2_097_152;
export const MAX_ROOM_FRAME_BYTES = MAX_ROOM_SNAPSHOT_BYTES + 16_384;
export const MAX_ROOM_REQUEST_ID = 4_294_967_295;
export const MAX_ROOM_RETRY_AFTER_MS = 60_000;

export const ROOM_OUTCOME = {
  accepted: 0,
  rejected: 1,
  transient: 2,
} as const;

export const ROOM_FAILURE_CLASS = {
  invalidRequest: 0,
  invalidBlindToken: 1,
  epochMismatch: 2,
  forkOrParentConflict: 3,
  invalidProof: 4,
  payloadTooLarge: 5,
  internalUnavailable: 6,
} as const;

export type RoomClientFrame =
  | {
      kind: "room_hello";
      roomId: Uint8Array;
      epoch: number;
      stateRoot: Uint8Array;
      blindToken: Uint8Array;
    }
  | {
      kind: "room_append";
      requestId: number;
      epoch: number;
      blindToken: Uint8Array;
      parentHashes: Uint8Array[];
      payloadCid: Uint8Array;
      encryptedEvent: Uint8Array;
      pactiumEnvelopeJson?: Uint8Array;
    }
  | {
      kind: "room_sync_req";
      requestId: number;
      knownHeads: Uint8Array[];
      fromEpoch: number;
      limit: number;
    }
  | {
      kind: "room_snapshot_commit";
      requestId: number;
      epoch: number;
      blindToken: Uint8Array;
      prevStateRoot: Uint8Array;
      deltaMerkleRoot: Uint8Array;
      nextStateRoot: Uint8Array;
      snapshotCid: Uint8Array;
      encryptedSnapshot: Uint8Array;
      pactiumProofJson: Uint8Array;
    }
  | {
      kind: "room_ack";
      deliverySequence: number;
    };

export type RoomStationFrame =
  | {
      kind: "room_ready";
      roomId: Uint8Array;
      epoch: number;
      headHashes: Uint8Array[];
      stateRoot: Uint8Array;
    }
  | {
      kind: "room_result";
      requestId: number;
      outcome: number;
      eventHash?: Uint8Array;
      stateRoot?: Uint8Array;
      failureClass?: number;
      retryAfterMs?: number;
    }
  | {
      kind: "room_event";
      deliverySequence: number;
      eventHash: Uint8Array;
      epoch: number;
      parentHashes: Uint8Array[];
      payloadCid: Uint8Array;
      encryptedEvent: Uint8Array;
      stateRoot: Uint8Array;
      pactiumEnvelopeJson?: Uint8Array;
    }
  | {
      kind: "room_snapshot";
      epoch: number;
      prevStateRoot: Uint8Array;
      deltaMerkleRoot: Uint8Array;
      nextStateRoot: Uint8Array;
      snapshotCid: Uint8Array;
      encryptedSnapshot: Uint8Array;
      pactiumProofJson: Uint8Array;
    }
  | {
      kind: "room_sync_done";
      requestId: number;
      headHashes: Uint8Array[];
      stateRoot: Uint8Array;
    };

function readMap(buf: Uint8Array): Map<number, Uint8Array> {
  if (buf.length > MAX_ROOM_FRAME_BYTES) throw new CborError("oversized room frame");
  const reader = new CborReader(buf);
  const map = new Map<number, Uint8Array>();
  for (const { key, value } of reader.mapEntries()) {
    if (map.has(key)) throw new CborError("duplicate label");
    map.set(key, value);
  }
  reader.end();
  return map;
}

function uintField(map: Map<number, Uint8Array>, label: number, max = Number.MAX_SAFE_INTEGER): number {
  const raw = map.get(label);
  if (raw === undefined) throw new CborError("missing label");
  const reader = new CborReader(raw);
  const value = reader.uint();
  reader.end();
  if (!Number.isInteger(value) || value < 0 || value > max) throw new CborError("uint out of range");
  return value;
}

function bytesField(
  map: Map<number, Uint8Array>,
  label: number,
  size: number | { min: number; max: number },
): Uint8Array {
  const raw = map.get(label);
  if (raw === undefined) throw new CborError("missing label");
  const reader = new CborReader(raw);
  const value = reader.bytes();
  reader.end();
  const [min, max] = typeof size === "number" ? [size, size] : [size.min, size.max];
  if (value.length < min || value.length > max) throw new CborError("bstr out of range");
  return value;
}

function hash32ArrayField(map: Map<number, Uint8Array>, label: number): Uint8Array[] {
  const raw = map.get(label);
  if (raw === undefined) throw new CborError("missing label");
  const reader = new CborReader(raw);
  const arr = reader.arrayOfBytes(MAX_ROOM_PARENTS, 32);
  reader.end();
  return arr;
}

function requireLabels(map: Map<number, Uint8Array>, allowed: readonly number[]): void {
  for (const key of map.keys()) {
    if (!allowed.includes(key)) throw new CborError("unknown label");
  }
}

export function decodeRoomClientFrame(buf: Uint8Array): RoomClientFrame {
  const map = readMap(buf);
  switch (uintField(map, 0)) {
    case 32: {
      requireLabels(map, [0, 1, 2, 3, 4]);
      return {
        kind: "room_hello",
        roomId: bytesField(map, 1, 32),
        epoch: uintField(map, 2),
        stateRoot: bytesField(map, 3, 32),
        blindToken: bytesField(map, 4, 32),
      };
    }
    case 33: {
      requireLabels(map, [0, 1, 2, 3, 4, 5, 6, 7]);
      const frame: RoomClientFrame = {
        kind: "room_append",
        requestId: uintField(map, 1, MAX_ROOM_REQUEST_ID),
        epoch: uintField(map, 2),
        blindToken: bytesField(map, 3, 32),
        parentHashes: hash32ArrayField(map, 4),
        payloadCid: bytesField(map, 5, 32),
        encryptedEvent: bytesField(map, 6, { min: 1, max: MAX_ROOM_EVENT_BYTES }),
      };
      if (map.has(7)) {
        frame.pactiumEnvelopeJson = bytesField(map, 7, { min: 1, max: MAX_ROOM_EVENT_BYTES });
      }
      return frame;
    }
    case 34: {
      requireLabels(map, [0, 1, 2, 3, 4]);
      return {
        kind: "room_sync_req",
        requestId: uintField(map, 1, MAX_ROOM_REQUEST_ID),
        knownHeads: hash32ArrayField(map, 2),
        fromEpoch: uintField(map, 3),
        limit: uintField(map, 4, MAX_ROOM_REQUEST_ID),
      };
    }
    case 35: {
      requireLabels(map, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
      return {
        kind: "room_snapshot_commit",
        requestId: uintField(map, 1, MAX_ROOM_REQUEST_ID),
        epoch: uintField(map, 2),
        blindToken: bytesField(map, 3, 32),
        prevStateRoot: bytesField(map, 4, 32),
        deltaMerkleRoot: bytesField(map, 5, 32),
        nextStateRoot: bytesField(map, 6, 32),
        snapshotCid: bytesField(map, 7, 32),
        encryptedSnapshot: bytesField(map, 8, { min: 1, max: MAX_ROOM_SNAPSHOT_BYTES }),
        pactiumProofJson: bytesField(map, 9, { min: 1, max: MAX_ROOM_EVENT_BYTES }),
      };
    }
    case 36: {
      requireLabels(map, [0, 1]);
      return {
        kind: "room_ack",
        deliverySequence: uintField(map, 1),
      };
    }
    default:
      throw new CborError("unknown room client frame type");
  }
}

export function decodeRoomStationFrame(buf: Uint8Array): RoomStationFrame {
  const map = readMap(buf);
  switch (uintField(map, 0)) {
    case 48: {
      requireLabels(map, [0, 1, 2, 3, 4]);
      return {
        kind: "room_ready",
        roomId: bytesField(map, 1, 32),
        epoch: uintField(map, 2),
        headHashes: hash32ArrayField(map, 3),
        stateRoot: bytesField(map, 4, 32),
      };
    }
    case 49: {
      requireLabels(map, [0, 1, 2, 3, 4, 5, 6]);
      const frame: RoomStationFrame = {
        kind: "room_result",
        requestId: uintField(map, 1, MAX_ROOM_REQUEST_ID),
        outcome: uintField(map, 2, 2),
      };
      if (map.has(3)) frame.eventHash = bytesField(map, 3, 32);
      if (map.has(4)) frame.stateRoot = bytesField(map, 4, 32);
      if (map.has(5)) frame.failureClass = uintField(map, 5, 6);
      if (map.has(6)) frame.retryAfterMs = uintField(map, 6, MAX_ROOM_RETRY_AFTER_MS);
      return frame;
    }
    case 50: {
      requireLabels(map, [0, 1, 2, 3, 4, 5, 6, 7, 8]);
      const frame: RoomStationFrame = {
        kind: "room_event",
        deliverySequence: uintField(map, 1),
        eventHash: bytesField(map, 2, 32),
        epoch: uintField(map, 3),
        parentHashes: hash32ArrayField(map, 4),
        payloadCid: bytesField(map, 5, 32),
        encryptedEvent: bytesField(map, 6, { min: 1, max: MAX_ROOM_EVENT_BYTES }),
        stateRoot: bytesField(map, 7, 32),
      };
      if (map.has(8)) {
        frame.pactiumEnvelopeJson = bytesField(map, 8, { min: 1, max: MAX_ROOM_EVENT_BYTES });
      }
      return frame;
    }
    case 51: {
      requireLabels(map, [0, 1, 2, 3, 4, 5, 6, 7]);
      return {
        kind: "room_snapshot",
        epoch: uintField(map, 1),
        prevStateRoot: bytesField(map, 2, 32),
        deltaMerkleRoot: bytesField(map, 3, 32),
        nextStateRoot: bytesField(map, 4, 32),
        snapshotCid: bytesField(map, 5, 32),
        encryptedSnapshot: bytesField(map, 6, { min: 1, max: MAX_ROOM_SNAPSHOT_BYTES }),
        pactiumProofJson: bytesField(map, 7, { min: 1, max: MAX_ROOM_EVENT_BYTES }),
      };
    }
    case 52: {
      requireLabels(map, [0, 1, 2, 3]);
      return {
        kind: "room_sync_done",
        requestId: uintField(map, 1, MAX_ROOM_REQUEST_ID),
        headHashes: hash32ArrayField(map, 2),
        stateRoot: bytesField(map, 3, 32),
      };
    }
    default:
      throw new CborError("unknown room station frame type");
  }
}

function writeHashArray(writer: CborWriter, hashes: readonly Uint8Array[]): void {
  if (hashes.length > MAX_ROOM_PARENTS) throw new CborError("too many hashes");
  writer.arrayHeader(hashes.length);
  for (const h of hashes) {
    if (h.length !== 32) throw new CborError("hash must be 32 bytes");
    writer.bytes(h);
  }
}

export function encodeRoomClientFrame(frame: RoomClientFrame): Uint8Array {
  const est =
    frame.kind === "room_snapshot_commit"
      ? frame.encryptedSnapshot.length + frame.pactiumProofJson.length + 512
      : frame.kind === "room_append"
        ? frame.encryptedEvent.length + (frame.pactiumEnvelopeJson?.length ?? 0) + 1024
        : 2048;
  const writer = new CborWriter(Math.min(MAX_ROOM_FRAME_BYTES, Math.max(256, est)));
  switch (frame.kind) {
    case "room_hello":
      writer.mapHeader(5);
      writer.uint(0); writer.uint(32);
      writer.uint(1); writer.bytes(frame.roomId);
      writer.uint(2); writer.uint(frame.epoch);
      writer.uint(3); writer.bytes(frame.stateRoot);
      writer.uint(4); writer.bytes(frame.blindToken);
      break;
    case "room_append": {
      const hasEnv = frame.pactiumEnvelopeJson !== undefined;
      writer.mapHeader(hasEnv ? 8 : 7);
      writer.uint(0); writer.uint(33);
      writer.uint(1); writer.uint(frame.requestId);
      writer.uint(2); writer.uint(frame.epoch);
      writer.uint(3); writer.bytes(frame.blindToken);
      writer.uint(4); writeHashArray(writer, frame.parentHashes);
      writer.uint(5); writer.bytes(frame.payloadCid);
      writer.uint(6); writer.bytes(frame.encryptedEvent);
      if (hasEnv) {
        writer.uint(7); writer.bytes(frame.pactiumEnvelopeJson!);
      }
      break;
    }
    case "room_sync_req":
      writer.mapHeader(5);
      writer.uint(0); writer.uint(34);
      writer.uint(1); writer.uint(frame.requestId);
      writer.uint(2); writeHashArray(writer, frame.knownHeads);
      writer.uint(3); writer.uint(frame.fromEpoch);
      writer.uint(4); writer.uint(frame.limit);
      break;
    case "room_snapshot_commit":
      writer.mapHeader(10);
      writer.uint(0); writer.uint(35);
      writer.uint(1); writer.uint(frame.requestId);
      writer.uint(2); writer.uint(frame.epoch);
      writer.uint(3); writer.bytes(frame.blindToken);
      writer.uint(4); writer.bytes(frame.prevStateRoot);
      writer.uint(5); writer.bytes(frame.deltaMerkleRoot);
      writer.uint(6); writer.bytes(frame.nextStateRoot);
      writer.uint(7); writer.bytes(frame.snapshotCid);
      writer.uint(8); writer.bytes(frame.encryptedSnapshot);
      writer.uint(9); writer.bytes(frame.pactiumProofJson);
      break;
    case "room_ack":
      writer.mapHeader(2);
      writer.uint(0); writer.uint(36);
      writer.uint(1); writer.uint(frame.deliverySequence);
      break;
  }
  return writer.finish();
}

export function encodeRoomStationFrame(frame: RoomStationFrame): Uint8Array {
  const est =
    frame.kind === "room_snapshot"
      ? frame.encryptedSnapshot.length + frame.pactiumProofJson.length + 512
      : frame.kind === "room_event"
        ? frame.encryptedEvent.length + (frame.pactiumEnvelopeJson?.length ?? 0) + 1024
        : 2048;
  const writer = new CborWriter(Math.min(MAX_ROOM_FRAME_BYTES, Math.max(256, est)));
  switch (frame.kind) {
    case "room_ready":
      writer.mapHeader(5);
      writer.uint(0); writer.uint(48);
      writer.uint(1); writer.bytes(frame.roomId);
      writer.uint(2); writer.uint(frame.epoch);
      writer.uint(3); writeHashArray(writer, frame.headHashes);
      writer.uint(4); writer.bytes(frame.stateRoot);
      break;
    case "room_result": {
      const extra =
        (frame.eventHash !== undefined ? 1 : 0) +
        (frame.stateRoot !== undefined ? 1 : 0) +
        (frame.failureClass !== undefined ? 1 : 0) +
        (frame.retryAfterMs !== undefined ? 1 : 0);
      writer.mapHeader(3 + extra);
      writer.uint(0); writer.uint(49);
      writer.uint(1); writer.uint(frame.requestId);
      writer.uint(2); writer.uint(frame.outcome);
      if (frame.eventHash !== undefined) { writer.uint(3); writer.bytes(frame.eventHash); }
      if (frame.stateRoot !== undefined) { writer.uint(4); writer.bytes(frame.stateRoot); }
      if (frame.failureClass !== undefined) { writer.uint(5); writer.uint(frame.failureClass); }
      if (frame.retryAfterMs !== undefined) { writer.uint(6); writer.uint(frame.retryAfterMs); }
      break;
    }
    case "room_event": {
      const hasEnv = frame.pactiumEnvelopeJson !== undefined;
      writer.mapHeader(hasEnv ? 9 : 8);
      writer.uint(0); writer.uint(50);
      writer.uint(1); writer.uint(frame.deliverySequence);
      writer.uint(2); writer.bytes(frame.eventHash);
      writer.uint(3); writer.uint(frame.epoch);
      writer.uint(4); writeHashArray(writer, frame.parentHashes);
      writer.uint(5); writer.bytes(frame.payloadCid);
      writer.uint(6); writer.bytes(frame.encryptedEvent);
      writer.uint(7); writer.bytes(frame.stateRoot);
      if (hasEnv) {
        writer.uint(8); writer.bytes(frame.pactiumEnvelopeJson!);
      }
      break;
    }
    case "room_snapshot":
      writer.mapHeader(8);
      writer.uint(0); writer.uint(51);
      writer.uint(1); writer.uint(frame.epoch);
      writer.uint(2); writer.bytes(frame.prevStateRoot);
      writer.uint(3); writer.bytes(frame.deltaMerkleRoot);
      writer.uint(4); writer.bytes(frame.nextStateRoot);
      writer.uint(5); writer.bytes(frame.snapshotCid);
      writer.uint(6); writer.bytes(frame.encryptedSnapshot);
      writer.uint(7); writer.bytes(frame.pactiumProofJson);
      break;
    case "room_sync_done":
      writer.mapHeader(4);
      writer.uint(0); writer.uint(52);
      writer.uint(1); writer.uint(frame.requestId);
      writer.uint(2); writeHashArray(writer, frame.headHashes);
      writer.uint(3); writer.bytes(frame.stateRoot);
      break;
  }
  return writer.finish();
}
