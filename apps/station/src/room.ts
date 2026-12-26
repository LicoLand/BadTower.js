/**
 * The composed `BlindRoom` Durable Object: one verifiable blind room per
 * 32-byte room id, backed by `BlindRoomStore` (`@badtower/station-core`) on
 * `pactium/storage/do-sqlite` and driven by the `cordinary.room.v1`
 * hibernatable WebSocket listener (`@badtower/plugin-cordinary`).
 *
 * The station possesses ZERO decryption keys and ZERO plaintext: it verifies
 * epoch blind write tokens, causal Hash-DAG parent linkage, ML-DSA-87 quorum
 * signatures, and `(prevStateRoot, deltaMerkleRoot, nextStateRoot)` snapshot
 * consistency proofs at the edge.
 */
import { DurableObject } from "cloudflare:workers";
import {
  METRICS,
  createDurableObjectBlindRoomStore,
  hexToBytes,
  resolvePlan,
  type BlindRoomConfigInput,
  type BlindRoomStore,
  type Operation,
  type PlanName,
  type StoreMeter,
} from "@badtower/station-core";
import {
  CORDINARY_ROOM_TOKEN_DOMAIN,
  CordinaryRoom,
} from "@badtower/plugin-cordinary";
import {
  decodeStrictStandardBase64,
  type BlindCommit,
  type SnapshotDeltaEntry,
  type SnapshotProof,
} from "pactium";

export interface RoomRpcJsonResult {
  readonly ok: boolean;
  readonly status: number;
  readonly bodyJson: string;
}

interface RoomConfigRequest {
  readonly epoch?: number;
  readonly stateRootHex?: string;
  readonly writeTokenKeyHex?: string;
  readonly epochAuthKeyHex?: string;
  readonly quorumPolicy?: BlindRoomConfigInput["quorumPolicy"];
  readonly snapshotPolicy?: BlindRoomConfigInput["snapshotPolicy"];
  readonly maxPayloadBytes?: number;
  readonly requireEpochBlindToken?: boolean;
  readonly requireQuorumOnEpochAdvance?: boolean;
}

function parseOptionalHex32(name: string, hex: string | undefined): Uint8Array | undefined {
  if (hex === undefined) return undefined;
  const decoded = hexToBytes(hex);
  if (decoded === null || decoded.length !== 32) {
    throw new Error(`invalid ${name}`);
  }
  return decoded;
}

export class BlindRoom extends DurableObject<Env> {
  private readonly store: BlindRoomStore;
  private readonly room: CordinaryRoom;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    resolvePlan(env);
    const meter: StoreMeter = {
      rowsRead: (operation, count) =>
        METRICS.rowsRead(operation, count, this.planName()),
      rowsWritten: (operation, count) =>
        METRICS.rowsWritten(operation, count, this.planName()),
      observeStorage: (bytes) =>
        METRICS.observeStorage(this.ctx.id.toString(), bytes),
    };
    this.store = createDurableObjectBlindRoomStore(ctx, {
      capacityBytes: () => resolvePlan(this.env).mailboxCapacityBytes,
      meter,
      binaryTokenDomain: CORDINARY_ROOM_TOKEN_DOMAIN,
    });
    this.room = new CordinaryRoom({
      ctx,
      store: this.store,
      roomId: () => this.roomId(),
    });
  }

  private planName(): PlanName {
    return resolvePlan(this.env).name;
  }

  private async timed<T>(operation: Operation, fn: () => Promise<T> | T): Promise<T> {
    const started = Date.now();
    METRICS.doRequest(operation, this.planName());
    try {
      return await fn();
    } finally {
      METRICS.doActiveMs(operation, this.planName(), Date.now() - started);
    }
  }

  private roomId(): Uint8Array {
    const id = hexToBytes(this.ctx.id.name ?? "");
    if (id === null || id.length !== 32) throw new Error("room id mismatch");
    return id;
  }

  override async fetch(_request: Request): Promise<Response> {
    return this.timed("room_ws", () => this.room.accept());
  }

  override async webSocketMessage(
    ws: WebSocket,
    message: string | ArrayBuffer,
  ): Promise<void> {
    const started = Date.now();
    METRICS.wsMessageIn(this.planName());
    try {
      await this.room.onMessage(ws, message);
    } finally {
      METRICS.doActiveMs("room_ws", this.planName(), Date.now() - started);
    }
  }

  async configureRoomJson(bodyJson: string): Promise<RoomRpcJsonResult> {
    return this.timed("room_config", async () => {
      let input: RoomConfigRequest;
      try {
        const parsed = JSON.parse(bodyJson);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return { ok: false, status: 400, bodyJson: "" };
        }
        input = parsed as RoomConfigRequest;
      } catch {
        return { ok: false, status: 400, bodyJson: "" };
      }
      try {
        const stateRoot = parseOptionalHex32("stateRootHex", input.stateRootHex);
        const writeTokenKey = parseOptionalHex32("writeTokenKeyHex", input.writeTokenKeyHex);
        const epochAuthKey = parseOptionalHex32("epochAuthKeyHex", input.epochAuthKeyHex);
        const info = await this.store.configure({
          roomId: this.roomId(),
          ...(input.epoch !== undefined ? { epoch: input.epoch } : {}),
          ...(stateRoot !== undefined ? { stateRoot } : {}),
          ...(writeTokenKey !== undefined ? { writeTokenKey } : {}),
          ...(epochAuthKey !== undefined ? { epochAuthKey } : {}),
          ...(input.quorumPolicy !== undefined ? { quorumPolicy: input.quorumPolicy } : {}),
          ...(input.snapshotPolicy !== undefined ? { snapshotPolicy: input.snapshotPolicy } : {}),
          ...(input.maxPayloadBytes !== undefined ? { maxPayloadBytes: input.maxPayloadBytes } : {}),
          ...(input.requireEpochBlindToken !== undefined
            ? { requireEpochBlindToken: input.requireEpochBlindToken }
            : {}),
          ...(input.requireQuorumOnEpochAdvance !== undefined
            ? { requireQuorumOnEpochAdvance: input.requireQuorumOnEpochAdvance }
            : {}),
        });
        return { ok: true, status: 200, bodyJson: JSON.stringify(info) };
      } catch {
        return { ok: false, status: 403, bodyJson: "" };
      }
    });
  }

  async appendPactiumCommitJson(bodyJson: string): Promise<RoomRpcJsonResult> {
    return this.timed("room_commit", async () => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(bodyJson);
      } catch {
        return { ok: false, status: 400, bodyJson: "" };
      }
      if (
        !parsed ||
        typeof parsed !== "object" ||
        Array.isArray(parsed) ||
        typeof (parsed as Record<string, unknown>).ciphertextBase64 !== "string"
      ) {
        return { ok: false, status: 400, bodyJson: "" };
      }
      const input = parsed as { commit: BlindCommit; ciphertextBase64: string };
      const bytes = decodeStrictStandardBase64(input.ciphertextBase64);
      if (bytes === null) {
        return {
          ok: false,
          status: 422,
          bodyJson: JSON.stringify({
            ok: false,
            failures: [
              {
                protocol: "pactium.v1",
                layer: "blind-room",
                code: "invalid_ciphertext_base64",
                severity: "error",
              },
            ],
          }),
        };
      }
      const result = await this.store.appendPactiumCommit({
        commit: input.commit,
        ciphertext: bytes,
      });
      return {
        ok: result.ok,
        status: result.ok ? 200 : 422,
        bodyJson: JSON.stringify(result),
      };
    });
  }

  async commitPactiumSnapshotJson(bodyJson: string): Promise<RoomRpcJsonResult> {
    return this.timed("room_snapshot", async () => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(bodyJson);
      } catch {
        return { ok: false, status: 400, bodyJson: "" };
      }
      if (
        !parsed ||
        typeof parsed !== "object" ||
        Array.isArray(parsed) ||
        typeof (parsed as Record<string, unknown>).snapshotCiphertextBase64 !== "string"
      ) {
        return { ok: false, status: 400, bodyJson: "" };
      }
      const input = parsed as {
        proof: SnapshotProof;
        snapshotCiphertextBase64: string;
        deltas?: readonly SnapshotDeltaEntry[];
        expectedPrevStateRoot?: string;
      };
      const bytes = decodeStrictStandardBase64(input.snapshotCiphertextBase64);
      if (bytes === null) {
        return {
          ok: false,
          status: 422,
          bodyJson: JSON.stringify({
            ok: false,
            failures: [
              {
                protocol: "pactium.v1",
                layer: "blind-room",
                code: "invalid_snapshot_base64",
                severity: "error",
              },
            ],
          }),
        };
      }
      const result = await this.store.commitPactiumSnapshot({
        proof: input.proof,
        snapshotCiphertext: bytes,
        ...(input.deltas !== undefined ? { deltas: input.deltas } : {}),
        ...(input.expectedPrevStateRoot !== undefined
          ? { expectedPrevStateRoot: input.expectedPrevStateRoot }
          : {}),
      });
      return {
        ok: result.ok,
        status: result.ok ? 200 : 422,
        bodyJson: JSON.stringify(result),
      };
    });
  }

  async syncStateJson(): Promise<string> {
    return this.timed("room_sync", async () => {
      const [info, heads, commits, latestSnapshot] = await Promise.all([
        this.store.info(),
        this.store.getPactiumHeads(),
        this.store.listPactiumHeadCommits(),
        this.store.getLatestPactiumSnapshot(),
      ]);
      return JSON.stringify({ info, heads, commits, latestSnapshot });
    });
  }

  async revoke(): Promise<void> {
    return this.timed("room_revoke", async () => {
      await this.store.revoke(this.roomId());
      this.room.revoked();
    });
  }
}
