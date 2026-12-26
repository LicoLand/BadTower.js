/**
 * Protocol-neutral verifiable blind-room store powered by parameterized
 * `Pactium` (`blind_commitment` + `hash_dag` + `epoch_blind_token` +
 * `t-of-n` quorum + `snapshotPolicy`).
 *
 * The station possesses ZERO decryption keys and ZERO plaintext:
 * - Encrypted event and snapshot payloads are stored as opaque binary
 *   blocks in `PactiumStoragePort` (`do-sqlite` on Cloudflare Durable
 *   Objects or `node-sqlite` on self-hosted Node/Docker containers).
 * - Writes are gated at the edge by epoch blind write tokens, causal
 *   Hash-DAG parent checks, and ML-DSA-87 quorum signatures.
 * - Compacted encrypted snapshots are admitted only after verifying
 *   `(prevStateRoot, deltaMerkleRoot, nextStateRoot)` consistency proofs
 *   and quorum signatures.
 */
import {
  ENVELOPE_DOMAINS,
  ENVELOPE_VERSION_V1,
  PACTIUM_CRYPTO_SUITE,
  PACTIUM_SIGNATURE_ALGORITHM,
  bytesToHex,
  canonicalString,
  cidForBytes,
  concatBytes,
  constantTimeBytesEqual,
  createBlindCommit,
  createBlindCommitmentPolicy,
  createPactium,
  decodeStrictStandardBase64,
  hexToBytes,
  hmacSha256Bytes,
  parseStrictCanonicalJson,
  sha256Bytes,
  utf8Decode,
  utf8Encode,
  verifyMlDsa87,
  verifyQuorumEnvelope,
  type BlindCommit,
  type DagConsistencyResult,
  type DurableObjectStorageLike,
  type EligibleSigner,
  type LedgerInclusionProof,
  type PactiumCore,
  type PactiumLedgerHead,
  type PactiumStoragePort,
  type PactiumVerificationFailure,
  type ProofPolicyConfig,
  type QuorumPolicyConfig,
  type SnapshotDeltaEntry,
  type SnapshotPolicyConfig,
  type SnapshotProof,
} from "pactium";
import { createDurableObjectSqliteStoragePort } from "pactium/storage/do-sqlite";
import type { StoreMeter } from "./store";

export const ROOM_ID_BYTES = 32;
export const MAX_ROOM_PARENTS = 16;
export const MAX_ROOM_EVENT_BYTES = 524_288;
export const MAX_ROOM_SNAPSHOT_BYTES = 2_097_152;
export const ZERO_ROOT_32 = new Uint8Array(32);

const D_DAG_EVENT_HASH = utf8Encode("PACTIUM-V1/DAG/EVENT\0");
const D_SNAPSHOT_NEXT_STATE = utf8Encode("PACTIUM-V1/SNAPSHOT/NEXT-STATE-ROOT\0");
const HEX_64 = /^[0-9a-f]{64}$/u;
const SCOPE = "blind-room";
const SEQ_SCOPE = "blind-room:seq";
const META_KEY = "meta";
const SNAPSHOT_KEY = "latest-snapshot";
const EVENT_PREFIX = "event:";

function padSeq(seq: number): string {
  return String(Math.max(0, Math.floor(seq))).padStart(12, "0");
}

function sameSortedStrings(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export type BlindRoomFailureClass =
  | "invalid-request"
  | "invalid-blind-token"
  | "epoch-mismatch"
  | "fork-or-parent-conflict"
  | "invalid-proof"
  | "payload-too-large"
  | "internal-unavailable";

export interface BlindRoomConfigInput {
  readonly roomId: Uint8Array;
  readonly epoch?: number;
  readonly stateRoot?: Uint8Array;
  /** Optional 32-byte HKDF-derived Pactium epochAuthKey (zero decryption authority). */
  readonly epochAuthKey?: Uint8Array;
  /** Optional 32-byte binary epoch write-token HMAC key (zero decryption authority). */
  readonly writeTokenKey?: Uint8Array;
  /** Optional parameterized Pactium quorum policy (`single` | `roles` | `threshold`). */
  readonly quorumPolicy?: QuorumPolicyConfig;
  /** Optional parameterized Pactium snapshot policy. */
  readonly snapshotPolicy?: Partial<SnapshotPolicyConfig>;
  readonly maxPayloadBytes?: number;
  readonly requireEpochBlindToken?: boolean;
  readonly requireQuorumOnEpochAdvance?: boolean;
}

export interface StoredBinaryRoomEvent {
  readonly deliverySequence: number;
  readonly eventHash: Uint8Array;
  readonly epoch: number;
  readonly parentHashes: readonly Uint8Array[];
  readonly payloadCid: Uint8Array;
  readonly encryptedEvent: Uint8Array;
  readonly stateRoot: Uint8Array;
  readonly pactiumEnvelopeJson?: Uint8Array;
}

export interface StoredBinaryRoomSnapshot {
  readonly epoch: number;
  readonly prevStateRoot: Uint8Array;
  readonly deltaMerkleRoot: Uint8Array;
  readonly nextStateRoot: Uint8Array;
  readonly snapshotCid: Uint8Array;
  readonly encryptedSnapshot: Uint8Array;
  readonly pactiumProofJson: Uint8Array;
}

export type BinaryAppendOutcome =
  | {
      readonly ok: true;
      readonly event: StoredBinaryRoomEvent;
      readonly heads: readonly Uint8Array[];
      readonly stateRoot: Uint8Array;
    }
  | {
      readonly ok: false;
      readonly failure: BlindRoomFailureClass;
      readonly reason: string;
    };

export type BinarySnapshotOutcome =
  | {
      readonly ok: true;
      readonly snapshot: StoredBinaryRoomSnapshot;
      readonly heads: readonly Uint8Array[];
      readonly stateRoot: Uint8Array;
      readonly prunedEvents: number;
    }
  | {
      readonly ok: false;
      readonly failure: BlindRoomFailureClass;
      readonly reason: string;
    };

export interface BlindRoomInfo {
  readonly initialized: boolean;
  readonly revoked: boolean;
  readonly roomIdHex: string | null;
  readonly epoch: number;
  readonly stateRootHex: string;
  readonly headHashesHex: readonly string[];
  readonly eventCount: number;
  readonly hasSnapshot: boolean;
  readonly policyId: string | null;
}

interface PersistedEventIndex {
  readonly deliverySequence: number;
  readonly eventHashHex: string;
  readonly epoch: number;
  readonly parentHashesHex: string[];
  readonly payloadCidHex: string;
  readonly blobCid: string;
  readonly blobByteLength?: number;
  readonly stateRootHex: string;
  readonly envelopeBlobCid?: string;
  readonly envelopeByteLength?: number;
  /** True when this event merged/advanced the room to a single tip, so every prior seq is an ancestor. */
  readonly coversAllPrior?: boolean;
}

interface PersistedSnapshotIndex {
  readonly epoch: number;
  readonly prevStateRootHex: string;
  readonly deltaMerkleRootHex: string;
  readonly nextStateRootHex: string;
  readonly snapshotCidHex: string;
  readonly blobCid: string;
  readonly blobByteLength?: number;
  readonly proofBlobCid: string;
  readonly proofByteLength?: number;
}

interface PersistedRoomMeta {
  readonly roomIdHex: string;
  readonly initialized: boolean;
  readonly revoked: boolean;
  readonly epoch: number;
  readonly stateRootHex: string;
  readonly nextSeq: number;
  readonly firstSeq?: number;
  readonly eventCount?: number;
  readonly headHashesHex: string[];
  readonly writeTokenKeyHex: string | null;
  readonly epochAuthKeyHex: string | null;
  readonly policy: ProofPolicyConfig | null;
  readonly trackedBlobBytes: number;
}

export interface BlindRoomStoreOptions {
  readonly storage: PactiumStoragePort;
  readonly capacityBytes: () => number;
  readonly databaseBytes?: () => number;
  readonly meter?: StoreMeter;
  /** Protocol-supplied binary blind-token domain prefix (keeps station-core protocol-neutral). */
  readonly binaryTokenDomain?: Uint8Array;
}

function u64be(value: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), false);
  return out;
}

function u32be(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value >>> 0, false);
  return out;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    if (a[i]! !== b[i]!) return a[i]! - b[i]!;
  }
  return a.length - b.length;
}

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.length; i += 1) acc |= bytes[i]!;
  return acc === 0;
}

function largestPowerOfTwoLessThan(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** Binary RFC 6962 SHA-256 Merkle root over 32-byte leaves. */
export function computeBinaryMerkleRoot(leaves: readonly Uint8Array[]): Uint8Array {
  if (leaves.length === 0) return sha256Bytes(new Uint8Array(0));
  const hashed = leaves.map((leaf) => sha256Bytes(concatBytes(new Uint8Array([0x00]), leaf)));
  const reduce = (slice: readonly Uint8Array[]): Uint8Array => {
    if (slice.length === 1) return slice[0]!;
    const k = largestPowerOfTwoLessThan(slice.length);
    const left = reduce(slice.slice(0, k));
    const right = reduce(slice.slice(k));
    return sha256Bytes(concatBytes(new Uint8Array([0x01]), left, right));
  };
  return reduce(hashed);
}

/** Deterministic binary Hash-DAG event hash matching the light-client verifier. */
export function computeBinaryDagEventHash(
  epoch: number,
  sequence: number,
  parentHashes: readonly Uint8Array[],
  payloadCid: Uint8Array,
): Uint8Array {
  const sorted = [...parentHashes].sort(compareBytes);
  return sha256Bytes(
    concatBytes(
      D_DAG_EVENT_HASH,
      u64be(epoch),
      u64be(sequence),
      u32be(sorted.length),
      ...sorted,
      payloadCid,
    ),
  );
}

/** Deterministic binary snapshot nextStateRoot from `(prevStateRoot, deltaMerkleRoot, snapshotCid)`. */
export function computeBinaryNextStateRoot(
  prevStateRoot: Uint8Array,
  deltaMerkleRoot: Uint8Array,
  snapshotCid: Uint8Array,
): Uint8Array {
  return sha256Bytes(
    concatBytes(D_SNAPSHOT_NEXT_STATE, prevStateRoot, deltaMerkleRoot, snapshotCid),
  );
}

function defaultPolicy(roomIdHex: string, input: Partial<BlindRoomConfigInput> = {}): ProofPolicyConfig {
  const eligible = input.quorumPolicy?.eligibleSigners ?? [];
  const hasSigners = eligible.length > 0;
  const quorumPolicy: QuorumPolicyConfig = hasSigners
    ? input.quorumPolicy!
    : {
        mode: "single",
        minSigners: 1,
        eligibleSigners: [],
      };
  return createBlindCommitmentPolicy({
    policyId: `blind-room:${roomIdHex.slice(0, 16)}`,
    quorumPolicy,
    topologyMode: "hash_dag",
    blindCommitment: {
      maxPayloadBytes: input.maxPayloadBytes ?? MAX_ROOM_SNAPSHOT_BYTES,
      requireEpochBlindToken: input.requireEpochBlindToken ?? (input.epochAuthKey !== undefined),
      requireQuorumOnEpochAdvance: input.requireQuorumOnEpochAdvance ?? hasSigners,
    },
    snapshotPolicy: {
      enabled: input.snapshotPolicy?.enabled ?? true,
      requireConsistencyProof: input.snapshotPolicy?.requireConsistencyProof ?? true,
      requireQuorumSignature: input.snapshotPolicy?.requireQuorumSignature ?? hasSigners,
      pruneIntermediateDeltas: input.snapshotPolicy?.pruneIntermediateDeltas ?? true,
      ...(input.snapshotPolicy?.maxDeltasBeforeCompaction !== undefined
        ? { maxDeltasBeforeCompaction: input.snapshotPolicy.maxDeltasBeforeCompaction }
        : {}),
    },
  });
}

function parseByteArray32(raw: unknown): Uint8Array | null {
  if (raw instanceof Uint8Array && raw.length === 32) return raw;
  if (typeof raw === "string" && HEX_64.test(raw)) return hexToBytes(raw);
  if (Array.isArray(raw) && raw.length === 32) {
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) {
      const n = raw[i];
      if (typeof n !== "number" || !Number.isInteger(n) || n < 0 || n > 255) return null;
      out[i] = n;
    }
    return out;
  }
  return null;
}

/**
 * Verifies a wrapped-core ML-DSA-87 `SignedEnvelope` (`{ v: 1, cryptoSuite, domain, core, signatures }`)
 * or flat Pactium `SignedEnvelope` using pure-TS `pactium` (`verifyMlDsa87` + strict JCS).
 */
function verifyWrappedOrFlatEnvelope(
  rawJson: Uint8Array,
  quorumPolicy: QuorumPolicyConfig | null,
  expectedDomain?: string,
): { ok: true; core: Record<string, unknown>; verifiedKeyIds: string[] } | { ok: false; reason: string } {
  let parsed: unknown;
  try {
    parsed = parseStrictCanonicalJson(utf8Decode(rawJson));
  } catch {
    return { ok: false, reason: "envelope is not strict canonical JSON" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, reason: "envelope must be a JSON object" };
  }
  const obj = parsed as Record<string, unknown>;

  // Path A: Wrapped-core envelope `{ v: 1, cryptoSuite, domain, core, signatures }`
  if (
    "domain" in obj &&
    typeof obj.domain === "string" &&
    "core" in obj &&
    obj.core !== null &&
    typeof obj.core === "object" &&
    !Array.isArray(obj.core)
  ) {
    if (obj.v !== ENVELOPE_VERSION_V1 || obj.cryptoSuite !== PACTIUM_CRYPTO_SUITE) {
      return { ok: false, reason: "unsupported envelope version or cryptoSuite" };
    }
    if (expectedDomain !== undefined && obj.domain !== expectedDomain) {
      return { ok: false, reason: `unexpected envelope domain ${obj.domain}` };
    }
    if (!Array.isArray(obj.signatures) || obj.signatures.length === 0 || obj.signatures.length > 4) {
      return { ok: false, reason: "envelope must carry 1..4 signatures" };
    }
    let signingInput: Uint8Array;
    try {
      const canonical = canonicalString(obj.core);
      signingInput = utf8Encode(`${obj.domain}\0${canonical}`);
    } catch {
      return { ok: false, reason: "envelope core failed JCS canonicalization" };
    }

    const eligibleByKeyId = new Map<string, EligibleSigner>();
    if (quorumPolicy && quorumPolicy.eligibleSigners.length > 0) {
      for (const s of quorumPolicy.eligibleSigners) eligibleByKeyId.set(s.keyId, s);
    }

    const seen = new Set<string>();
    const verifiedKeyIds: string[] = [];
    const satisfiedRoles = new Set<string>();

    for (const entry of obj.signatures) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        return { ok: false, reason: "malformed signature entry" };
      }
      const sigObj = entry as Record<string, unknown>;
      if (sigObj.alg !== PACTIUM_SIGNATURE_ALGORITHM) {
        return { ok: false, reason: "unsupported signature algorithm" };
      }
      if (typeof sigObj.keyId !== "string" || sigObj.keyId.length === 0) {
        return { ok: false, reason: "missing keyId" };
      }
      const pairKey = `${sigObj.alg}:${sigObj.keyId}`;
      if (seen.has(pairKey)) return { ok: false, reason: "duplicate signer keyId" };
      seen.add(pairKey);

      if (typeof sigObj.sig !== "string") return { ok: false, reason: "missing signature bytes" };
      const sigBytes = decodeStrictStandardBase64(sigObj.sig);
      if (sigBytes === null) return { ok: false, reason: "invalid base64 signature" };

      let pubBytes: Uint8Array | null = null;
      if (eligibleByKeyId.size > 0) {
        const pinned = eligibleByKeyId.get(sigObj.keyId);
        if (!pinned) return { ok: false, reason: `unpinned signer ${sigObj.keyId}` };
        pubBytes = decodeStrictStandardBase64(pinned.pubkey);
        if (typeof sigObj.pubkey === "string") {
          const embedded = decodeStrictStandardBase64(sigObj.pubkey);
          if (!embedded || !pubBytes || !constantTimeBytesEqual(embedded, pubBytes)) {
            return { ok: false, reason: "embedded pubkey mismatches pinned signer" };
          }
        }
        for (const r of pinned.roles ?? []) satisfiedRoles.add(r);
      } else if (typeof sigObj.pubkey === "string") {
        pubBytes = decodeStrictStandardBase64(sigObj.pubkey);
      }
      if (pubBytes === null) return { ok: false, reason: "missing signer public key" };
      if (!verifyMlDsa87(pubBytes, signingInput, sigBytes)) {
        return { ok: false, reason: `ML-DSA-87 verification failed for ${sigObj.keyId}` };
      }
      verifiedKeyIds.push(sigObj.keyId);
    }

    const minSigners = quorumPolicy?.minSigners ?? 1;
    if (verifiedKeyIds.length < minSigners) {
      return { ok: false, reason: `quorum unmet: ${verifiedKeyIds.length} < ${minSigners}` };
    }
    for (const role of quorumPolicy?.requiredRoles ?? []) {
      if (!satisfiedRoles.has(role)) {
        return { ok: false, reason: `required role ${role} missing` };
      }
    }
    return { ok: true, core: obj.core as Record<string, unknown>, verifiedKeyIds };
  }

  // Path B: Pactium flat SignedEnvelope
  if (quorumPolicy && quorumPolicy.eligibleSigners.length > 0) {
    const res = verifyQuorumEnvelope(
      obj as Parameters<typeof verifyQuorumEnvelope>[0],
      quorumPolicy,
      { domain: expectedDomain ?? ENVELOPE_DOMAINS.blindCommit },
    );
    if (!res.ok) return { ok: false, reason: res.reason };
    return {
      ok: true,
      core: res.core as Record<string, unknown>,
      verifiedKeyIds: res.satisfiedSigners.map((s) => s.keyId),
    };
  }
  return { ok: false, reason: "flat envelope requires configured eligibleSigners policy" };
}

export class BlindRoomStore {
  private readonly storage: PactiumStoragePort;
  private readonly capacityBytesFn: () => number;
  private readonly databaseBytesFn?: () => number;
  private readonly meter?: StoreMeter;
  private readonly binaryTokenDomain: Uint8Array;
  private pactiumInstance: PactiumCore | null = null;
  private pactiumPolicyId: string | null = null;

  constructor(options: BlindRoomStoreOptions) {
    this.storage = options.storage;
    this.capacityBytesFn = options.capacityBytes;
    this.databaseBytesFn = options.databaseBytes;
    this.meter = options.meter;
    this.binaryTokenDomain = options.binaryTokenDomain ?? utf8Encode("PACTIUM-V1/EPOCH/BLIND-TOKEN\0");
  }

  private async ensureStorage(): Promise<void> {
    await this.storage.initialize();
  }

  private async loadMeta(): Promise<PersistedRoomMeta | null> {
    await this.ensureStorage();
    const raw = await this.storage.getProtocolObject(SCOPE, META_KEY, null);
    this.meter?.rowsRead("meta", raw === null ? 0 : 1);
    return raw as PersistedRoomMeta | null;
  }

  private async saveMeta(meta: PersistedRoomMeta): Promise<void> {
    await this.storage.putProtocolObject(SCOPE, META_KEY, meta);
    this.meter?.rowsWritten("meta", 1);
    this.observeStorage(meta.trackedBlobBytes);
  }

  private observeStorage(trackedBytes: number): void {
    const measured = this.databaseBytesFn ? this.databaseBytesFn() : trackedBytes;
    this.meter?.observeStorage(measured);
  }

  private capacityBytes(): number {
    const value = this.capacityBytesFn();
    return Number.isFinite(value) && value > 0 ? Math.floor(value) : 1_000_000_000;
  }

  private checkCapacity(meta: PersistedRoomMeta, additionalBytes: number): boolean {
    const cap = this.capacityBytes();
    if (this.databaseBytesFn) {
      return this.databaseBytesFn() + additionalBytes <= cap;
    }
    return meta.trackedBlobBytes + additionalBytes <= cap;
  }

  private pactiumFor(meta: PersistedRoomMeta): PactiumCore {
    const policy = meta.policy ?? defaultPolicy(meta.roomIdHex);
    if (this.pactiumInstance === null || this.pactiumPolicyId !== policy.policyId) {
      this.pactiumInstance = createPactium({ storage: this.storage, policy });
      this.pactiumPolicyId = policy.policyId;
    }
    return this.pactiumInstance;
  }

  private verifyBinaryToken(
    meta: PersistedRoomMeta,
    epoch: number,
    stateRoot: Uint8Array,
    candidate: Uint8Array,
  ): boolean {
    if (candidate.length !== 32 || isAllZero(candidate)) return false;
    if (meta.writeTokenKeyHex === null) return true;
    const key = hexToBytes(meta.writeTokenKeyHex);
    const input = concatBytes(
      this.binaryTokenDomain,
      utf8Encode(meta.roomIdHex),
      new Uint8Array([0]),
      u64be(epoch),
      stateRoot,
    );
    const expected = hmacSha256Bytes(key, input);
    return constantTimeBytesEqual(expected, candidate);
  }

  /**
   * Configure or initialize a blind room with parameterized Pactium policy
   * (`blind_commitment` + `hash_dag` + `t-of-n` quorum + `snapshotPolicy`)
   * and optional one-way epoch write-auth keys (ZERO decryption keys).
   */
  async configure(input: BlindRoomConfigInput): Promise<BlindRoomInfo> {
    if (input.roomId.length !== ROOM_ID_BYTES) {
      throw new Error("roomId must be 32 bytes");
    }
    const roomIdHex = bytesToHex(input.roomId);
    const existing = await this.loadMeta();
    if (existing?.revoked) {
      throw new Error("room is revoked");
    }
    const stateRoot = input.stateRoot ?? (existing ? hexToBytes(existing.stateRootHex) : ZERO_ROOT_32);
    if (stateRoot.length !== 32) throw new Error("stateRoot must be 32 bytes");
    const policy = defaultPolicy(roomIdHex, input);
    const nextMeta: PersistedRoomMeta = {
      roomIdHex,
      initialized: true,
      revoked: false,
      epoch: input.epoch ?? existing?.epoch ?? 0,
      stateRootHex: bytesToHex(stateRoot),
      nextSeq: existing?.nextSeq ?? 1,
      headHashesHex: existing?.headHashesHex ?? [],
      writeTokenKeyHex:
        input.writeTokenKey !== undefined
          ? bytesToHex(input.writeTokenKey)
          : (existing?.writeTokenKeyHex ?? null),
      epochAuthKeyHex:
        input.epochAuthKey !== undefined
          ? bytesToHex(input.epochAuthKey)
          : (existing?.epochAuthKeyHex ?? null),
      policy,
      trackedBlobBytes: existing?.trackedBlobBytes ?? 0,
    };
    await this.saveMeta(nextMeta);
    this.pactiumInstance = createPactium({ storage: this.storage, policy });
    this.pactiumPolicyId = policy.policyId;
    return this.info();
  }

  /**
   * Admit a client's binary `HELLO` on this room. Auto-initializes an
   * unconfigured room on first valid non-zero blind token; when a
   * `writeTokenKey` is configured, strictly verifies HMAC-SHA256.
   */
  async admitHello(input: {
    roomId: Uint8Array;
    epoch: number;
    stateRoot: Uint8Array;
    blindToken: Uint8Array;
  }): Promise<
    | { ok: true; epoch: number; headHashes: Uint8Array[]; stateRoot: Uint8Array }
    | { ok: false; failure: BlindRoomFailureClass; reason: string }
  > {
    if (input.roomId.length !== ROOM_ID_BYTES || input.stateRoot.length !== 32 || input.blindToken.length !== 32) {
      return { ok: false, failure: "invalid-request", reason: "invalid field sizes" };
    }
    if (isAllZero(input.blindToken)) {
      return { ok: false, failure: "invalid-blind-token", reason: "blind token cannot be zero" };
    }
    const roomIdHex = bytesToHex(input.roomId);
    let meta = await this.loadMeta();
    if (meta?.revoked) {
      return { ok: false, failure: "invalid-request", reason: "room revoked" };
    }
    if (meta === null) {
      const policy = defaultPolicy(roomIdHex);
      meta = {
        roomIdHex,
        initialized: true,
        revoked: false,
        epoch: input.epoch,
        stateRootHex: bytesToHex(input.stateRoot),
        nextSeq: 1,
        headHashesHex: [],
        writeTokenKeyHex: null,
        epochAuthKeyHex: null,
        policy,
        trackedBlobBytes: 0,
      };
      await this.saveMeta(meta);
    } else {
      if (meta.roomIdHex !== roomIdHex) {
        return { ok: false, failure: "invalid-request", reason: "room id mismatch" };
      }
      if (!this.verifyBinaryToken(meta, input.epoch, input.stateRoot, input.blindToken)) {
        return { ok: false, failure: "invalid-blind-token", reason: "blind write token verification failed" };
      }
    }
    return {
      ok: true,
      epoch: meta.epoch,
      headHashes: meta.headHashesHex.map(hexToBytes),
      stateRoot: hexToBytes(meta.stateRootHex),
    };
  }

  /**
   * Append one opaque encrypted room event through the binary Hash-DAG lane.
   * Verifies epoch, blind write token, parent linkage, optional ML-DSA-87
   * quorum envelope, capacity, and stores encrypted bytes opaquely in
   * `PactiumStoragePort`.
   */
  async appendBinaryEvent(input: {
    epoch: number;
    blindToken: Uint8Array;
    parentHashes: readonly Uint8Array[];
    payloadCid: Uint8Array;
    encryptedEvent: Uint8Array;
    pactiumEnvelopeJson?: Uint8Array;
  }): Promise<BinaryAppendOutcome> {
    if (
      input.blindToken.length !== 32 ||
      input.payloadCid.length !== 32 ||
      input.parentHashes.length > MAX_ROOM_PARENTS ||
      input.encryptedEvent.length === 0
    ) {
      return { ok: false, failure: "invalid-request", reason: "invalid append frame fields" };
    }
    if (input.encryptedEvent.length > MAX_ROOM_EVENT_BYTES) {
      return { ok: false, failure: "payload-too-large", reason: "encrypted event exceeds 524288 bytes" };
    }
    const meta = await this.loadMeta();
    if (meta === null || !meta.initialized || meta.revoked) {
      return { ok: false, failure: "invalid-request", reason: "room unavailable" };
    }

    const currentStateRoot = hexToBytes(meta.stateRootHex);
    const epochAdvanced = input.epoch > meta.epoch;
    if (input.epoch < meta.epoch) {
      return { ok: false, failure: "epoch-mismatch", reason: `epoch ${input.epoch} < current ${meta.epoch}` };
    }
    if (epochAdvanced) {
      const requireQuorum = meta.policy?.blindCommitment?.requireQuorumOnEpochAdvance ?? true;
      if (requireQuorum && input.pactiumEnvelopeJson === undefined) {
        return { ok: false, failure: "invalid-proof", reason: "epoch advance requires quorum SignedEnvelope" };
      }
    }

    if (!this.verifyBinaryToken(meta, input.epoch, currentStateRoot, input.blindToken)) {
      return { ok: false, failure: "invalid-blind-token", reason: "invalid epoch blind write token" };
    }

    let nextWriteTokenKeyHex = meta.writeTokenKeyHex;
    let nextEpochAuthKeyHex = meta.epochAuthKeyHex;
    if (input.pactiumEnvelopeJson !== undefined) {
      const verified = verifyWrappedOrFlatEnvelope(
        input.pactiumEnvelopeJson,
        meta.policy?.quorumPolicy ?? null,
      );
      if (!verified.ok) {
        return { ok: false, failure: "invalid-proof", reason: verified.reason };
      }
      if (epochAdvanced) {
        const wtk = verified.core.writeTokenKeyHex;
        if (typeof wtk === "string" && HEX_64.test(wtk)) nextWriteTokenKeyHex = wtk;
        const eak = verified.core.epochAuthKeyHex;
        if (typeof eak === "string" && HEX_64.test(eak)) nextEpochAuthKeyHex = eak;
      }
    }

    // Verify causal Hash-DAG parent linkage via O(1) indexed hash lookup (no full-table scan).
    const parentSet = new Set<string>();
    const currentEventCount = meta.eventCount ?? (meta.nextSeq > 1 ? 1 : 0);
    const hasExistingEvents = currentEventCount > 0 || meta.headHashesHex.length > 0;
    if (hasExistingEvents && input.parentHashes.length === 0) {
      return {
        ok: false,
        failure: "fork-or-parent-conflict",
        reason: "non-genesis event must reference existing parent hashes",
      };
    }
    for (const parent of input.parentHashes) {
      if (parent.length !== 32) {
        return { ok: false, failure: "invalid-request", reason: "parent hash must be 32 bytes" };
      }
      const hex = bytesToHex(parent);
      if (parentSet.has(hex)) {
        return { ok: false, failure: "fork-or-parent-conflict", reason: "duplicate parent hash" };
      }
      parentSet.add(hex);
      const existsInHeads = meta.headHashesHex.includes(hex);
      if (!existsInHeads) {
        const existsInEvents = (await this.getEventIndexByHash(hex)) !== null;
        if (!existsInEvents) {
          return {
            ok: false,
            failure: "fork-or-parent-conflict",
            reason: `missing parent ${hex}`,
          };
        }
      }
    }

    const addedBytes = input.encryptedEvent.length + (input.pactiumEnvelopeJson?.length ?? 0);
    if (!this.checkCapacity(meta, addedBytes)) {
      return { ok: false, failure: "payload-too-large", reason: "room capacity exceeded" };
    }

    const deliverySequence = meta.nextSeq;
    const eventHash = computeBinaryDagEventHash(
      input.epoch,
      deliverySequence,
      input.parentHashes,
      input.payloadCid,
    );
    const eventHashHex = bytesToHex(eventHash);

    const blobRecord = await this.storage.putBlock(input.encryptedEvent, {
      kind: "blind-room-event",
    });
    const blobCid = String(blobRecord.cid);
    let envelopeBlobCid: string | undefined;
    if (input.pactiumEnvelopeJson !== undefined) {
      const envRec = await this.storage.putBlock(input.pactiumEnvelopeJson, {
        kind: "blind-room-envelope",
      });
      envelopeBlobCid = String(envRec.cid);
    }

    const updatedHeads = meta.headHashesHex.filter((h) => !parentSet.has(h));
    if (!updatedHeads.includes(eventHashHex)) updatedHeads.push(eventHashHex);
    updatedHeads.sort();

    const sortedParentHex = [...parentSet].sort();
    const eventIndex: PersistedEventIndex = {
      deliverySequence,
      eventHashHex,
      epoch: input.epoch,
      parentHashesHex: sortedParentHex,
      payloadCidHex: bytesToHex(input.payloadCid),
      blobCid,
      blobByteLength: input.encryptedEvent.length,
      stateRootHex: meta.stateRootHex,
      coversAllPrior: updatedHeads.length === 1,
      ...(envelopeBlobCid !== undefined
        ? { envelopeBlobCid, envelopeByteLength: input.pactiumEnvelopeJson?.length ?? 0 }
        : {}),
    };
    await this.storage.putProtocolObject(SCOPE, `${EVENT_PREFIX}${eventHashHex}`, eventIndex);
    await this.storage.putProtocolObject(SEQ_SCOPE, padSeq(deliverySequence), eventHashHex);
    this.meter?.rowsWritten("submit", 2);

    const priorCount = meta.eventCount ?? (meta.nextSeq > 1 ? (await this.listEventKeys()).length - 1 : 0);
    const nextFirstSeq = priorCount === 0 ? deliverySequence : (meta.firstSeq ?? 1);
    const updatedMeta: PersistedRoomMeta = {
      ...meta,
      epoch: input.epoch,
      nextSeq: deliverySequence + 1,
      firstSeq: nextFirstSeq,
      eventCount: Math.max(0, priorCount) + 1,
      headHashesHex: updatedHeads,
      writeTokenKeyHex: nextWriteTokenKeyHex,
      epochAuthKeyHex: nextEpochAuthKeyHex,
      trackedBlobBytes: meta.trackedBlobBytes + addedBytes,
    };
    await this.saveMeta(updatedMeta);

    return {
      ok: true,
      event: {
        deliverySequence,
        eventHash,
        epoch: input.epoch,
        parentHashes: sortedParentHex.map(hexToBytes),
        payloadCid: input.payloadCid.slice(),
        encryptedEvent: input.encryptedEvent.slice(),
        stateRoot: currentStateRoot,
        ...(input.pactiumEnvelopeJson !== undefined
          ? { pactiumEnvelopeJson: input.pactiumEnvelopeJson.slice() }
          : {}),
      },
      heads: updatedHeads.map(hexToBytes),
      stateRoot: currentStateRoot,
    };
  }

  /**
   * Commit a compacted encrypted snapshot through the binary room lane.
   * Verifies `(prevStateRoot, deltaMerkleRoot, nextStateRoot)` consistency
   * proof (either binary `SnapshotConsistencyProof` or Pactium `SnapshotProof`)
   * and ML-DSA-87 quorum signatures before updating state root or pruning deltas.
   */
  async commitBinarySnapshot(input: {
    epoch: number;
    blindToken: Uint8Array;
    prevStateRoot: Uint8Array;
    deltaMerkleRoot: Uint8Array;
    nextStateRoot: Uint8Array;
    snapshotCid: Uint8Array;
    encryptedSnapshot: Uint8Array;
    pactiumProofJson: Uint8Array;
  }): Promise<BinarySnapshotOutcome> {
    if (
      input.blindToken.length !== 32 ||
      input.prevStateRoot.length !== 32 ||
      input.deltaMerkleRoot.length !== 32 ||
      input.nextStateRoot.length !== 32 ||
      input.snapshotCid.length !== 32 ||
      input.encryptedSnapshot.length === 0 ||
      input.pactiumProofJson.length === 0
    ) {
      return { ok: false, failure: "invalid-request", reason: "invalid snapshot commit fields" };
    }
    if (input.encryptedSnapshot.length > MAX_ROOM_SNAPSHOT_BYTES) {
      return { ok: false, failure: "payload-too-large", reason: "encrypted snapshot exceeds 2 MiB" };
    }
    const meta = await this.loadMeta();
    if (meta === null || !meta.initialized || meta.revoked) {
      return { ok: false, failure: "invalid-request", reason: "room unavailable" };
    }
    if (input.epoch !== meta.epoch) {
      return { ok: false, failure: "epoch-mismatch", reason: `snapshot epoch ${input.epoch} != ${meta.epoch}` };
    }
    const currentStateRoot = hexToBytes(meta.stateRootHex);
    if (!constantTimeBytesEqual(input.prevStateRoot, currentStateRoot)) {
      return { ok: false, failure: "fork-or-parent-conflict", reason: "prevStateRoot mismatches current room stateRoot" };
    }
    if (!this.verifyBinaryToken(meta, input.epoch, input.prevStateRoot, input.blindToken)) {
      return { ok: false, failure: "invalid-blind-token", reason: "invalid snapshot blind write token" };
    }

    let proofObj: unknown;
    try {
      proofObj = parseStrictCanonicalJson(utf8Decode(input.pactiumProofJson));
    } catch {
      return { ok: false, failure: "invalid-proof", reason: "snapshot proof is not valid canonical JSON" };
    }
    if (!proofObj || typeof proofObj !== "object" || Array.isArray(proofObj)) {
      return { ok: false, failure: "invalid-proof", reason: "snapshot proof must be a JSON object" };
    }
    const rec = proofObj as Record<string, unknown>;

    if (rec.kind === "pactium.snapshot-proof") {
      // Full Pactium SnapshotProof verification via PactiumCore
      const res = await this.pactiumFor(meta).commitSnapshot({
        proof: rec as unknown as SnapshotProof,
        expectedPrevStateRoot: `sha256:${meta.stateRootHex}`,
      });
      if (!res.ok) {
        return {
          ok: false,
          failure: "invalid-proof",
          reason: res.failures.map((f) => f.code).join(", ") || "pactium snapshot proof rejected",
        };
      }
    } else {
      // Binary SnapshotConsistencyProof verification
      const pPrev = parseByteArray32(rec.prevStateRoot);
      const pDelta = parseByteArray32(rec.deltaMerkleRoot);
      const pNext = parseByteArray32(rec.nextStateRoot);
      const pCid = parseByteArray32(rec.snapshotCid);
      if (!pPrev || !pDelta || !pNext || !pCid) {
        return { ok: false, failure: "invalid-proof", reason: "malformed snapshot proof roots" };
      }
      if (
        !constantTimeBytesEqual(pPrev, input.prevStateRoot) ||
        !constantTimeBytesEqual(pDelta, input.deltaMerkleRoot) ||
        !constantTimeBytesEqual(pNext, input.nextStateRoot) ||
        !constantTimeBytesEqual(pCid, input.snapshotCid)
      ) {
        return { ok: false, failure: "invalid-proof", reason: "snapshot proof roots disagree with frame fields" };
      }
      if (!Array.isArray(rec.deltaCids)) {
        return { ok: false, failure: "invalid-proof", reason: "missing deltaCids array" };
      }
      const deltaCids: Uint8Array[] = [];
      for (const item of rec.deltaCids) {
        const cid = parseByteArray32(item);
        if (!cid) return { ok: false, failure: "invalid-proof", reason: "invalid deltaCid entry" };
        deltaCids.push(cid);
      }
      const computedDeltaRoot = computeBinaryMerkleRoot(deltaCids);
      if (!constantTimeBytesEqual(computedDeltaRoot, input.deltaMerkleRoot)) {
        return { ok: false, failure: "invalid-proof", reason: "deltaMerkleRoot mismatch" };
      }
      const computedNextRoot = computeBinaryNextStateRoot(
        input.prevStateRoot,
        input.deltaMerkleRoot,
        input.snapshotCid,
      );
      if (!constantTimeBytesEqual(computedNextRoot, input.nextStateRoot)) {
        return { ok: false, failure: "invalid-proof", reason: "nextStateRoot consistency mismatch" };
      }

      const requireSig = meta.policy?.snapshotPolicy.requireQuorumSignature ?? false;
      if (rec.envelope !== null && rec.envelope !== undefined) {
        const envBytes = utf8Encode(JSON.stringify(rec.envelope));
        const verified = verifyWrappedOrFlatEnvelope(envBytes, meta.policy?.quorumPolicy ?? null);
        if (!verified.ok) {
          return { ok: false, failure: "invalid-proof", reason: verified.reason };
        }
        const expectedPrevHex = bytesToHex(input.prevStateRoot);
        const expectedDeltaHex = bytesToHex(input.deltaMerkleRoot);
        const expectedNextHex = bytesToHex(input.nextStateRoot);
        const expectedCidHex = bytesToHex(input.snapshotCid);
        if (
          verified.core.prevStateRoot !== expectedPrevHex ||
          verified.core.deltaMerkleRoot !== expectedDeltaHex ||
          verified.core.nextStateRoot !== expectedNextHex ||
          verified.core.snapshotCid !== expectedCidHex
        ) {
          return { ok: false, failure: "invalid-proof", reason: "snapshot envelope core mismatches proof roots" };
        }
      } else if (requireSig) {
        return { ok: false, failure: "invalid-proof", reason: "snapshot quorum signature required by policy" };
      }
    }

    const shouldPrune = meta.policy?.snapshotPolicy.pruneIntermediateDeltas ?? true;
    const prevSnapIndex = (await this.storage.getProtocolObject(
      SCOPE,
      SNAPSHOT_KEY,
      null,
    )) as PersistedSnapshotIndex | null;

    const addedBytes = input.encryptedSnapshot.length + input.pactiumProofJson.length;
    if (!shouldPrune && !this.checkCapacity(meta, addedBytes)) {
      return { ok: false, failure: "payload-too-large", reason: "room capacity exceeded" };
    }
    if (shouldPrune && addedBytes > this.capacityBytes()) {
      return { ok: false, failure: "payload-too-large", reason: "room capacity exceeded" };
    }

    const snapBlob = await this.storage.putBlock(input.encryptedSnapshot, {
      kind: "blind-room-snapshot",
    });
    const proofBlob = await this.storage.putBlock(input.pactiumProofJson, {
      kind: "blind-room-snapshot-proof",
    });
    const snapIndex: PersistedSnapshotIndex = {
      epoch: input.epoch,
      prevStateRootHex: bytesToHex(input.prevStateRoot),
      deltaMerkleRootHex: bytesToHex(input.deltaMerkleRoot),
      nextStateRootHex: bytesToHex(input.nextStateRoot),
      snapshotCidHex: bytesToHex(input.snapshotCid),
      blobCid: String(snapBlob.cid),
      blobByteLength: input.encryptedSnapshot.length,
      proofBlobCid: String(proofBlob.cid),
      proofByteLength: input.pactiumProofJson.length,
    };
    await this.storage.putProtocolObject(SCOPE, SNAPSHOT_KEY, snapIndex);
    this.meter?.rowsWritten("submit", 1);

    // Prune folded intermediate events + unreferenced ciphertext blocks when
    // snapshotPolicy.pruneIntermediateDeltas is enabled, and sweep superseded snapshot blocks.
    let prunedEvents = 0;
    let reclaimedTrackedBytes = 0;
    const retainBlockCids = new Set<string>([snapIndex.blobCid, snapIndex.proofBlobCid]);

    if (prevSnapIndex !== null) {
      if (prevSnapIndex.blobCid !== snapIndex.blobCid) {
        reclaimedTrackedBytes +=
          prevSnapIndex.blobByteLength ??
          Number((await this.storage.getBlock(prevSnapIndex.blobCid))?.byteLength ?? 0);
      }
      if (prevSnapIndex.proofBlobCid !== snapIndex.proofBlobCid) {
        reclaimedTrackedBytes +=
          prevSnapIndex.proofByteLength ??
          Number((await this.storage.getBlock(prevSnapIndex.proofBlobCid))?.byteLength ?? 0);
      }
    }

    if (shouldPrune) {
      const eventKeys = await this.listEventKeys();
      for (const key of eventKeys) {
        const idx = (await this.storage.getProtocolObject(
          SCOPE,
          key,
          null,
        )) as PersistedEventIndex | null;
        if (idx !== null) {
          reclaimedTrackedBytes +=
            idx.blobByteLength ??
            Number((await this.storage.getBlock(idx.blobCid))?.byteLength ?? 0);
          if (idx.envelopeBlobCid !== undefined) {
            reclaimedTrackedBytes +=
              idx.envelopeByteLength ??
              Number((await this.storage.getBlock(idx.envelopeBlobCid))?.byteLength ?? 0);
          }
        }
        if (this.storage.deleteProtocolObject) {
          await this.storage.deleteProtocolObject(SCOPE, key);
          prunedEvents += 1;
        }
      }
      const seqKeys = await this.listSeqKeys();
      for (const seqKey of seqKeys) {
        if (this.storage.deleteProtocolObject) {
          await this.storage.deleteProtocolObject(SEQ_SCOPE, seqKey);
        }
      }
    } else {
      const eventKeys = await this.listEventKeys();
      for (const key of eventKeys) {
        const idx = (await this.storage.getProtocolObject(
          SCOPE,
          key,
          null,
        )) as PersistedEventIndex | null;
        if (idx !== null) {
          retainBlockCids.add(idx.blobCid);
          if (idx.envelopeBlobCid !== undefined) retainBlockCids.add(idx.envelopeBlobCid);
        }
      }
    }

    if (this.storage.collectGarbage) {
      await this.storage.collectGarbage({
        roots: [...retainBlockCids],
        sweepKinds: [
          "blind-room-event",
          "blind-room-envelope",
          "blind-room-snapshot",
          "blind-room-snapshot-proof",
        ],
        dryRun: false,
      });
    }
    if (this.storage.reclaimDatabasePages) {
      await this.storage.reclaimDatabasePages();
    }

    const nextTrackedBlobBytes =
      Math.max(0, meta.trackedBlobBytes - reclaimedTrackedBytes) + addedBytes;
    const snapshotHeadHex = bytesToHex(input.snapshotCid);
    const updatedMeta: PersistedRoomMeta = {
      ...meta,
      stateRootHex: bytesToHex(input.nextStateRoot),
      headHashesHex: [snapshotHeadHex],
      ...(shouldPrune ? { firstSeq: meta.nextSeq, eventCount: 0 } : {}),
      trackedBlobBytes: nextTrackedBlobBytes,
    };
    await this.saveMeta(updatedMeta);

    return {
      ok: true,
      snapshot: {
        epoch: input.epoch,
        prevStateRoot: input.prevStateRoot.slice(),
        deltaMerkleRoot: input.deltaMerkleRoot.slice(),
        nextStateRoot: input.nextStateRoot.slice(),
        snapshotCid: input.snapshotCid.slice(),
        encryptedSnapshot: input.encryptedSnapshot.slice(),
        pactiumProofJson: input.pactiumProofJson.slice(),
      },
      heads: [input.snapshotCid.slice()],
      stateRoot: input.nextStateRoot.slice(),
      prunedEvents,
    };
  }

  /**
   * Sync missing causal events and latest verified snapshot after `knownHeads`.
   *
   * Uses indexed sequence & hash lookups (`O(limit)` for linear/merged backlogs)
   * and returns the exact causal frontier (`headHashes` / `stateRoot`) of the
   * delivered page whenever `hasMore` is true so a syncing client never persists
   * unreceived future heads or skips ancestors when >256 unseen events exist.
   */
  async syncBinary(input: {
    knownHeads: readonly Uint8Array[];
    fromEpoch: number;
    limit: number;
  }): Promise<{
    snapshot: StoredBinaryRoomSnapshot | null;
    events: StoredBinaryRoomEvent[];
    headHashes: Uint8Array[];
    stateRoot: Uint8Array;
    hasMore: boolean;
  }> {
    const meta = await this.loadMeta();
    if (meta === null || !meta.initialized || meta.revoked) {
      return { snapshot: null, events: [], headHashes: [], stateRoot: ZERO_ROOT_32, hasMore: false };
    }

    let snapshot: StoredBinaryRoomSnapshot | null = null;
    const snapIndex = (await this.storage.getProtocolObject(
      SCOPE,
      SNAPSHOT_KEY,
      null,
    )) as PersistedSnapshotIndex | null;
    if (snapIndex !== null && snapIndex.epoch >= input.fromEpoch) {
      const snapBlock = await this.storage.getBlock(snapIndex.blobCid);
      const proofBlock = await this.storage.getBlock(snapIndex.proofBlobCid);
      if (snapBlock?.bytes && proofBlock?.bytes) {
        snapshot = {
          epoch: snapIndex.epoch,
          prevStateRoot: hexToBytes(snapIndex.prevStateRootHex),
          deltaMerkleRoot: hexToBytes(snapIndex.deltaMerkleRootHex),
          nextStateRoot: hexToBytes(snapIndex.nextStateRootHex),
          snapshotCid: hexToBytes(snapIndex.snapshotCidHex),
          encryptedSnapshot: snapBlock.bytes,
          pactiumProofJson: proofBlock.bytes,
        };
      }
    }

    const knownHeadsHex = [...new Set(input.knownHeads.map(bytesToHex))].sort();
    const sortedMetaHeads = [...meta.headHashesHex].sort();

    // O(1) fast path: room has no unpruned events or client already holds all current heads.
    const firstSeq = meta.firstSeq ?? 1;
    const hasUnprunedEvents = meta.nextSeq > firstSeq && (meta.eventCount ?? 1) > 0;
    if (
      !hasUnprunedEvents ||
      (sortedMetaHeads.length > 0 && sameSortedStrings(knownHeadsHex, sortedMetaHeads))
    ) {
      return {
        snapshot,
        events: [],
        headHashes: meta.headHashesHex.map(hexToBytes),
        stateRoot: hexToBytes(meta.stateRootHex),
        hasMore: false,
      };
    }

    const pageLimit = Math.max(0, Math.min(256, Math.floor(input.limit)));
    const known = new Set<string>();
    const nodeCache = new Map<string, PersistedEventIndex>();
    let rowsRead = 0;

    const loadByHash = async (hashHex: string): Promise<PersistedEventIndex | null> => {
      const cached = nodeCache.get(hashHex);
      if (cached !== undefined) return cached;
      const loaded = await this.getEventIndexByHash(hashHex);
      rowsRead += 1;
      if (loaded !== null) nodeCache.set(hashHex, loaded);
      return loaded;
    };

    // Walk ancestors of knownHeads using O(1) hash PK lookups, stopping any branch
    // once it reaches a single-tip merge/linear event (`coversAllPrior === true`),
    // since every sequence <= floorSeq is guaranteed to be a causal ancestor of knownHeads.
    let floorSeq = firstSeq - 1;
    let highestKnownSeq = -1;
    let highestKnownStateRootHex: string | null = null;
    const pendingWalk: string[] = [];
    for (const h of knownHeadsHex) {
      known.add(h);
      const node = await loadByHash(h);
      if (node !== null) {
        if (node.deliverySequence > highestKnownSeq) {
          highestKnownSeq = node.deliverySequence;
          highestKnownStateRootHex = node.stateRootHex;
        }
        if (node.coversAllPrior) {
          if (node.deliverySequence > floorSeq) floorSeq = node.deliverySequence;
        } else {
          pendingWalk.push(h);
        }
      }
    }
    while (pendingWalk.length > 0) {
      const h = pendingWalk.pop()!;
      const node = await loadByHash(h);
      if (node === null || node.deliverySequence <= floorSeq) continue;
      if (node.coversAllPrior) {
        if (node.deliverySequence > floorSeq) floorSeq = node.deliverySequence;
        continue;
      }
      for (const p of node.parentHashesHex) {
        if (known.has(p)) continue;
        known.add(p);
        const parentNode = await loadByHash(p);
        if (parentNode === null || parentNode.deliverySequence <= floorSeq) continue;
        if (parentNode.coversAllPrior) {
          if (parentNode.deliverySequence > floorSeq) floorSeq = parentNode.deliverySequence;
        } else {
          pendingWalk.push(p);
        }
      }
    }

    // Indexed sequence range scan starting at `max(firstSeq, floorSeq + 1)` — stops
    // immediately after collecting `pageLimit + 1` missing events.
    const startSeq = Math.max(firstSeq, floorSeq + 1);
    const missingCandidates: PersistedEventIndex[] = [];
    let sawMissingSeqIndex = false;
    for (let seq = startSeq; seq < meta.nextSeq; seq += 1) {
      const hashHex = (await this.storage.getProtocolObject(
        SEQ_SCOPE,
        padSeq(seq),
        null,
      )) as string | null;
      rowsRead += 1;
      if (hashHex === null) {
        sawMissingSeqIndex = true;
        continue;
      }
      if (known.has(hashHex)) continue;
      const idx = await loadByHash(hashHex);
      if (idx === null || idx.epoch < input.fromEpoch) continue;
      missingCandidates.push(idx);
      if (missingCandidates.length > pageLimit) break;
    }

    // Backwards-compatible fallback if an older pre-index database lacked SEQ_SCOPE rows.
    if (sawMissingSeqIndex && missingCandidates.length <= pageLimit) {
      const keys = await this.listEventKeys();
      const byHash = new Map<string, PersistedEventIndex>();
      for (const key of keys) {
        const idx = (await this.storage.getProtocolObject(SCOPE, key, null)) as PersistedEventIndex | null;
        rowsRead += 1;
        if (idx !== null) byHash.set(idx.eventHashHex, idx);
      }
      const fallbackQueue = [...knownHeadsHex];
      while (fallbackQueue.length > 0) {
        const h = fallbackQueue.pop()!;
        const node = byHash.get(h);
        if (node) {
          for (const p of node.parentHashesHex) {
            if (!known.has(p)) {
              known.add(p);
              fallbackQueue.push(p);
            }
          }
        }
      }
      missingCandidates.length = 0;
      const sortedFallback = [...byHash.values()]
        .filter((e) => e.epoch >= input.fromEpoch && !known.has(e.eventHashHex))
        .sort((a, b) => a.deliverySequence - b.deliverySequence);
      for (let i = 0; i < sortedFallback.length && i <= pageLimit; i += 1) {
        missingCandidates.push(sortedFallback[i]!);
      }
    }

    this.meter?.rowsRead("claim", rowsRead);

    let hasMore = missingCandidates.length > pageLimit;
    let delivered = hasMore ? missingCandidates.slice(0, pageLimit) : missingCandidates;

    let responseHeadHashes: Uint8Array[];
    let responseStateRoot: Uint8Array;

    if (!hasMore) {
      responseHeadHashes = meta.headHashesHex.map(hexToBytes);
      responseStateRoot = hexToBytes(meta.stateRootHex);
    } else {
      // Compute the exact causal frontier of `known ∪ delivered` in topological order so
      // clients never record unreceived future heads. Also keep frontier <= MAX_ROOM_PARENTS
      // so the resulting ROOM_SYNC_DONE frame is always wire-valid.
      const frontier = new Set<string>(
        knownHeadsHex.length > 0
          ? knownHeadsHex
          : snapshot !== null && snapIndex !== null
            ? [snapIndex.snapshotCidHex]
            : [],
      );
      const boundedDelivered: PersistedEventIndex[] = [];
      for (const idx of delivered) {
        const nextFrontier = new Set(frontier);
        for (const p of idx.parentHashesHex) nextFrontier.delete(p);
        nextFrontier.add(idx.eventHashHex);
        if (nextFrontier.size > MAX_ROOM_PARENTS && boundedDelivered.length > 0) {
          hasMore = true;
          break;
        }
        frontier.clear();
        for (const h of nextFrontier) frontier.add(h);
        boundedDelivered.push(idx);
      }
      delivered = boundedDelivered;
      const frontierHex = [...frontier].sort().slice(0, MAX_ROOM_PARENTS);
      responseHeadHashes = frontierHex.map(hexToBytes);
      const lastDelivered = delivered.at(-1);
      if (lastDelivered !== undefined) {
        responseStateRoot = hexToBytes(lastDelivered.stateRootHex);
      } else if (snapshot !== null) {
        responseStateRoot = snapshot.nextStateRoot;
      } else if (highestKnownStateRootHex !== null) {
        responseStateRoot = hexToBytes(highestKnownStateRootHex);
      } else {
        responseStateRoot = ZERO_ROOT_32;
      }
    }

    const events: StoredBinaryRoomEvent[] = [];
    for (const idx of delivered) {
      const blob = await this.storage.getBlock(idx.blobCid);
      if (!blob?.bytes) continue;
      const envBlob = idx.envelopeBlobCid
        ? await this.storage.getBlock(idx.envelopeBlobCid)
        : null;
      events.push({
        deliverySequence: idx.deliverySequence,
        eventHash: hexToBytes(idx.eventHashHex),
        epoch: idx.epoch,
        parentHashes: idx.parentHashesHex.map(hexToBytes),
        payloadCid: hexToBytes(idx.payloadCidHex),
        encryptedEvent: blob.bytes,
        stateRoot: hexToBytes(idx.stateRootHex),
        ...(envBlob?.bytes ? { pactiumEnvelopeJson: envBlob.bytes } : {}),
      });
    }

    return {
      snapshot,
      events,
      headHashes: responseHeadHashes,
      stateRoot: responseStateRoot,
      hasMore,
    };
  }

  /**
   * Append a Pactium v1 `BlindCommit` + opaque encrypted payload blob directly
   * through `PactiumCore` (verifies `blindToken`, Hash-DAG parents, byte-size
   * bounds, and ML-DSA-87 quorum signatures).
   */
  async appendPactiumCommit(input: {
    commit: BlindCommit;
    ciphertext: Uint8Array;
    epochAuthKey?: Uint8Array;
  }): Promise<{
    ok: boolean;
    commit: BlindCommit;
    ledgerHead?: PactiumLedgerHead;
    inclusionProof?: LedgerInclusionProof;
    heads: readonly string[];
    failures: readonly PactiumVerificationFailure[];
  }> {
    const meta = await this.loadMeta();
    if (meta === null || !meta.initialized || meta.revoked) {
      return {
        ok: false,
        commit: input.commit,
        heads: [],
        failures: [{ protocol: "pactium.v1", layer: "blind-room", code: "room_unavailable", severity: "error" }],
      };
    }
    const actualCid = cidForBytes(input.ciphertext);
    if (actualCid !== input.commit.payloadCid || input.ciphertext.byteLength !== input.commit.payloadBytes) {
      return {
        ok: false,
        commit: input.commit,
        heads: [],
        failures: [
          {
            protocol: "pactium.v1",
            layer: "blind-room",
            code: "blind_commit_payload_cid_mismatch",
            severity: "error",
            message: "Encrypted blob CID or byte length disagrees with BlindCommit.",
          },
        ],
      };
    }
    if (!this.checkCapacity(meta, input.ciphertext.byteLength)) {
      return {
        ok: false,
        commit: input.commit,
        heads: [],
        failures: [{ protocol: "pactium.v1", layer: "blind-room", code: "room_capacity_exceeded", severity: "error" }],
      };
    }
    const authKey = input.epochAuthKey ?? (meta.epochAuthKeyHex ? hexToBytes(meta.epochAuthKeyHex) : undefined);
    const res = await this.pactiumFor(meta).appendBlindCommit({
      commit: input.commit,
      ...(authKey !== undefined ? { epochAuthKey: authKey } : {}),
    });
    if (!res.ok) return res;
    await this.storage.putBlock(input.ciphertext, { kind: "blind-room-pactium-event" });
    this.meter?.rowsWritten("submit", 1);
    const updatedMeta: PersistedRoomMeta = {
      ...meta,
      epoch: Math.max(meta.epoch, input.commit.epoch),
      trackedBlobBytes: meta.trackedBlobBytes + input.ciphertext.byteLength,
    };
    await this.saveMeta(updatedMeta);
    return res;
  }

  /**
   * Commit a Pactium v1 `SnapshotProof` + opaque encrypted snapshot blob via `PactiumCore`.
   */
  async commitPactiumSnapshot(input: {
    proof: SnapshotProof;
    snapshotCiphertext: Uint8Array;
    deltas?: readonly SnapshotDeltaEntry[];
    expectedPrevStateRoot?: string;
    now?: string;
  }): Promise<{
    ok: boolean;
    prunedCommitHashes: readonly string[];
    failures: readonly PactiumVerificationFailure[];
  }> {
    const meta = await this.loadMeta();
    if (meta === null || !meta.initialized || meta.revoked) {
      return {
        ok: false,
        prunedCommitHashes: [],
        failures: [{ protocol: "pactium.v1", layer: "blind-room", code: "room_unavailable", severity: "error" }],
      };
    }
    const actualCid = cidForBytes(input.snapshotCiphertext);
    if (
      actualCid !== input.proof.checkpoint.snapshotCid ||
      input.snapshotCiphertext.byteLength !== input.proof.checkpoint.snapshotBytes
    ) {
      return {
        ok: false,
        prunedCommitHashes: [],
        failures: [
          {
            protocol: "pactium.v1",
            layer: "blind-room",
            code: "snapshot_blob_cid_mismatch",
            severity: "error",
            message: "Encrypted snapshot blob CID or size disagrees with SnapshotProof.",
          },
        ],
      };
    }
    const pactium = this.pactiumFor(meta);
    const prevSnapshot = await pactium.getLatestSnapshot(meta.roomIdHex);
    const shouldPrune = meta.policy?.snapshotPolicy.pruneIntermediateDeltas ?? true;
    const commitsBefore = shouldPrune ? await pactium.listDagCommits(meta.roomIdHex) : [];
    const bytesByHash = new Map<string, number>();
    for (const c of commitsBefore) bytesByHash.set(c.commitHash, c.payloadBytes);

    const res = await pactium.commitSnapshot({
      proof: input.proof,
      ...(input.deltas !== undefined ? { deltas: input.deltas } : {}),
      ...(input.expectedPrevStateRoot !== undefined
        ? { expectedPrevStateRoot: input.expectedPrevStateRoot }
        : {}),
      ...(input.now !== undefined ? { now: input.now } : {}),
    });
    if (!res.ok) return res;
    const snapBlock = await this.storage.putBlock(input.snapshotCiphertext, {
      kind: "blind-room-pactium-snapshot",
    });
    this.meter?.rowsWritten("submit", 1);

    let reclaimedTrackedBytes = 0;
    if (
      prevSnapshot !== null &&
      prevSnapshot.checkpoint.snapshotCid !== input.proof.checkpoint.snapshotCid
    ) {
      reclaimedTrackedBytes += prevSnapshot.checkpoint.snapshotBytes;
    }
    if (res.prunedCommitHashes.length > 0) {
      for (const hash of res.prunedCommitHashes) {
        reclaimedTrackedBytes += bytesByHash.get(hash) ?? 0;
      }
    }
    if (
      (res.prunedCommitHashes.length > 0 || prevSnapshot !== null) &&
      this.storage.collectGarbage
    ) {
      const remainingCommits = await pactium.listDagCommits(meta.roomIdHex);
      const retainCids = new Set<string>([String(snapBlock.cid)]);
      for (const c of remainingCommits) retainCids.add(c.payloadCid);
      await this.storage.collectGarbage({
        roots: [...retainCids],
        sweepKinds: ["blind-room-pactium-event", "blind-room-pactium-snapshot"],
        dryRun: false,
      });
      if (this.storage.reclaimDatabasePages) {
        await this.storage.reclaimDatabasePages();
      }
    }

    const updatedMeta: PersistedRoomMeta = {
      ...meta,
      trackedBlobBytes:
        Math.max(0, meta.trackedBlobBytes - reclaimedTrackedBytes) +
        input.snapshotCiphertext.byteLength,
    };
    await this.saveMeta(updatedMeta);
    return res;
  }

  async verifyPactiumDagConsistency(input: {
    trustedHeadHashes?: readonly string[];
    expectedEpochRoots?: Readonly<Record<string, string>>;
  } = {}): Promise<DagConsistencyResult> {
    const meta = await this.loadMeta();
    if (meta === null) {
      return { ok: true, topologyMode: "hash_dag", heads: [], findings: [] };
    }
    return this.pactiumFor(meta).verifyDagConsistency({
      ledgerId: meta.roomIdHex,
      ...(input.trustedHeadHashes !== undefined ? { trustedHeadHashes: input.trustedHeadHashes } : {}),
      ...(input.expectedEpochRoots !== undefined ? { expectedEpochRoots: input.expectedEpochRoots } : {}),
    });
  }

  async getBlob(cid: string): Promise<Uint8Array | null> {
    await this.ensureStorage();
    const block = await this.storage.getBlock(cid);
    return block?.bytes ?? null;
  }

  async getPactiumHeads(): Promise<readonly string[]> {
    const meta = await this.loadMeta();
    if (meta === null) return [];
    return this.pactiumFor(meta).getDagHeads(meta.roomIdHex);
  }

  /**
   * Returns only the active frontier `BlindCommit` records referenced by
   * `getDagHeads()` in O(|heads|) reads (never scanning full commit history).
   */
  async listPactiumHeadCommits(): Promise<readonly BlindCommit[]> {
    const meta = await this.loadMeta();
    if (meta === null) return [];
    const pactium = this.pactiumFor(meta);
    const heads = await pactium.getDagHeads(meta.roomIdHex);
    const out: BlindCommit[] = [];
    for (const hash of heads) {
      const commit = await pactium.getDagCommit(meta.roomIdHex, hash);
      if (commit !== null) out.push(commit);
    }
    return out;
  }

  async storageStats(): Promise<{ readonly trackedBlobBytes: number; readonly eventCount: number }> {
    const meta = await this.loadMeta();
    if (meta === null) return { trackedBlobBytes: 0, eventCount: 0 };
    const eventCount = meta.eventCount ?? (await this.listEventKeys()).length;
    return { trackedBlobBytes: meta.trackedBlobBytes, eventCount };
  }

  async listPactiumCommits(): Promise<readonly BlindCommit[]> {
    const meta = await this.loadMeta();
    if (meta === null) return [];
    return this.pactiumFor(meta).listDagCommits(meta.roomIdHex);
  }

  async getLatestPactiumSnapshot(): Promise<SnapshotProof | null> {
    const meta = await this.loadMeta();
    if (meta === null) return null;
    return this.pactiumFor(meta).getLatestSnapshot(meta.roomIdHex);
  }

  async info(): Promise<BlindRoomInfo> {
    const meta = await this.loadMeta();
    if (meta === null) {
      return {
        initialized: false,
        revoked: false,
        roomIdHex: null,
        epoch: 0,
        stateRootHex: bytesToHex(ZERO_ROOT_32),
        headHashesHex: [],
        eventCount: 0,
        hasSnapshot: false,
        policyId: null,
      };
    }
    const eventCount = meta.eventCount ?? (await this.listEventKeys()).length;
    const snap = await this.storage.getProtocolObject(SCOPE, SNAPSHOT_KEY, null);
    return {
      initialized: meta.initialized,
      revoked: meta.revoked,
      roomIdHex: meta.roomIdHex,
      epoch: meta.epoch,
      stateRootHex: meta.stateRootHex,
      headHashesHex: meta.headHashesHex,
      eventCount,
      hasSnapshot: snap !== null,
      policyId: meta.policy?.policyId ?? null,
    };
  }

  async revoke(roomId?: Uint8Array): Promise<void> {
    const existing = await this.loadMeta();
    const roomIdHex = existing?.roomIdHex ?? (roomId ? bytesToHex(roomId) : bytesToHex(ZERO_ROOT_32));
    const keys = await this.listEventKeys();
    for (const key of keys) {
      if (this.storage.deleteProtocolObject) {
        await this.storage.deleteProtocolObject(SCOPE, key);
      }
    }
    const seqKeys = await this.listSeqKeys();
    for (const seqKey of seqKeys) {
      if (this.storage.deleteProtocolObject) {
        await this.storage.deleteProtocolObject(SEQ_SCOPE, seqKey);
      }
    }
    if (this.storage.deleteProtocolObject) {
      await this.storage.deleteProtocolObject(SCOPE, SNAPSHOT_KEY);
      if (existing !== null && this.storage.listProtocolObjectKeys) {
        const dagScope = `core:dag-commit:${existing.roomIdHex}`;
        const dagKeys = await this.storage.listProtocolObjectKeys(dagScope);
        for (const dagKey of dagKeys) {
          await this.storage.deleteProtocolObject(dagScope, dagKey);
        }
        await this.storage.deleteProtocolObject("core:dag-meta", existing.roomIdHex);
        await this.storage.deleteProtocolObject("core:snapshot", `${existing.roomIdHex}:latest`);
      }
    }
    if (this.storage.collectGarbage) {
      await this.storage.collectGarbage({
        roots: [],
        sweepKinds: [
          "blind-room-event",
          "blind-room-envelope",
          "blind-room-snapshot",
          "blind-room-snapshot-proof",
          "blind-room-pactium-event",
          "blind-room-pactium-snapshot",
        ],
        dryRun: false,
      });
    }
    if (this.storage.reclaimDatabasePages) {
      await this.storage.reclaimDatabasePages();
    }
    await this.saveMeta({
      roomIdHex,
      initialized: false,
      revoked: true,
      epoch: existing?.epoch ?? 0,
      stateRootHex: bytesToHex(ZERO_ROOT_32),
      nextSeq: 1,
      firstSeq: 1,
      eventCount: 0,
      headHashesHex: [],
      writeTokenKeyHex: null,
      epochAuthKeyHex: null,
      policy: null,
      trackedBlobBytes: 0,
    });
    this.meter?.rowsWritten("revoke", keys.length + seqKeys.length + 1);
  }

  async close(): Promise<void> {
    await this.storage.close();
  }

  private async getEventIndexByHash(hashHex: string): Promise<PersistedEventIndex | null> {
    return (await this.storage.getProtocolObject(
      SCOPE,
      `${EVENT_PREFIX}${hashHex}`,
      null,
    )) as PersistedEventIndex | null;
  }

  private async listEventKeys(): Promise<string[]> {
    if (!this.storage.listProtocolObjectKeys) return [];
    const all = await this.storage.listProtocolObjectKeys(SCOPE);
    return all.filter((k) => k.startsWith(EVENT_PREFIX));
  }

  private async listSeqKeys(): Promise<string[]> {
    if (!this.storage.listProtocolObjectKeys) return [];
    return this.storage.listProtocolObjectKeys(SEQ_SCOPE);
  }
}

/**
 * Factory creating a `BlindRoomStore` backed by Cloudflare Durable Objects
 * `SqlStorage` via `pactium/storage/do-sqlite` (zero `node:*` imports,
 * preserves WebSocket Hibernation).
 */
export function createDurableObjectBlindRoomStore(
  ctx: DurableObjectState,
  options: {
    capacityBytes: () => number;
    meter?: StoreMeter;
    binaryTokenDomain?: Uint8Array;
    tablePrefix?: string;
  },
): BlindRoomStore {
  const storage = createDurableObjectSqliteStoragePort(
    ctx.storage as unknown as DurableObjectStorageLike,
    {
      ...(options.tablePrefix !== undefined ? { tablePrefix: options.tablePrefix } : {}),
    },
  );
  return new BlindRoomStore({
    storage,
    capacityBytes: options.capacityBytes,
    databaseBytes: () => ctx.storage.sql.databaseSize,
    ...(options.meter !== undefined ? { meter: options.meter } : {}),
    ...(options.binaryTokenDomain !== undefined
      ? { binaryTokenDomain: options.binaryTokenDomain }
      : {}),
  });
}

export { createBlindCommit };
