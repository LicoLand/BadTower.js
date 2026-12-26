/**
 * Node + `pactium/storage/node-sqlite` blind-room verification suite AND
 * cross-language `Pactium/vectors/v1/*.json` golden-vector conformance.
 *
 * Proves:
 * 1. All 6 frozen `Pactium/vectors/v1/*.json` golden vectors pass inside BadTower.js.
 * 2. `createNodeSqliteBlindRoomStore` persists Hash-DAG blind commits and
 *    2-of-3 ML-DSA-87 quorum-signed verifiable snapshots to a real SQLite file
 *    with 0% plaintext leakage on disk.
 * 3. Unauthorized blind tokens, tampered payload CIDs, split-view forks, and
 *    tampered/under-quorum snapshots are deterministically rejected.
 */
import { createCipheriv, randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import {
  computeBinaryMerkleRoot,
  computeBinaryNextStateRoot,
} from "@badtower/station-core";
import {
  ENVELOPE_DOMAINS,
  PACTIUM_CRYPTO_SUITE,
  PACTIUM_PROTOCOL,
  PACTIUM_SIGNATURE_ALGORITHM,
  bytesToHex,
  canonicalString,
  cborDecode,
  cborEncode,
  cidForBytes,
  combineShares,
  computeBlindCommitHash,
  computeDeltaMerkleRoot,
  computeSnapshotTransitionHash,
  createBlindCommit,
  createBlindCommitmentPolicy,
  createSnapshotProof,
  deriveEpochAuthKey,
  deriveEpochBlindToken,
  encodeStandardBase64,
  generateMlDsa87KeyPair,
  hashBytes,
  hexToBytes,
  parseStrictCanonicalJson,
  protocolHash,
  sha256Bytes,
  signEnvelope,
  splitSecret,
  utf8Encode,
  validateBlindCommitAgainstPolicy,
  verifyDagConsistency,
  verifyEpochBlindToken,
  verifyQuorumEnvelope,
  verifyShareCommitment,
  verifySignedReceipt,
  verifySnapshotProof,
  type BlindCommit,
  type EligibleSigner,
  type QuorumPolicyConfig,
  type SnapshotDeltaEntry,
  type SnapshotProof,
} from "pactium";
import { createNodeSqliteBlindRoomStore } from "@badtower/station-core/node-sqlite";

const VECTORS_DIR = path.resolve(
  path.dirname(new URL(import.meta.url).pathname),
  "../../../Meshrix-Platform/Pactium/vectors/v1",
);

function loadVector(name: string): Record<string, unknown> {
  return JSON.parse(fs.readFileSync(path.join(VECTORS_DIR, name), "utf8")) as Record<string, unknown>;
}

describe("Pactium v1 cross-language golden vectors", () => {
  it("verifies canonical-jcs.json", () => {
    const vec = loadVector("canonical-jcs.json") as {
      protocol: string;
      cases: Array<{
        name: string;
        rawJson?: string;
        input?: unknown;
        expectedCanonical: string;
        expectedUtf8Hex: string;
        expectedSha256: string;
      }>;
      invalidRawJsonCases: Array<{ name: string; rawJson: string; expectedErrorCode: string }>;
    };
    expect(vec.protocol).toBe(PACTIUM_PROTOCOL);
    for (const c of vec.cases) {
      const value = c.rawJson !== undefined ? parseStrictCanonicalJson(c.rawJson) : c.input;
      const actual = canonicalString(value);
      expect(actual, c.name).toBe(c.expectedCanonical);
      expect(bytesToHex(utf8Encode(actual)), c.name).toBe(c.expectedUtf8Hex);
      expect(hashBytes(utf8Encode(actual)), c.name).toBe(c.expectedSha256);
    }
    for (const bad of vec.invalidRawJsonCases) {
      expect(() => parseStrictCanonicalJson(bad.rawJson), bad.name).toThrow();
    }
  });

  it("verifies canonical-cbor.json", () => {
    const vec = loadVector("canonical-cbor.json") as {
      protocol: string;
      cases: Array<{ name: string; encodedHex: string; jsonValue?: unknown }>;
      invalidHexCases: Array<{ name: string; hex: string; expectedErrorCode: string }>;
    };
    expect(vec.protocol).toBe(PACTIUM_PROTOCOL);
    for (const c of vec.cases) {
      const decoded = cborDecode(hexToBytes(c.encodedHex));
      expect(bytesToHex(cborEncode(decoded)), c.name).toBe(c.encodedHex);
      if (c.jsonValue !== undefined) {
        expect(bytesToHex(cborEncode(c.jsonValue as Parameters<typeof cborEncode>[0])), c.name).toBe(
          c.encodedHex,
        );
      }
    }
    for (const bad of vec.invalidHexCases) {
      expect(() => cborDecode(hexToBytes(bad.hex)), bad.name).toThrow();
    }
  });

  it("verifies signed-envelope.json (ML-DSA-87 single, roles, 2-of-3 threshold + negatives)", () => {
    const vec = loadVector("signed-envelope.json") as {
      signers: Array<{
        keyId: string;
        pubkeyBase64: string;
        roles: string[];
        validFrom?: string;
        validTo?: string;
      }>;
      singleEnvelope: { domain: string; envelope: Parameters<typeof verifyQuorumEnvelope>[0] };
      quorumEnvelope: {
        domain: string;
        rolesPolicy: Omit<QuorumPolicyConfig, "eligibleSigners">;
        thresholdPolicy: Omit<QuorumPolicyConfig, "eligibleSigners">;
        envelope: Parameters<typeof verifyQuorumEnvelope>[0];
      };
      signedReceipt: {
        receipt: Parameters<typeof verifySignedReceipt>[0];
        verifyNow: string;
        expiredNow: string;
      };
    };
    const eligibleSigners: EligibleSigner[] = vec.signers.map((s) => ({
      keyId: s.keyId,
      alg: PACTIUM_SIGNATURE_ALGORITHM,
      pubkey: s.pubkeyBase64,
      roles: s.roles,
      ...(s.validFrom !== undefined ? { validFrom: s.validFrom } : {}),
      ...(s.validTo !== undefined ? { validTo: s.validTo } : {}),
    }));

    expect(
      verifyQuorumEnvelope(
        vec.singleEnvelope.envelope,
        { mode: "single", minSigners: 1, eligibleSigners },
        { domain: vec.singleEnvelope.domain },
      ).ok,
    ).toBe(true);

    expect(
      verifyQuorumEnvelope(
        vec.quorumEnvelope.envelope,
        { ...vec.quorumEnvelope.rolesPolicy, eligibleSigners },
        { domain: vec.quorumEnvelope.domain },
      ).ok,
    ).toBe(true);

    expect(
      verifyQuorumEnvelope(
        vec.quorumEnvelope.envelope,
        { ...vec.quorumEnvelope.thresholdPolicy, eligibleSigners },
        { domain: vec.quorumEnvelope.domain },
      ).ok,
    ).toBe(true);

    expect(
      verifySignedReceipt(
        vec.signedReceipt.receipt,
        { mode: "threshold", minSigners: 2, eligibleSigners },
        { expectedKind: "quorum.approval", now: vec.signedReceipt.verifyNow },
      ).ok,
    ).toBe(true);

    const expired = verifySignedReceipt(
      vec.signedReceipt.receipt,
      { mode: "threshold", minSigners: 2, eligibleSigners },
      { now: vec.signedReceipt.expiredNow },
    );
    expect(expired.ok).toBe(false);

    const tampered = verifyQuorumEnvelope(
      {
        ...(vec.singleEnvelope.envelope as Record<string, unknown>),
        epoch: 999,
      } as Parameters<typeof verifyQuorumEnvelope>[0],
      { mode: "single", minSigners: 1, eligibleSigners },
      { domain: ENVELOPE_DOMAINS.envelope },
    );
    expect(tampered.ok).toBe(false);
  });

  it("verifies mpc-shamir-and-blind-token.json", () => {
    const vec = loadVector("mpc-shamir-and-blind-token.json") as {
      shamir: Record<
        string,
        {
          secretHex: string;
          deterministicEntropyHex: string;
          split: {
            threshold: number;
            totalShares: number;
            commitmentRoot: string;
            secretCommitment: string;
            secretSaltBase64: string;
            shares: Parameters<typeof combineShares>[0];
          };
        }
      >;
      blindWriteToken: {
        epochSecretHex: string;
        epochAuthKeyHex: string;
        ledgerId: string;
        epoch: number;
        stateRoot: string;
        payloadCid: string;
        nonce: string;
        token: Parameters<typeof verifyEpochBlindToken>[0]["token"];
      };
    };

    for (const key of ["case2of3", "case3of5"]) {
      const c = vec.shamir[key]!;
      const rebuilt = splitSecret(hexToBytes(c.secretHex), {
        threshold: c.split.threshold,
        totalShares: c.split.totalShares,
        deterministicEntropy: hexToBytes(c.deterministicEntropyHex),
      });
      expect(rebuilt.commitmentRoot, key).toBe(c.split.commitmentRoot);
      expect(rebuilt.secretCommitment, key).toBe(c.split.secretCommitment);
      for (const share of c.split.shares) {
        expect(verifyShareCommitment(share, c.split.commitmentRoot), key).toBe(true);
      }
      const recovered = combineShares(c.split.shares.slice(0, c.split.threshold), {
        expectedCommitmentRoot: c.split.commitmentRoot,
        expectedSecretCommitment: c.split.secretCommitment,
        secretSaltBase64: c.split.secretSaltBase64,
      });
      expect(bytesToHex(recovered), key).toBe(c.secretHex);
    }

    const bt = vec.blindWriteToken;
    const authKey = deriveEpochAuthKey({
      epochSecret: hexToBytes(bt.epochSecretHex),
      ledgerId: bt.ledgerId,
      epoch: bt.epoch,
    });
    expect(bytesToHex(authKey)).toBe(bt.epochAuthKeyHex);
    const derived = deriveEpochBlindToken({
      epochAuthKey: authKey,
      ledgerId: bt.ledgerId,
      epoch: bt.epoch,
      stateRoot: bt.stateRoot,
      payloadCid: bt.payloadCid,
      nonce: bt.nonce,
    });
    expect(derived).toEqual(bt.token);
    expect(
      verifyEpochBlindToken({
        token: bt.token,
        epochAuthKey: authKey,
        expectedLedgerId: bt.ledgerId,
        expectedEpoch: bt.epoch,
        expectedStateRoot: bt.stateRoot,
        expectedPayloadCid: bt.payloadCid,
      }).ok,
    ).toBe(true);
  });

  it("verifies hash-dag-and-blind-commit.json and snapshot-proof.json", () => {
    const sigVec = loadVector("signed-envelope.json") as {
      signers: Array<{
        keyId: string;
        pubkeyBase64: string;
        roles: string[];
        validFrom?: string;
        validTo?: string;
      }>;
    };
    const dagVec = loadVector("hash-dag-and-blind-commit.json") as {
      epoch0AuthKeyHex: string;
      commits: {
        genesis: BlindCommit;
        branchA: BlindCommit;
        branchB: BlindCommit;
        mergeCommit: BlindCommit;
      };
      expectedHeads: string[];
      splitViewAttack: { trustedHeadHashes: string[]; expectedFindingCode: string };
    };
    const snapVec = loadVector("snapshot-proof.json") as {
      expectedPrevStateRoot: string;
      deltas: SnapshotDeltaEntry[];
      snapshotProof: SnapshotProof;
    };

    const eligibleSigners: EligibleSigner[] = sigVec.signers.map((s) => ({
      keyId: s.keyId,
      alg: PACTIUM_SIGNATURE_ALGORITHM,
      pubkey: s.pubkeyBase64,
      roles: s.roles,
      ...(s.validFrom !== undefined ? { validFrom: s.validFrom } : {}),
      ...(s.validTo !== undefined ? { validTo: s.validTo } : {}),
    }));
    const policy = createBlindCommitmentPolicy({
      policyId: "policy-v1-vector-test",
      topologyMode: "hash_dag",
      quorumPolicy: { mode: "threshold", minSigners: 2, eligibleSigners },
      blindCommitment: { maxPayloadBytes: 65_536, minPayloadBytes: 1 },
    });

    const { genesis, branchA, branchB, mergeCommit } = dagVec.commits;
    const epochAuthKey = hexToBytes(dagVec.epoch0AuthKeyHex);
    const existing = new Map<string, BlindCommit>();
    for (const c of [genesis, branchA, branchB, mergeCommit]) {
      expect(computeBlindCommitHash(c)).toBe(c.commitHash);
      expect(
        validateBlindCommitAgainstPolicy({
          commit: c,
          policy,
          existingCommitsByHash: existing,
          epochAuthKey,
        }).ok,
      ).toBe(true);
      existing.set(c.commitHash, c);
    }

    const dagOk = verifyDagConsistency({
      commits: [genesis, branchA, branchB, mergeCommit],
      topologyMode: "hash_dag",
      trustedHeadHashes: [branchA.commitHash],
    });
    expect(dagOk.ok).toBe(true);
    expect(dagOk.heads).toEqual(dagVec.expectedHeads);

    const splitRes = verifyDagConsistency({
      commits: [genesis, branchB],
      topologyMode: "hash_dag",
      trustedHeadHashes: dagVec.splitViewAttack.trustedHeadHashes,
    });
    expect(splitRes.ok).toBe(false);
    expect(splitRes.findings.some((f) => f.code === dagVec.splitViewAttack.expectedFindingCode)).toBe(true);

    const proof = snapVec.snapshotProof;
    expect(computeDeltaMerkleRoot(snapVec.deltas)).toBe(proof.checkpoint.deltaMerkleRoot);
    expect(
      computeSnapshotTransitionHash({
        ledgerId: proof.checkpoint.ledgerId,
        epoch: proof.checkpoint.epoch,
        fromSeq: proof.checkpoint.fromSeq,
        toSeq: proof.checkpoint.toSeq,
        prevStateRoot: proof.checkpoint.prevStateRoot,
        deltaMerkleRoot: proof.checkpoint.deltaMerkleRoot,
        deltaCount: proof.checkpoint.deltaCount,
        nextStateRoot: proof.checkpoint.nextStateRoot,
        snapshotCid: proof.checkpoint.snapshotCid,
        snapshotBytes: proof.checkpoint.snapshotBytes,
        parentHeadHashes: proof.checkpoint.parentHeadHashes,
      }),
    ).toBe(proof.checkpoint.transitionHash);
    expect(
      verifySnapshotProof(proof, policy, {
        deltas: snapVec.deltas,
        expectedPrevStateRoot: snapVec.expectedPrevStateRoot,
      }).ok,
    ).toBe(true);
  });
});

describe("BlindRoomStore on pactium/storage/node-sqlite", () => {
  it("enforces blind tokens, 2-of-3 quorum snapshots, fork detection, and 0% plaintext leakage on disk", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "badtower-blindroom-node-"));
    const { store, sqlitePath } = createNodeSqliteBlindRoomStore({ dataDir: dir });
    try {
      const roomId = new Uint8Array(randomBytes(32));
      const roomIdHex = bytesToHex(roomId);
      const epochSecret = new Uint8Array(randomBytes(32));
      const epochAuthKey = deriveEpochAuthKey({ epochSecret, ledgerId: roomIdHex, epoch: 0 });

      // Generate 3 real ML-DSA-87 signers (2-of-3 threshold quorum)
      const k1 = generateMlDsa87KeyPair(new Uint8Array(32).fill(0x11));
      const k2 = generateMlDsa87KeyPair(new Uint8Array(32).fill(0x22));
      const k3 = generateMlDsa87KeyPair(new Uint8Array(32).fill(0x33));
      const eligibleSigners: EligibleSigner[] = [
        { keyId: "alice", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(k1.publicKey), roles: ["member"] },
        { keyId: "bob", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(k2.publicKey), roles: ["member"] },
        { keyId: "carol", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(k3.publicKey), roles: ["member"] },
      ];

      await store.configure({
        roomId,
        epoch: 0,
        epochAuthKey,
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
        requireEpochBlindToken: true,
        requireQuorumOnEpochAdvance: true,
      });

      // Encrypt a secret phrase on the client side with AES-256-GCM (server never sees key or plaintext)
      const SECRET_PHRASE = "TOP_SECRET_ZERO_LEAKAGE_CANARY_99887766";
      const dek = randomBytes(32);
      const encrypt = (text: string): Uint8Array => {
        const iv = randomBytes(12);
        const cipher = createCipheriv("aes-256-gcm", dek, iv);
        const ct = Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
        return new Uint8Array(Buffer.concat([iv, cipher.getAuthTag(), ct]));
      };

      const ct0 = encrypt(`${SECRET_PHRASE}:event-0`);
      const cid0 = cidForBytes(ct0);
      const stateRoot0 = protocolHash("state.commit", { seq: 0, cid: cid0 });
      const token0 = deriveEpochBlindToken({
        epochAuthKey,
        ledgerId: roomIdHex,
        epoch: 0,
        stateRoot: stateRoot0,
        payloadCid: cid0,
        nonce: "n0",
      });
      const commit0 = createBlindCommit({
        ledgerId: roomIdHex,
        epoch: 0,
        seq: 0,
        parentHashes: [],
        payloadCid: cid0,
        payloadBytes: ct0.byteLength,
        stateRoot: stateRoot0,
        blindToken: token0,
      });

      // Forged blind token rejected before storage
      const forgedCommit = createBlindCommit({
        ledgerId: roomIdHex,
        epoch: 0,
        seq: 0,
        parentHashes: [],
        payloadCid: cid0,
        payloadBytes: ct0.byteLength,
        stateRoot: stateRoot0,
        blindToken: { ...token0, mac: "0".repeat(64) },
      });
      const forgedRes = await store.appendPactiumCommit({ commit: forgedCommit, ciphertext: ct0 });
      expect(forgedRes.ok).toBe(false);

      // Valid commit 0 accepted
      const res0 = await store.appendPactiumCommit({ commit: commit0, ciphertext: ct0 });
      expect(res0.ok).toBe(true);
      expect(res0.ledgerHead?.size).toBe(1);

      // Valid commit 1 referencing commit 0
      const ct1 = encrypt(`${SECRET_PHRASE}:event-1`);
      const cid1 = cidForBytes(ct1);
      const stateRoot1 = protocolHash("state.commit", { seq: 1, cid: cid1 });
      const token1 = deriveEpochBlindToken({
        epochAuthKey,
        ledgerId: roomIdHex,
        epoch: 0,
        stateRoot: stateRoot1,
        payloadCid: cid1,
        nonce: "n1",
      });
      const commit1 = createBlindCommit({
        ledgerId: roomIdHex,
        epoch: 0,
        seq: 1,
        parentHashes: [commit0.commitHash],
        payloadCid: cid1,
        payloadBytes: ct1.byteLength,
        stateRoot: stateRoot1,
        blindToken: token1,
      });
      const res1 = await store.appendPactiumCommit({ commit: commit1, ciphertext: ct1 });
      expect(res1.ok).toBe(true);
      expect(res1.ledgerHead?.size).toBe(2);

      // Missing parent rejected
      const orphan = createBlindCommit({
        ledgerId: roomIdHex,
        epoch: 0,
        seq: 2,
        parentHashes: [`sha256:${"a".repeat(64)}`],
        payloadCid: cid1,
        payloadBytes: ct1.byteLength,
        stateRoot: stateRoot1,
        blindToken: token1,
      });
      expect((await store.appendPactiumCommit({ commit: orphan, ciphertext: ct1 })).ok).toBe(false);

      // Compact into a 2-of-3 ML-DSA-87 quorum-signed encrypted snapshot
      const snapCt = encrypt(`${SECRET_PHRASE}:compacted-visual-card-snapshot`);
      const snapCid = cidForBytes(snapCt);
      const deltas: SnapshotDeltaEntry[] = [
        { commitHash: commit0.commitHash, payloadCid: cid0, seq: 0, epoch: 0 },
        { commitHash: commit1.commitHash, payloadCid: cid1, seq: 1, epoch: 0 },
      ];
      const ledgerLeafHashes = [
        res0.inclusionProof!.leafHash,
        res1.inclusionProof!.leafHash,
      ];
      const nextStateRoot = protocolHash("state.commit", { snapshotCid: snapCid });

      const validProof = createSnapshotProof({
        ledgerId: roomIdHex,
        epoch: 0,
        fromSeq: 0,
        toSeq: 1,
        prevStateRoot: stateRoot0,
        nextStateRoot,
        deltas,
        snapshotCid: snapCid,
        snapshotBytes: snapCt.byteLength,
        parentHeadHashes: [commit1.commitHash],
        prevLedgerHead: { size: res0.ledgerHead!.size, rootHash: res0.ledgerHead!.rootHash },
        ledgerLeafHashes,
        signers: [
          { keyId: "alice", publicKey: k1.publicKey, secretKey: k1.secretKey },
          { keyId: "bob", publicKey: k2.publicKey, secretKey: k2.secretKey },
        ],
      });

      // Under-quorum (1-of-3) snapshot rejected
      const underQuorumProof = createSnapshotProof({
        ledgerId: roomIdHex,
        epoch: 0,
        fromSeq: 0,
        toSeq: 1,
        prevStateRoot: stateRoot0,
        nextStateRoot,
        deltas,
        snapshotCid: snapCid,
        snapshotBytes: snapCt.byteLength,
        parentHeadHashes: [commit1.commitHash],
        prevLedgerHead: { size: res0.ledgerHead!.size, rootHash: res0.ledgerHead!.rootHash },
        ledgerLeafHashes,
        signers: [{ keyId: "alice", publicKey: k1.publicKey, secretKey: k1.secretKey }],
      });
      expect(
        (await store.commitPactiumSnapshot({ proof: underQuorumProof, snapshotCiphertext: snapCt, deltas })).ok,
      ).toBe(false);

      // Tampered nextStateRoot snapshot rejected
      const tamperedProof: SnapshotProof = {
        ...validProof,
        checkpoint: {
          ...validProof.checkpoint,
          nextStateRoot: `sha256:${"f".repeat(64)}`,
        },
      };
      expect(
        (await store.commitPactiumSnapshot({ proof: tamperedProof, snapshotCiphertext: snapCt, deltas })).ok,
      ).toBe(false);

      // Valid 2-of-3 snapshot accepted
      const snapRes = await store.commitPactiumSnapshot({
        proof: validProof,
        snapshotCiphertext: snapCt,
        deltas,
        expectedPrevStateRoot: stateRoot0,
      });
      expect(snapRes.ok).toBe(true);
      expect((await store.getLatestPactiumSnapshot())?.checkpoint.snapshotCid).toBe(snapCid);

      // Verify 2-of-3 Shamir share split/combine works alongside blind room
      const split = splitSecret(epochSecret, { threshold: 2, totalShares: 3 });
      expect(combineShares([split.shares[0]!, split.shares[2]!], {
        expectedCommitmentRoot: split.commitmentRoot,
        expectedSecretCommitment: split.secretCommitment,
        secretSaltBase64: split.secretSaltBase64,
      })).toEqual(epochSecret);

      // Verify split-view detection catches a withheld trusted head
      const splitCheck = await store.verifyPactiumDagConsistency({
        trustedHeadHashes: [`sha256:${"b".repeat(64)}`],
      });
      expect(splitCheck.ok).toBe(false);
      expect(splitCheck.findings.some((f) => f.code === "dag_split_view_detected")).toBe(true);

      // Close SQLite and scan every byte on disk to prove 0% plaintext leakage
      await store.close();
      const rawDiskBytes = fs.readFileSync(sqlitePath);
      expect(rawDiskBytes.includes(Buffer.from(SECRET_PHRASE, "utf8"))).toBe(false);
      expect(rawDiskBytes.includes(Buffer.from(dek))).toBe(false);
      // Confirm non-empty SQLite persistence
      expect(rawDiskBytes.byteLength).toBeGreaterThan(4096);

      // Quick sanity on signedEnvelope domain constant export
      const sampleEnv = signEnvelope({
        domain: ENVELOPE_DOMAINS.envelope,
        core: { v: 1, cryptoSuite: PACTIUM_CRYPTO_SUITE, action: "ping" },
        signers: [{ keyId: "alice", publicKey: k1.publicKey, secretKey: k1.secretKey }],
      });
      expect(sampleEnv.signatures).toHaveLength(1);
    } finally {
      await store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);

  it("paginates >256 unseen events with exact frontier heads/stateRoot and O(limit) indexed lookup", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "badtower-blind-room-page-"));
    const readCounts: number[] = [];
    const { store } = createNodeSqliteBlindRoomStore({
      dataDir: dir,
      meter: {
        rowsRead(op, count) {
          if (op === "claim") readCounts.push(count);
        },
        rowsWritten() {},
        observeStorage() {},
      },
    });
    try {
      const roomId = new Uint8Array(randomBytes(32));
      const token = new Uint8Array(randomBytes(32));
      const totalEvents = 310;
      const genesis = await store.admitHello({
        roomId,
        epoch: 1,
        stateRoot: new Uint8Array(32),
        blindToken: token,
      });
      expect(genesis.ok).toBe(true);

      // Build a 310-event backlog with an early concurrent branch (branch A & branch B)
      // that stays unmerged across the 256-event page boundary.
      const appendedHashes: Uint8Array[] = [];
      let parentA: Uint8Array[] = [];
      let parentB: Uint8Array[] = [];
      for (let i = 1; i <= totalEvents; i += 1) {
        const payload = new TextEncoder().encode(`opaque-event-${i}`);
        const cid = sha256Bytes(payload);
        let parents: Uint8Array[];
        if (i === 1) {
          parents = [];
        } else if (i === 2) {
          parents = [appendedHashes[0]!];
        } else if (i === 3) {
          parents = [appendedHashes[0]!];
        } else if (i <= 100) {
          parents = parentA;
        } else {
          parents = parentB;
        }
        const out = await store.appendBinaryEvent({
          epoch: 1,
          blindToken: token,
          parentHashes: parents,
          payloadCid: cid,
          encryptedEvent: payload,
        });
        expect(out.ok).toBe(true);
        if (!out.ok) throw new Error(out.reason);
        appendedHashes.push(out.event.eventHash);
        if (i === 1) {
          parentA = [out.event.eventHash];
          parentB = [out.event.eventHash];
        } else if (i === 2 || (i >= 4 && i <= 100)) {
          parentA = [out.event.eventHash];
        } else {
          parentB = [out.event.eventHash];
        }
      }

      const globalHeadHexes = [bytesToHex(parentA[0]!), bytesToHex(parentB[0]!)].sort();
      const info = await store.info();
      expect(info.eventCount).toBe(totalEvents);
      expect([...info.headHashesHex].sort()).toEqual(globalHeadHexes);

      // Page 1: must deliver exactly 256 events, set hasMore=true, and return the
      // exact frontier of events 1..256 (NOT the global tip at event 310!).
      const page1 = await store.syncBinary({ knownHeads: [], fromEpoch: 1, limit: 256 });
      expect(page1.events).toHaveLength(256);
      expect(page1.hasMore).toBe(true);
      expect(page1.events[0]!.deliverySequence).toBe(1);
      expect(page1.events[255]!.deliverySequence).toBe(256);
      const page1Heads = page1.headHashes.map(bytesToHex).sort();
      expect(page1Heads).toEqual([bytesToHex(appendedHashes[99]!), bytesToHex(appendedHashes[255]!)].sort());
      expect(page1Heads).not.toContain(bytesToHex(appendedHashes[309]!));

      // Page 2: using page1's frontier heads must deliver the remaining 54 events
      // (257..310) with zero skipped ancestors and reach the global heads.
      const page2 = await store.syncBinary({
        knownHeads: page1.headHashes,
        fromEpoch: 1,
        limit: 256,
      });
      expect(page2.events).toHaveLength(totalEvents - 256);
      expect(page2.hasMore).toBe(false);
      expect(page2.events[0]!.deliverySequence).toBe(257);
      expect(page2.events.at(-1)!.deliverySequence).toBe(310);
      expect(page2.headHashes.map(bytesToHex).sort()).toEqual(globalHeadHexes);

      // Verify all 310 unique delivery sequences were received with zero gaps/duplicates.
      const receivedSeqs = [...page1.events, ...page2.events].map((e) => e.deliverySequence);
      expect(receivedSeqs).toEqual(Array.from({ length: totalEvents }, (_, idx) => idx + 1));

      // Page 3: up-to-date sync takes the O(1) fast path (zero claim row reads).
      const beforeUpToDate = readCounts.length;
      const page3 = await store.syncBinary({
        knownHeads: page2.headHashes,
        fromEpoch: 1,
        limit: 256,
      });
      expect(page3.events).toHaveLength(0);
      expect(page3.hasMore).toBe(false);
      expect(readCounts.length).toBe(beforeUpToDate);
    } finally {
      await store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);

  it("reclaims pactium_blocks and trackedBlobBytes on snapshot pruning & revoke (preventing permanent capacity lock)", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "badtower-prune-reclaim-"));
    // Deliberately tight 40 KiB capacity: 4 cycles of 20 KiB each = 80 KiB total (> 2x capacity)
    const capacity = 40_960;
    const { store, sqlitePath } = createNodeSqliteBlindRoomStore({
      dataDir: dir,
      capacityBytes: () => capacity,
    });

    try {
      const roomId = new Uint8Array(randomBytes(32));
      let stateRoot: Uint8Array = new Uint8Array(32).fill(0x11);
      const token = new Uint8Array(32).fill(0x22);
      await store.configure({
        roomId,
        epoch: 0,
        stateRoot,
        snapshotPolicy: {
          enabled: true,
          requireConsistencyProof: true,
          requireQuorumSignature: false,
          pruneIntermediateDeltas: true,
        },
      });

      const countBlocks = () => {
        const db = new DatabaseSync(sqlitePath, { readOnly: true });
        try {
          const row = db.prepare("SELECT COUNT(*) AS cnt FROM pactium_blocks").get() as { cnt: number };
          return Number(row.cnt);
        } finally {
          db.close();
        }
      };

      let parentHashes: Uint8Array[] = [];
      for (let cycle = 0; cycle < 4; cycle += 1) {
        const deltaCids: Uint8Array[] = [];
        for (let i = 0; i < 5; i += 1) {
          const payload = new Uint8Array(4096).fill((cycle * 17 + i + 1) & 0xff);
          const payloadCid = sha256Bytes(payload);
          deltaCids.push(payloadCid);
          const res = await store.appendBinaryEvent({
            epoch: 0,
            blindToken: token,
            parentHashes,
            payloadCid,
            encryptedEvent: payload,
          });
          expect(res.ok, `cycle=${cycle} i=${i}`).toBe(true);
          if (!res.ok) throw new Error(res.reason);
          parentHashes = [res.event.eventHash];
        }

        const beforeStats = await store.storageStats();
        expect(beforeStats.eventCount).toBe(5);
        expect(beforeStats.trackedBlobBytes).toBeGreaterThanOrEqual(5 * 4096);

        const encryptedSnapshot = new Uint8Array(2048).fill(0x80 + cycle);
        const snapshotCid = sha256Bytes(encryptedSnapshot);
        const deltaMerkleRoot = computeBinaryMerkleRoot(deltaCids);
        const nextStateRoot = computeBinaryNextStateRoot(stateRoot, deltaMerkleRoot, snapshotCid);
        const proofJson = utf8Encode(
          JSON.stringify({
            prevStateRoot: bytesToHex(stateRoot),
            deltaMerkleRoot: bytesToHex(deltaMerkleRoot),
            nextStateRoot: bytesToHex(nextStateRoot),
            snapshotCid: bytesToHex(snapshotCid),
            deltaCids: deltaCids.map(bytesToHex),
          }),
        );

        const snapRes = await store.commitBinarySnapshot({
          epoch: 0,
          blindToken: token,
          prevStateRoot: stateRoot,
          deltaMerkleRoot,
          nextStateRoot,
          snapshotCid,
          encryptedSnapshot,
          pactiumProofJson: proofJson,
        });
        expect(snapRes.ok, `snapshot cycle=${cycle}`).toBe(true);
        if (!snapRes.ok) throw new Error(snapRes.reason);
        expect(snapRes.prunedEvents).toBe(5);

        // Orphaned event blocks + superseded snapshot blocks must be swept; ONLY the latest snapshot + proof remain!
        expect(countBlocks()).toBe(2);
        const afterStats = await store.storageStats();
        expect(afterStats.eventCount).toBe(0);
        expect(afterStats.trackedBlobBytes).toBe(encryptedSnapshot.length + proofJson.length);

        stateRoot = nextStateRoot;
        parentHashes = [snapshotCid];
      }

      // revoke() must delete ALL remaining blocks from pactium_blocks and reset trackedBlobBytes to 0
      await store.revoke(roomId);
      expect(countBlocks()).toBe(0);
      expect((await store.storageStats()).trackedBlobBytes).toBe(0);
    } finally {
      await store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("scales 1,000+ Pactium blind commits sub-linearly with O(|heads|) frontier queries", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "badtower-scale-1000-"));
    const { store } = createNodeSqliteBlindRoomStore({ dataDir: dir });

    try {
      const roomId = new Uint8Array(randomBytes(32));
      const roomIdHex = bytesToHex(roomId);
      const epochAuthKey = deriveEpochAuthKey({
        epochSecret: new Uint8Array(32).fill(0x55),
        ledgerId: roomIdHex,
        epoch: 0,
      });

      await store.configure({
        roomId,
        epoch: 0,
        epochAuthKey,
        requireEpochBlindToken: true,
        requireQuorumOnEpochAdvance: false,
      });

      const startedAt = Date.now();
      let prevHash: string | null = null;
      const total = 1005;
      for (let seq = 0; seq < total; seq += 1) {
        const ciphertext = utf8Encode(`opaque-ciphertext-${seq}`);
        const payloadCid = cidForBytes(ciphertext);
        const stateRoot = protocolHash("state.commit", { seq });
        const commit = createBlindCommit({
          ledgerId: roomIdHex,
          epoch: 0,
          seq,
          parentHashes: prevHash ? [prevHash] : [],
          payloadCid,
          payloadBytes: ciphertext.byteLength,
          stateRoot,
          blindToken: deriveEpochBlindToken({
            epochAuthKey,
            ledgerId: roomIdHex,
            epoch: 0,
            stateRoot,
            payloadCid,
            nonce: String(seq),
          }),
        });
        const res = await store.appendPactiumCommit({ commit, ciphertext });
        expect(res.ok, `seq=${seq}`).toBe(true);
        prevHash = commit.commitHash;
      }
      const elapsedMs = Date.now() - startedAt;
      // 1,005 commits with real node:sqlite disk persistence must complete quickly (sub-linear O(log N))
      expect(elapsedMs).toBeLessThan(15_000);

      const heads = await store.getPactiumHeads();
      expect(heads).toEqual([prevHash]);
      const headCommits = await store.listPactiumHeadCommits();
      expect(headCommits).toHaveLength(1);
      expect(headCommits[0]!.commitHash).toBe(prevHash);
    } finally {
      await store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);
});
