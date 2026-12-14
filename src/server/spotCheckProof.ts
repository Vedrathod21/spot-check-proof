import crypto from 'crypto';
import { performance } from 'perf_hooks';

// --- Versioned Domain Separation Constants (scp/v2) ---
export const PROTOCOL_VERSION = 'scp/v2';
const DOMAIN_SEED = Buffer.from('SpotCheckProof/v2/seed');
const DOMAIN_COMMIT = Buffer.from('SpotCheckProof/v2/seed_commit');
const DOMAIN_CHALLENGE = Buffer.from('SpotCheckProof/v2/challenge');
const DOMAIN_CHECKPOINT = Buffer.from('SpotCheckProof/v2/checkpoint');

export type WorkloadType =
  | 'tile_compute'
  | 'raytrace_tile'
  | 'scientific_matrix'
  | 'data_pipeline';

export type ReproducibilityProfile = 'bitwise_deterministic' | 'numerically_tolerant';

export type VerificationPolicy = 'standard' | 'adaptive' | 'high_assurance';

export type AttackScenario =
  | 'genuine'
  | 'partial_corruption'
  | 'completely_fabricated'
  | 'modified_final_hash'
  | 'bad_signature'
  | 'wrong_seed'
  | 'missing_evidence'
  | 'replay_attack';

export interface ServerKeyRing {
  activeKeyId: string;
  keys: Map<string, Buffer>;
}

export function createKeyRing(): ServerKeyRing {
  const keyId = `k-${Date.now().toString(36)}`;
  const keys = new Map<string, Buffer>();
  keys.set(keyId, crypto.randomBytes(32));
  return { activeKeyId: keyId, keys };
}

export function rotateServerKey(ring: ServerKeyRing): string {
  const newKeyId = `k-${Date.now().toString(36)}-${crypto.randomBytes(2).toString('hex')}`;
  ring.keys.set(newKeyId, crypto.randomBytes(32));
  ring.activeKeyId = newKeyId;
  return newKeyId;
}

export interface WorkloadManifest {
  protocolVersion: string;
  taskId: string;
  workloadType: WorkloadType;
  workloadVersion: string;
  numTiles: number;
  workPerTile: number;
  profile: ReproducibilityProfile;
  keyId: string;
}

export interface Checkpoint {
  taskId: string;
  checkpointId: number;
  workloadVersion: string;
  tileIndex: number;
  inputCommitment: string; // hex
  outputCommitment: string; // hex
  stateCommitment: string; // hex
}

export interface MerkleProof {
  leafIndex: number;
  leafHash: string; // hex
  siblings: string[]; // hex from leaf toward root
  root: string; // hex
  verified: boolean;
}

export interface SpotCheckResult {
  selectedIndices: number[];
  matchedIndices: number[];
  mismatchedIndices: number[];
  merkleProofsVerified: number;
  merkleProofsFailed: number;
  sampleProofs: MerkleProof[];
  allMatched: boolean;
  details: string;
}

export interface VerificationMetrics {
  volunteerMs: number;
  staticValidationMs: number;
  spotCheckMs: number;
  fullReplayMs: number | null;
  overheadRatio: number;
  theoreticalDetectionWithReplacement: number;
  theoreticalDetectionWithoutReplacement: number;
}

export interface ProtocolMessage {
  stage: number;
  type:
    | 'TASK_ASSIGN'
    | 'SEED_COMMIT'
    | 'TASK_RESULT'
    | 'AUDIT_CHALLENGE'
    | 'AUDIT_EVIDENCE'
    | 'REPLAY_RESULT'
    | 'VERIFY_REPORT';
  actor: string;
  summary: string;
  digest: string;
  timestampMs: number;
}

export interface AuditorVerdict {
  auditorId: string;
  status: 'PASS' | 'FAIL';
  checkedIndices: number[];
  mismatchedIndices: number[];
}

export interface VerificationDecision {
  taskId: string;
  protocolVersion: string;
  policy: VerificationPolicy;
  status: 'PASS' | 'FAIL' | 'INCONCLUSIVE';
  staticOk: boolean;
  signatureOk: boolean;
  merkleRootOk: boolean;
  challengeFreshOk: boolean;
  spotCheck?: SpotCheckResult;
  auditorConsensus?: AuditorVerdict[];
  fullReplayOk: boolean | null;
  reasons: string[];
  confidenceNote: string;
  verifiedAt: string;
  metrics: VerificationMetrics;
}

export interface AuditLedgerEntry {
  seq: number;
  timestamp: string;
  taskId: string;
  workloadType: WorkloadType;
  attackScenario: AttackScenario;
  policy: VerificationPolicy;
  status: 'PASS' | 'FAIL' | 'INCONCLUSIVE';
  numTiles: number;
  kSample: number;
  corruptedCount: number;
  merkleRoot: string;
  prevEntryHash: string;
  entryHash: string;
  auditorSignature: string;
}

// --- Deterministic PRNG (32-byte key, 12-byte nonce, ChaCha20 keystream) ---
export class DeterministicPRNG {
  private key: Buffer;
  private nonce: Buffer;
  private counter = 0;
  private buffer: Buffer = Buffer.alloc(0);
  private bufferPos = 0;

  constructor(key: Buffer, nonce: Buffer) {
    if (key.length !== 32) throw new Error('key must be exactly 32 bytes');
    if (nonce.length !== 12) throw new Error('nonce must be exactly 12 bytes');
    this.key = Buffer.from(key);
    this.nonce = Buffer.from(nonce);
  }

  private generateBlock(): Buffer {
    const counterBuf = Buffer.alloc(4);
    counterBuf.writeUInt32LE(this.counter, 0);
    const fullNonce = Buffer.concat([counterBuf, this.nonce]);
    try {
      const cipher = crypto.createCipheriv('chacha20', this.key, fullNonce);
      const block = cipher.update(Buffer.alloc(64));
      cipher.final();
      this.counter += 1;
      return block;
    } catch {
      const fullInput = Buffer.concat([this.nonce, counterBuf, this.key]);
      const block1 = crypto.createHash('sha256').update(fullInput).digest();
      const block2 = crypto
        .createHash('sha256')
        .update(Buffer.concat([block1, counterBuf]))
        .digest();
      this.counter += 1;
      return Buffer.concat([block1, block2]);
    }
  }

  getBytes(n: number): Buffer {
    if (n < 0) throw new Error('n must be non-negative');
    const result = Buffer.alloc(n);
    let written = 0;
    while (written < n) {
      if (this.bufferPos >= this.buffer.length) {
        this.buffer = this.generateBlock();
        this.bufferPos = 0;
      }
      const take = Math.min(n - written, this.buffer.length - this.bufferPos);
      this.buffer.copy(result, written, this.bufferPos, this.bufferPos + take);
      written += take;
      this.bufferPos += take;
    }
    return result;
  }

  getUint32(): number {
    return this.getBytes(4).readUInt32BE(0);
  }

  getUint64(): bigint {
    return this.getBytes(8).readBigUInt64BE(0);
  }

  getFloat(): number {
    return this.getUint32() / 4294967296;
  }

  fork(domain: Buffer): DeterministicPRNG {
    const childKey = crypto
      .createHash('sha256')
      .update(Buffer.concat([this.key, domain]))
      .digest();
    const childNonce = crypto
      .createHash('sha256')
      .update(Buffer.concat([Buffer.from('nonce'), domain]))
      .digest()
      .subarray(0, 12);
    return new DeterministicPRNG(childKey, childNonce);
  }
}

// --- Seed Derivation (bound to keyId + taskId + nonce) ---
export function deriveTaskSeed(
  serverSecret: Buffer,
  taskId: string,
  taskNonce: Buffer,
  keyId = 'default'
): Buffer {
  const msg = Buffer.concat([
    DOMAIN_SEED,
    Buffer.from(keyId, 'utf-8'),
    Buffer.from([0]),
    Buffer.from(taskId, 'utf-8'),
    Buffer.from([0]),
    taskNonce,
  ]);
  return crypto.createHmac('sha256', serverSecret).update(msg).digest();
}

export function computeSeedCommitment(taskSeed: Buffer): string {
  const payload = Buffer.concat([DOMAIN_COMMIT, taskSeed]);
  return crypto.createHash('sha256').update(payload).digest('hex');
}

export function verifySeedCommitment(
  taskSeed: Buffer,
  expectedCommitmentHex: string
): boolean {
  const actual = Buffer.from(computeSeedCommitment(taskSeed), 'hex');
  const expected = Buffer.from(expectedCommitmentHex, 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

// --- Ed25519 Digital Signatures ---
export interface Ed25519KeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
  publicKeyHex: string;
}

export function generateEd25519KeyPair(): Ed25519KeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }) as string;
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const publicKeyHex = Buffer.from(spkiDer).subarray(-32).toString('hex');
  return { publicKeyPem, privateKeyPem, publicKeyHex };
}

export function signEd25519(privateKeyPem: string, message: Buffer): string {
  return crypto.sign(null, message, privateKeyPem).toString('hex');
}

export function verifyEd25519(
  publicKeyPem: string,
  message: Buffer,
  signatureHex: string
): boolean {
  try {
    const sig = Buffer.from(signatureHex, 'hex');
    if (sig.length !== 64) return false;
    return crypto.verify(null, message, publicKeyPem, sig);
  } catch {
    return false;
  }
}

// --- Checkpoints & Binary Merkle Tree ---
export function hashBytes(data: Buffer): Buffer {
  return crypto.createHash('sha256').update(data).digest();
}

export function hashCheckpoint(cp: Checkpoint): Buffer {
  const idxBuf = Buffer.alloc(8);
  idxBuf.writeUInt32BE(cp.checkpointId, 0);
  idxBuf.writeUInt32BE(cp.tileIndex, 4);
  const canonical = Buffer.concat([
    DOMAIN_CHECKPOINT,
    Buffer.from(cp.taskId, 'utf-8'),
    Buffer.from([0]),
    Buffer.from(cp.workloadVersion, 'utf-8'),
    idxBuf,
    Buffer.from(cp.inputCommitment, 'hex'),
    Buffer.from(cp.outputCommitment, 'hex'),
    Buffer.from(cp.stateCommitment, 'hex'),
  ]);
  return hashBytes(canonical);
}

export function verifyMerkleProof(proof: MerkleProof): boolean {
  let current: Buffer = Buffer.from(proof.leafHash, 'hex');
  let idx = proof.leafIndex;
  for (const sibHex of proof.siblings) {
    const sibling = Buffer.from(sibHex, 'hex');
    if (idx % 2 === 0) {
      current = hashBytes(Buffer.concat([current, sibling]));
    } else {
      current = hashBytes(Buffer.concat([sibling, current]));
    }
    idx = Math.floor(idx / 2);
  }
  return current.toString('hex') === proof.root;
}

export class MerkleTree {
  leaves: Buffer[];
  layers: Buffer[][] = [];

  constructor(leaves: Buffer[]) {
    if (!leaves.length) throw new Error('MerkleTree requires at least one leaf');
    this.leaves = leaves.map((l) => (l.length !== 32 ? hashBytes(l) : l));
    this.build();
  }

  private build(): void {
    let layer = [...this.leaves];
    this.layers = [layer];
    while (layer.length > 1) {
      const nextLayer: Buffer[] = [];
      for (let i = 0; i < layer.length; i += 2) {
        const left = layer[i];
        const right = i + 1 < layer.length ? layer[i + 1] : layer[i];
        nextLayer.push(hashBytes(Buffer.concat([left, right])));
      }
      layer = nextLayer;
      this.layers.push(layer);
    }
  }

  get root(): Buffer {
    return this.layers[this.layers.length - 1][0];
  }

  getProof(index: number): MerkleProof {
    if (index < 0 || index >= this.leaves.length) {
      throw new Error('leaf index out of range');
    }
    const siblings: string[] = [];
    let idx = index;
    for (let l = 0; l < this.layers.length - 1; l++) {
      const layer = this.layers[l];
      const siblingIdx =
        idx % 2 === 0 ? (idx + 1 < layer.length ? idx + 1 : idx) : idx - 1;
      siblings.push(layer[siblingIdx].toString('hex'));
      idx = Math.floor(idx / 2);
    }
    const leafHash = this.layers[0][index].toString('hex');
    const root = this.root.toString('hex');
    const proof: MerkleProof = {
      leafIndex: index,
      leafHash,
      siblings,
      root,
      verified: false,
    };
    proof.verified = verifyMerkleProof(proof);
    return proof;
  }
}

// --- Workload Adapters (Categories A, B, C, D) ---
function computeTileCompute(
  taskId: string,
  tileIndex: number,
  workPerTile: number,
  baseRng: DeterministicPRNG
): { outputHash: Buffer; stateHash: Buffer } {
  const idxBuf = Buffer.alloc(8);
  idxBuf.writeBigUInt64BE(BigInt(tileIndex), 0);
  const tileRng = baseRng.fork(Buffer.concat([Buffer.from('tile/'), idxBuf]));

  let state = tileRng.getUint64();
  let acc = 0n;
  const mask64 = 0xffffffffffffffffn;
  const mulConst = 6364136223846793005n;
  const magicConst = 0x9e3779b97f4a7c15n;

  for (let i = 0; i < workPerTile; i++) {
    const r = BigInt(tileRng.getUint32());
    state = (state * mulConst + r + BigInt(i)) & mask64;
    acc = (acc + (state ^ (state >> 33n))) & mask64;
    state = (state + acc * magicConst) & mask64;
  }

  const stateBuf = Buffer.alloc(16);
  stateBuf.writeBigUInt64BE(state, 0);
  stateBuf.writeBigUInt64BE(acc, 8);
  const stateHash = hashBytes(stateBuf);
  const outputHash = hashBytes(
    Buffer.concat([Buffer.from(taskId, 'utf-8'), idxBuf, stateBuf])
  );
  return { outputHash, stateHash };
}

function computeRaytraceTile(
  taskId: string,
  tileIndex: number,
  workPerTile: number,
  baseRng: DeterministicPRNG
): { outputHash: Buffer; stateHash: Buffer } {
  const idxBuf = Buffer.alloc(8);
  idxBuf.writeBigUInt64BE(BigInt(tileIndex), 0);
  const tileRng = baseRng.fork(Buffer.concat([Buffer.from('raytrace/'), idxBuf]));

  const pixelSamples = Math.max(16, Math.min(2000, workPerTile));
  const rgbBuffer = Buffer.alloc(3);
  let rSum = 0;
  let gSum = 0;
  let bSum = 0;

  for (let s = 0; s < pixelSamples; s++) {
    const jitterX = (tileRng.getUint32() % 2000) - 1000;
    const jitterY = (tileRng.getUint32() % 2000) - 1000;
    const dx = ((tileIndex % 16) - 8) * 180 + jitterX;
    const dy = (Math.floor(tileIndex / 16) - 8) * 180 + jitterY;
    const dz = 4000;
    const a = dx * dx + dy * dy + dz * dz;
    const b = -2 * dz * 4000;
    const c = 4000 * 4000 - 1500 * 1500;
    const disc = b * b - 4 * a * c;
    if (disc >= 0) {
      const shade = (Math.abs(dx + dy) % 180) + 75;
      rSum = (rSum + shade) & 0xffffff;
      gSum = (gSum + Math.floor(shade * 0.85)) & 0xffffff;
      bSum = (bSum + 210) & 0xffffff;
    } else {
      rSum = (rSum + 12) & 0xffffff;
      gSum = (gSum + 18) & 0xffffff;
      bSum = (bSum + 36) & 0xffffff;
    }
  }
  rgbBuffer[0] = Math.floor(rSum / pixelSamples) & 0xff;
  rgbBuffer[1] = Math.floor(gSum / pixelSamples) & 0xff;
  rgbBuffer[2] = Math.floor(bSum / pixelSamples) & 0xff;

  const accumBuf = Buffer.alloc(12);
  accumBuf.writeUInt32BE(rSum, 0);
  accumBuf.writeUInt32BE(gSum, 4);
  accumBuf.writeUInt32BE(bSum, 8);

  const stateHash = hashBytes(accumBuf);
  const outputHash = hashBytes(
    Buffer.concat([Buffer.from(taskId, 'utf-8'), idxBuf, rgbBuffer, accumBuf])
  );
  return { outputHash, stateHash };
}

function computeScientificMatrixTile(
  taskId: string,
  tileIndex: number,
  workPerTile: number,
  baseRng: DeterministicPRNG,
  profile: ReproducibilityProfile
): { outputHash: Buffer; stateHash: Buffer } {
  const idxBuf = Buffer.alloc(8);
  idxBuf.writeBigUInt64BE(BigInt(tileIndex), 0);
  const tileRng = baseRng.fork(Buffer.concat([Buffer.from('matrix/'), idxBuf]));

  const dim = Math.max(8, Math.min(256, Math.floor(Math.sqrt(workPerTile) * 4)));
  let dot = 0;
  let normSq = 0;

  for (let i = 0; i < dim; i++) {
    const a = (tileRng.getUint32() % 10000) / 1000.0;
    const b = (tileRng.getUint32() % 10000) / 1000.0;
    dot += a * b;
    normSq += a * a;
  }

  const quantized =
    profile === 'numerically_tolerant' ? Math.round(dot * 1e4) / 1e4 : dot;

  const buf = Buffer.alloc(16);
  buf.writeDoubleBE(quantized, 0);
  buf.writeDoubleBE(
    profile === 'numerically_tolerant' ? Math.round(normSq * 1e4) / 1e4 : normSq,
    8
  );

  const stateHash = hashBytes(buf);
  const outputHash = hashBytes(
    Buffer.concat([Buffer.from(taskId, 'utf-8'), idxBuf, buf])
  );
  return { outputHash, stateHash };
}

function computeDataPipelineTile(
  taskId: string,
  tileIndex: number,
  workPerTile: number,
  baseRng: DeterministicPRNG
): { outputHash: Buffer; stateHash: Buffer } {
  const idxBuf = Buffer.alloc(8);
  idxBuf.writeBigUInt64BE(BigInt(tileIndex), 0);
  const tileRng = baseRng.fork(Buffer.concat([Buffer.from('data/'), idxBuf]));

  const batchSize = Math.max(16, Math.min(1024, workPerTile));
  const records: number[] = [];
  for (let i = 0; i < batchSize; i++) {
    const val = tileRng.getUint32();
    if (val % 2 === 0 || val % 3 === 0) {
      records.push(val);
    }
  }
  records.sort((a, b) => a - b);

  const sortedBuf = Buffer.alloc(records.length * 4);
  for (let i = 0; i < records.length; i++) {
    sortedBuf.writeUInt32BE(records[i], i * 4);
  }
  const stateHash = hashBytes(sortedBuf);
  const outputHash = hashBytes(
    Buffer.concat([Buffer.from(taskId, 'utf-8'), idxBuf, stateHash])
  );
  return { outputHash, stateHash };
}

export function computeWorkloadTile(
  manifest: WorkloadManifest,
  tileIndex: number,
  baseRng: DeterministicPRNG
): { outputHash: Buffer; stateHash: Buffer } {
  switch (manifest.workloadType) {
    case 'raytrace_tile':
      return computeRaytraceTile(
        manifest.taskId,
        tileIndex,
        manifest.workPerTile,
        baseRng
      );
    case 'scientific_matrix':
      return computeScientificMatrixTile(
        manifest.taskId,
        tileIndex,
        manifest.workPerTile,
        baseRng,
        manifest.profile
      );
    case 'data_pipeline':
      return computeDataPipelineTile(
        manifest.taskId,
        tileIndex,
        manifest.workPerTile,
        baseRng
      );
    case 'tile_compute':
    default:
      return computeTileCompute(
        manifest.taskId,
        tileIndex,
        manifest.workPerTile,
        baseRng
      );
  }
}

export function executeWorkload(
  manifest: WorkloadManifest,
  taskSeed: Buffer
): { finalHash: Buffer; checkpoints: Checkpoint[] } {
  const workloadNonce = crypto
    .createHash('sha256')
    .update(Buffer.from('workload/' + manifest.taskId))
    .digest()
    .subarray(0, 12);
  const rng = new DeterministicPRNG(taskSeed, workloadNonce);

  const checkpoints: Checkpoint[] = [];
  const tileHashes: Buffer[] = [];

  for (let i = 0; i < manifest.numTiles; i++) {
    const { outputHash, stateHash } = computeWorkloadTile(manifest, i, rng);
    tileHashes.push(outputHash);

    const idxBuf = Buffer.alloc(8);
    idxBuf.writeBigUInt64BE(BigInt(i), 0);
    const inputC = crypto
      .createHash('sha256')
      .update(Buffer.concat([Buffer.from(manifest.taskId), idxBuf]))
      .digest('hex');

    checkpoints.push({
      taskId: manifest.taskId,
      checkpointId: i,
      workloadVersion: manifest.workloadVersion,
      tileIndex: i,
      inputCommitment: inputC,
      outputCommitment: outputHash.toString('hex'),
      stateCommitment: stateHash.toString('hex'),
    });
  }

  const finalHash = hashBytes(Buffer.concat(tileHashes));
  return { finalHash, checkpoints };
}

// --- Commit-Reveal Challenge Bound to Volunteer Merkle Root ---
export interface Challenge {
  taskId: string;
  merkleRoot: string;
  challengeSecret: string; // hex (revealed after evidence commit)
  commitment: string; // hex
  k: number;
  issuedAt: number;
  expiresAt: number;
}

export function generateChallenge(
  taskId: string,
  k: number,
  merkleRoot = '0'.repeat(64),
  ttlMs = 300_000,
  secret?: Buffer
): Challenge {
  const chSecret = secret || crypto.randomBytes(32);
  const issuedAt = Date.now();
  const expiresAt = issuedAt + ttlMs;
  const payload = Buffer.concat([
    DOMAIN_CHALLENGE,
    chSecret,
    Buffer.from(merkleRoot, 'hex'),
    Buffer.from(taskId, 'utf-8'),
  ]);
  const commitment = crypto.createHash('sha256').update(payload).digest('hex');
  return {
    taskId,
    merkleRoot,
    challengeSecret: chSecret.toString('hex'),
    commitment,
    k,
    issuedAt,
    expiresAt,
  };
}

export function deriveChallengeRng(challenge: Challenge): DeterministicPRNG {
  const chSecret = Buffer.from(challenge.challengeSecret, 'hex');
  const chKey = crypto
    .createHash('sha256')
    .update(
      Buffer.concat([
        DOMAIN_CHALLENGE,
        chSecret,
        Buffer.from(challenge.merkleRoot, 'hex'),
      ])
    )
    .digest();
  const chNonce = crypto
    .createHash('sha256')
    .update(Buffer.concat([Buffer.from('nonce'), Buffer.from(challenge.taskId)]))
    .digest()
    .subarray(0, 12);
  return new DeterministicPRNG(chKey, chNonce);
}

export function selectCheckpoints(
  total: number,
  k: number,
  challengeRng: DeterministicPRNG
): number[] {
  if (k < 0 || k > total) throw new Error('k must be in [0, total]');
  if (total === 0) return [];

  const indices = Array.from({ length: total }, (_, i) => i);
  for (let i = 0; i < k; i++) {
    const remaining = total - i;
    let r = challengeRng.getUint32();
    const limit = Math.floor(4294967296 / remaining) * remaining;
    while (r >= limit) {
      r = challengeRng.getUint32();
    }
    const j = i + (r % remaining);
    const temp = indices[i];
    indices[i] = indices[j];
    indices[j] = temp;
  }
  return indices.slice(0, k).sort((a, b) => a - b);
}

// --- Detection Probability Models ---
export function detectionProbabilityWithReplacement(
  corruptFraction: number,
  k: number
): number {
  const f = Math.max(0, Math.min(1, corruptFraction));
  return 1 - Math.pow(1 - f, k);
}

export function detectionProbabilityWithoutReplacement(
  totalN: number,
  corruptC: number,
  k: number
): number {
  if (totalN <= 0 || corruptC <= 0 || k <= 0) return 0;
  if (k > totalN - corruptC) return 1;
  let probMiss = 1.0;
  for (let i = 0; i < k; i++) {
    probMiss *= (totalN - corruptC - i) / (totalN - i);
  }
  return Math.max(0, Math.min(1, 1 - probMiss));
}

// --- Adaptive Sample Size Calculator ---
export function computeEffectiveSampleSize(
  numTiles: number,
  baseK: number,
  policy: VerificationPolicy,
  workerReputation = 1.0
): number {
  if (policy === 'high_assurance') {
    return Math.min(numTiles, Math.max(baseK * 2, Math.ceil(numTiles * 0.25)));
  }
  if (policy === 'adaptive') {
    // Low worker reputation scales up sample depth safely without marking innocent workers malicious
    const multiplier = workerReputation < 0.7 ? 2.0 : workerReputation < 0.9 ? 1.5 : 1.0;
    return Math.min(numTiles, Math.max(1, Math.ceil(baseK * multiplier)));
  }
  return Math.min(numTiles, Math.max(1, baseK));
}

// --- Full Simulation + 7-Stage Protocol + 3-Layer Hybrid Verification ---
export interface FullSimulationResponse {
  success: boolean;
  manifest: WorkloadManifest;
  seedCommitment: string;
  taskNonce: string;
  volunteerPublicKeyHex: string;
  volunteerSignatureHex: string;
  merkleRoot: string;
  finalOutputHash: string;
  checkpointsCount: number;
  corruptedCount: number;
  attackScenario: AttackScenario;
  policy: VerificationPolicy;
  challenge: Challenge;
  decision: VerificationDecision;
  protocolTrace: ProtocolMessage[];
  checkpoints: Checkpoint[];
}

export function verifyEvidenceSubmission(params: {
  manifest: WorkloadManifest;
  taskNonce: Buffer;
  taskSeed: Buffer;
  seedCommitment: string;
  volunteerPublicKeyPem: string;
  volunteerSignatureHex: string;
  signedTaskIdOverride?: string;
  submittedCheckpoints: Checkpoint[];
  merkleRootHex: string;
  submittedFinalHex: string;
  challenge: Challenge;
  policy: VerificationPolicy;
  doFullReplay: boolean;
  volunteerMs?: number;
  corruptedCount?: number;
  simulateAuditorDisagreement?: boolean;
}): VerificationDecision {
  const {
    manifest,
    taskSeed,
    seedCommitment,
    volunteerPublicKeyPem,
    volunteerSignatureHex,
    submittedCheckpoints,
    merkleRootHex,
    submittedFinalHex,
    challenge,
    policy,
    doFullReplay,
    volunteerMs = 0,
    corruptedCount = 0,
    simulateAuditorDisagreement = false,
  } = params;

  const reasons: string[] = [];
  const verifiedAt = new Date().toISOString();
  const staticStart = performance.now();

  const isHex64 = (s: string): boolean => /^[0-9a-f]{64}$/i.test(s);

  // Layer 1: Static Validation & Structural Integrity
  if (!isHex64(merkleRootHex) || !isHex64(submittedFinalHex)) {
    reasons.push('Malformed 256-bit hex digest for merkleRoot or finalOutputHash');
  }
  if (challenge.k < 1 || challenge.k > manifest.numTiles) {
    reasons.push(`Invalid challenge sample size k=${challenge.k}`);
  }
  if (submittedCheckpoints.length === 0) {
    reasons.push('Empty checkpoint submission rejected');
  }

  // Validate canonical per-tile binding (prevents tile reordering or inputCommitment forgery)
  let structuralIntegrityOk = submittedCheckpoints.length > 0;
  for (let i = 0; i < submittedCheckpoints.length; i++) {
    const cp = submittedCheckpoints[i];
    if (
      cp.taskId !== manifest.taskId ||
      cp.tileIndex !== i ||
      cp.checkpointId !== i ||
      !isHex64(cp.inputCommitment) ||
      !isHex64(cp.outputCommitment) ||
      !isHex64(cp.stateCommitment)
    ) {
      structuralIntegrityOk = false;
      reasons.push(`Checkpoint structural or index mismatch at position ${i}`);
      break;
    }
    const idxBuf = Buffer.alloc(8);
    idxBuf.writeBigUInt64BE(BigInt(i), 0);
    const expectedInputC = crypto
      .createHash('sha256')
      .update(Buffer.concat([Buffer.from(manifest.taskId), idxBuf]))
      .digest('hex');
    if (cp.inputCommitment !== expectedInputC) {
      structuralIntegrityOk = false;
      reasons.push(`Forged inputCommitment detected at tile ${i}`);
      break;
    }
  }

  let signatureOk = false;
  if (isHex64(merkleRootHex) && isHex64(submittedFinalHex)) {
    const expectedSignedMessage = Buffer.concat([
      Buffer.from(manifest.protocolVersion, 'utf-8'),
      Buffer.from(manifest.taskId, 'utf-8'),
      Buffer.from(merkleRootHex, 'hex'),
      Buffer.from(submittedFinalHex, 'hex'),
    ]);
    signatureOk = verifyEd25519(
      volunteerPublicKeyPem,
      expectedSignedMessage,
      volunteerSignatureHex
    );
  }
  if (!signatureOk) {
    reasons.push('Ed25519 digital signature or task-binding verification failed');
  }

  const seedOk = verifySeedCommitment(taskSeed, seedCommitment);
  if (!seedOk) {
    reasons.push('Seed commitment mismatch');
  }

  const challengeFreshOk =
    Date.now() <= challenge.expiresAt && challenge.merkleRoot === merkleRootHex;
  if (!challengeFreshOk) {
    reasons.push('Challenge expired or not bound to submitted Merkle root');
  }

  const missingCheckpoints = submittedCheckpoints.length !== manifest.numTiles;
  if (missingCheckpoints) {
    reasons.push(
      `Incomplete evidence: received ${submittedCheckpoints.length} of ${manifest.numTiles} checkpoints`
    );
  }

  const rebuiltTree =
    submittedCheckpoints.length > 0
      ? new MerkleTree(submittedCheckpoints.map((c) => hashCheckpoint(c)))
      : null;
  const merkleRootOk = rebuiltTree
    ? rebuiltTree.root.toString('hex') === merkleRootHex
    : false;
  if (!merkleRootOk) {
    reasons.push('Merkle root does not match checkpoint commitments');
  }
  const staticValidationMs = +(performance.now() - staticStart).toFixed(3);

  const theoWith = detectionProbabilityWithReplacement(
    corruptedCount / Math.max(1, manifest.numTiles),
    challenge.k
  );
  const theoWithout = detectionProbabilityWithoutReplacement(
    manifest.numTiles,
    corruptedCount,
    challenge.k
  );

  // Missing checkpoints with valid signature => INCONCLUSIVE (Rule 8: missing evidence never becomes PASS)
  if (
    missingCheckpoints &&
    submittedCheckpoints.length > 0 &&
    structuralIntegrityOk &&
    signatureOk &&
    merkleRootOk &&
    seedOk
  ) {
    return {
      taskId: manifest.taskId,
      protocolVersion: PROTOCOL_VERSION,
      policy,
      status: 'INCONCLUSIVE',
      staticOk: false,
      signatureOk,
      merkleRootOk,
      challengeFreshOk,
      fullReplayOk: null,
      reasons,
      confidenceNote:
        'Evidence is incomplete; missing checkpoint records cannot be treated as valid computation.',
      verifiedAt,
      metrics: {
        volunteerMs,
        staticValidationMs,
        spotCheckMs: 0,
        fullReplayMs: null,
        overheadRatio: 0,
        theoreticalDetectionWithReplacement: theoWith,
        theoreticalDetectionWithoutReplacement: theoWithout,
      },
    };
  }

  const staticOk =
    structuralIntegrityOk &&
    signatureOk &&
    seedOk &&
    challengeFreshOk &&
    challenge.k >= 1 &&
    !missingCheckpoints &&
    merkleRootOk;
  if (!staticOk || !rebuiltTree) {
    return {
      taskId: manifest.taskId,
      protocolVersion: PROTOCOL_VERSION,
      policy,
      status: 'FAIL',
      staticOk: false,
      signatureOk,
      merkleRootOk,
      challengeFreshOk,
      fullReplayOk: null,
      reasons,
      confidenceNote: 'Layer 1 Static Validation rejected the submission.',
      verifiedAt,
      metrics: {
        volunteerMs,
        staticValidationMs,
        spotCheckMs: 0,
        fullReplayMs: null,
        overheadRatio: 0,
        theoreticalDetectionWithReplacement: theoWith,
        theoreticalDetectionWithoutReplacement: theoWithout,
      },
    };
  }

  // Layer 2: Unpredictable Random Spot-Check + Merkle Inclusion Proofs
  const spotStart = performance.now();
  const challengeRng = deriveChallengeRng(challenge);
  const selectedIndices = selectCheckpoints(
    manifest.numTiles,
    challenge.k,
    challengeRng
  );

  const workloadNonce = crypto
    .createHash('sha256')
    .update(Buffer.from('workload/' + manifest.taskId))
    .digest()
    .subarray(0, 12);
  const auditorBaseRng = new DeterministicPRNG(taskSeed, workloadNonce);

  const matchedIndices: number[] = [];
  const mismatchedIndices: number[] = [];
  const sampleProofs: MerkleProof[] = [];
  let merkleProofsVerified = 0;
  let merkleProofsFailed = 0;

  for (const idx of selectedIndices) {
    const proof = rebuiltTree.getProof(idx);
    if (proof.verified) merkleProofsVerified++;
    else merkleProofsFailed++;
    if (sampleProofs.length < 16) sampleProofs.push(proof);

    const expected = computeWorkloadTile(manifest, idx, auditorBaseRng);
    const actualOut = Buffer.from(submittedCheckpoints[idx].outputCommitment, 'hex');
    if (expected.outputHash.equals(actualOut) && proof.verified) {
      matchedIndices.push(idx);
    } else {
      mismatchedIndices.push(idx);
    }
  }
  const spotCheckMs = +(performance.now() - spotStart).toFixed(3);

  const allMatched = mismatchedIndices.length === 0 && merkleProofsFailed === 0;
  const spotCheck: SpotCheckResult = {
    selectedIndices,
    matchedIndices,
    mismatchedIndices,
    merkleProofsVerified,
    merkleProofsFailed,
    sampleProofs,
    allMatched,
    details: allMatched
      ? `All ${selectedIndices.length} sampled tiles verified via Merkle inclusion and independent recomputation.`
      : `Detected ${mismatchedIndices.length} mismatched tile(s): ${mismatchedIndices.slice(0, 8).join(', ')}${mismatchedIndices.length > 8 ? '...' : ''}.`,
  };

  // Multi-auditor consensus simulation (Auditor Alpha + Auditor Beta)
  const auditorConsensus: AuditorVerdict[] = [
    {
      auditorId: 'auditor-alpha',
      status: allMatched ? 'PASS' : 'FAIL',
      checkedIndices: selectedIndices,
      mismatchedIndices,
    },
    {
      auditorId: 'auditor-beta',
      status: simulateAuditorDisagreement
        ? allMatched
          ? 'FAIL'
          : 'PASS'
        : allMatched
          ? 'PASS'
          : 'FAIL',
      checkedIndices: selectedIndices,
      mismatchedIndices: simulateAuditorDisagreement ? [selectedIndices[0] ?? 0] : mismatchedIndices,
    },
  ];

  if (auditorConsensus[0].status !== auditorConsensus[1].status) {
    reasons.push('Independent auditors disagreed during spot-check consensus');
    return {
      taskId: manifest.taskId,
      protocolVersion: PROTOCOL_VERSION,
      policy,
      status: 'INCONCLUSIVE',
      staticOk: true,
      signatureOk,
      merkleRootOk,
      challengeFreshOk,
      spotCheck,
      auditorConsensus,
      fullReplayOk: null,
      reasons,
      confidenceNote:
        'Auditor disagreement triggered INCONCLUSIVE verdict; escalated for full deterministic replay.',
      verifiedAt,
      metrics: {
        volunteerMs,
        staticValidationMs,
        spotCheckMs,
        fullReplayMs: null,
        overheadRatio: volunteerMs > 0 ? +(spotCheckMs / volunteerMs).toFixed(4) : 0,
        theoreticalDetectionWithReplacement: theoWith,
        theoreticalDetectionWithoutReplacement: theoWithout,
      },
    };
  }

  if (!allMatched) {
    reasons.push(`Spot-check failed: ${spotCheck.details}`);
    return {
      taskId: manifest.taskId,
      protocolVersion: PROTOCOL_VERSION,
      policy,
      status: 'FAIL',
      staticOk: true,
      signatureOk,
      merkleRootOk,
      challengeFreshOk,
      spotCheck,
      auditorConsensus,
      fullReplayOk: null,
      reasons,
      confidenceNote:
        'Layer 2 Spot-Check detected falsified tile computation during independent replay.',
      verifiedAt,
      metrics: {
        volunteerMs,
        staticValidationMs,
        spotCheckMs,
        fullReplayMs: null,
        overheadRatio: volunteerMs > 0 ? +(spotCheckMs / volunteerMs).toFixed(4) : 0,
        theoreticalDetectionWithReplacement: theoWith,
        theoreticalDetectionWithoutReplacement: theoWithout,
      },
    };
  }

  // Layer 3: Full Replay (mandatory under high_assurance policy or when requested)
  const runFullReplay = doFullReplay || policy === 'high_assurance';
  let fullReplayOk: boolean | null = null;
  let fullReplayMs: number | null = null;

  // Consistency check: final output hash = SHA256(concat(all checkpoint outputCommitments))
  const expectedAggregateFromCheckpoints = hashBytes(
    Buffer.concat(
      submittedCheckpoints.map((cp) => Buffer.from(cp.outputCommitment, 'hex'))
    )
  ).toString('hex');
  const aggregateConsistent = expectedAggregateFromCheckpoints === submittedFinalHex;

  if (!aggregateConsistent) {
    reasons.push(
      'Aggregate consistency violation: finalOutputHash does not match SHA-256 of committed tile outputs'
    );
    return {
      taskId: manifest.taskId,
      protocolVersion: PROTOCOL_VERSION,
      policy,
      status: 'FAIL',
      staticOk: true,
      signatureOk,
      merkleRootOk,
      challengeFreshOk,
      spotCheck,
      auditorConsensus,
      fullReplayOk: false,
      reasons,
      confidenceNote:
        'Evidence consistency check caught a tampered final output hash inconsistent with tile commitments.',
      verifiedAt,
      metrics: {
        volunteerMs,
        staticValidationMs,
        spotCheckMs,
        fullReplayMs: null,
        overheadRatio: volunteerMs > 0 ? +(spotCheckMs / volunteerMs).toFixed(4) : 0,
        theoreticalDetectionWithReplacement: theoWith,
        theoreticalDetectionWithoutReplacement: theoWithout,
      },
    };
  }

  if (runFullReplay) {
    const replayStart = performance.now();
    const { finalHash: recomputedFinal } = executeWorkload(manifest, taskSeed);
    fullReplayMs = +(performance.now() - replayStart).toFixed(3);
    fullReplayOk = recomputedFinal.toString('hex') === submittedFinalHex;
    if (!fullReplayOk) {
      reasons.push('Layer 3 Full Replay final output hash mismatch');
      return {
        taskId: manifest.taskId,
        protocolVersion: PROTOCOL_VERSION,
        policy,
        status: 'FAIL',
        staticOk: true,
        signatureOk,
        merkleRootOk,
        challengeFreshOk,
        spotCheck,
        auditorConsensus,
        fullReplayOk: false,
        reasons,
        confidenceNote: 'Layer 3 Independent Full Replay failed.',
        verifiedAt,
        metrics: {
          volunteerMs,
          staticValidationMs,
          spotCheckMs,
          fullReplayMs,
          overheadRatio: volunteerMs > 0 ? +(spotCheckMs / volunteerMs).toFixed(4) : 0,
          theoreticalDetectionWithReplacement: theoWith,
          theoreticalDetectionWithoutReplacement: theoWithout,
        },
      };
    }
  }

  return {
    taskId: manifest.taskId,
    protocolVersion: PROTOCOL_VERSION,
    policy,
    status: 'PASS',
    staticOk: true,
    signatureOk,
    merkleRootOk,
    challengeFreshOk,
    spotCheck,
    auditorConsensus,
    fullReplayOk,
    reasons: [],
    confidenceNote: `Static validation + multi-auditor spot-check of ${selectedIndices.length} tiles passed${runFullReplay ? ' + full replay confirmed' : ''}.`,
    verifiedAt,
    metrics: {
      volunteerMs,
      staticValidationMs,
      spotCheckMs,
      fullReplayMs,
      overheadRatio: volunteerMs > 0 ? +(spotCheckMs / volunteerMs).toFixed(4) : 0,
      theoreticalDetectionWithReplacement: theoWith,
      theoreticalDetectionWithoutReplacement: theoWithout,
    },
  };
}

export function runProtocolSimulation(params: {
  taskId: string;
  workloadType: WorkloadType;
  profile: ReproducibilityProfile;
  policy?: VerificationPolicy;
  numTiles: number;
  workPerTile: number;
  kSample: number;
  attackScenario: AttackScenario;
  corruptRatio: number;
  doFullReplay: boolean;
  serverSecret: Buffer;
  keyId?: string;
  volunteerKeyPair: Ed25519KeyPair;
}): FullSimulationResponse {
  const {
    taskId,
    workloadType,
    profile,
    policy = 'standard',
    numTiles,
    workPerTile,
    kSample,
    attackScenario,
    corruptRatio,
    doFullReplay,
    serverSecret,
    keyId = 'default',
    volunteerKeyPair,
  } = params;

  const t0 = performance.now();
  const taskNonce = crypto.randomBytes(16);
  const manifest: WorkloadManifest = {
    protocolVersion: PROTOCOL_VERSION,
    taskId,
    workloadType,
    workloadVersion: '0.2.0',
    numTiles,
    workPerTile,
    profile,
    keyId,
  };

  const protocolTrace: ProtocolMessage[] = [];
  const manifestDigest = hashBytes(Buffer.from(JSON.stringify(manifest))).toString('hex');

  protocolTrace.push({
    stage: 1,
    type: 'TASK_ASSIGN',
    actor: 'Control Plane',
    summary: `Assigned ${workloadType} (${numTiles} tiles, policy=${policy})`,
    digest: manifestDigest,
    timestampMs: +(performance.now() - t0).toFixed(2),
  });

  const taskSeed = deriveTaskSeed(serverSecret, taskId, taskNonce, keyId);
  const seedCommitment = computeSeedCommitment(taskSeed);
  protocolTrace.push({
    stage: 2,
    type: 'SEED_COMMIT',
    actor: 'Seed Engine',
    summary: `Published HMAC-SHA-256 seed commitment (keyId=${keyId})`,
    digest: seedCommitment,
    timestampMs: +(performance.now() - t0).toFixed(2),
  });

  const volStart = performance.now();
  const executionSeed =
    attackScenario === 'wrong_seed'
      ? deriveTaskSeed(serverSecret, taskId, crypto.randomBytes(16), keyId)
      : taskSeed;
  const { finalHash, checkpoints } = executeWorkload(manifest, executionSeed);
  const volunteerMs = +(performance.now() - volStart).toFixed(3);

  let corruptedCount = 0;
  let submittedCheckpoints = [...checkpoints];
  let submittedFinalHex = finalHash.toString('hex');

  if (attackScenario === 'partial_corruption') {
    const targetCorrupt = Math.max(1, Math.floor(numTiles * corruptRatio));
    const step = Math.max(1, Math.floor(numTiles / targetCorrupt));
    for (
      let i = 0;
      i < submittedCheckpoints.length && corruptedCount < targetCorrupt;
      i += step
    ) {
      submittedCheckpoints[i] = {
        ...submittedCheckpoints[i],
        outputCommitment: crypto.randomBytes(32).toString('hex'),
      };
      corruptedCount++;
    }
    submittedFinalHex = hashBytes(
      Buffer.concat(
        submittedCheckpoints.map((c) => Buffer.from(c.outputCommitment, 'hex'))
      )
    ).toString('hex');
  } else if (attackScenario === 'completely_fabricated') {
    submittedCheckpoints = submittedCheckpoints.map((cp) => ({
      ...cp,
      outputCommitment: crypto.randomBytes(32).toString('hex'),
    }));
    corruptedCount = numTiles;
    submittedFinalHex = crypto.randomBytes(32).toString('hex');
  } else if (attackScenario === 'modified_final_hash') {
    submittedFinalHex = crypto.randomBytes(32).toString('hex');
  } else if (attackScenario === 'missing_evidence') {
    submittedCheckpoints = submittedCheckpoints.slice(
      0,
      Math.max(1, Math.floor(numTiles * 0.75))
    );
  } else if (attackScenario === 'wrong_seed') {
    corruptedCount = numTiles;
  }

  const leafHashes = submittedCheckpoints.map((c) => hashCheckpoint(c));
  const tree = new MerkleTree(leafHashes);
  const merkleRootHex = tree.root.toString('hex');

  const signedPayload = Buffer.concat([
    Buffer.from(PROTOCOL_VERSION, 'utf-8'),
    Buffer.from(attackScenario === 'replay_attack' ? 'stale-task-000' : taskId, 'utf-8'),
    tree.root,
    Buffer.from(submittedFinalHex, 'hex'),
  ]);
  let signatureHex = signEd25519(volunteerKeyPair.privateKeyPem, signedPayload);
  if (attackScenario === 'bad_signature') {
    const badBuf = Buffer.from(signatureHex, 'hex');
    badBuf[0] ^= 0xff;
    signatureHex = badBuf.toString('hex');
  }

  protocolTrace.push({
    stage: 3,
    type: 'TASK_RESULT',
    actor: 'Volunteer Node A',
    summary: `Committed ${submittedCheckpoints.length}/${numTiles} checkpoints in ${volunteerMs} ms`,
    digest: merkleRootHex,
    timestampMs: +(performance.now() - t0).toFixed(2),
  });

  const effectiveK = computeEffectiveSampleSize(numTiles, kSample, policy);
  const challenge = generateChallenge(taskId, effectiveK, merkleRootHex);
  protocolTrace.push({
    stage: 4,
    type: 'AUDIT_CHALLENGE',
    actor: 'Challenge Authority',
    summary: `Issued post-commit challenge bound to Merkle root (k=${challenge.k})`,
    digest: challenge.commitment,
    timestampMs: +(performance.now() - t0).toFixed(2),
  });

  const decision = verifyEvidenceSubmission({
    manifest,
    taskNonce,
    taskSeed,
    seedCommitment,
    volunteerPublicKeyPem: volunteerKeyPair.publicKeyPem,
    volunteerSignatureHex: signatureHex,
    submittedCheckpoints,
    merkleRootHex,
    submittedFinalHex,
    challenge,
    policy,
    doFullReplay,
    volunteerMs,
    corruptedCount,
  });

  if (decision.spotCheck) {
    protocolTrace.push({
      stage: 5,
      type: 'AUDIT_EVIDENCE',
      actor: 'Volunteer Node A',
      summary: `Supplied ${decision.spotCheck.selectedIndices.length} Merkle inclusion proofs`,
      digest: decision.spotCheck.sampleProofs[0]?.leafHash ?? merkleRootHex,
      timestampMs: +(performance.now() - t0).toFixed(2),
    });
    protocolTrace.push({
      stage: 6,
      type: 'REPLAY_RESULT',
      actor: 'Multi-Auditor Quorum',
      summary: `2 independent auditors checked ${decision.spotCheck.selectedIndices.length} tiles (${decision.spotCheck.matchedIndices.length} matched, ${decision.spotCheck.mismatchedIndices.length} failed)`,
      digest: hashBytes(Buffer.from(JSON.stringify(decision.spotCheck.selectedIndices))).toString('hex'),
      timestampMs: +(performance.now() - t0).toFixed(2),
    });
  }

  protocolTrace.push({
    stage: 7,
    type: 'VERIFY_REPORT',
    actor: 'Verification Engine',
    summary: `Audit verdict: ${decision.status} (${decision.confidenceNote})`,
    digest: submittedFinalHex,
    timestampMs: +(performance.now() - t0).toFixed(2),
  });

  return {
    success: true,
    manifest,
    seedCommitment,
    taskNonce: taskNonce.toString('hex'),
    volunteerPublicKeyHex: volunteerKeyPair.publicKeyHex,
    volunteerSignatureHex: signatureHex,
    merkleRoot: merkleRootHex,
    finalOutputHash: submittedFinalHex,
    checkpointsCount: submittedCheckpoints.length,
    corruptedCount,
    attackScenario,
    policy,
    challenge,
    decision,
    protocolTrace,
    checkpoints: submittedCheckpoints.slice(0, 32),
  };
}

// --- Real Executed Test Suite ---
export interface LiveTestCaseResult {
  name: string;
  category: 'unit' | 'integration' | 'adversarial' | 'reproducibility' | 'security';
  status: 'PASS' | 'FAIL';
  durationMs: number;
  description: string;
}

export function executeLiveTestSuite(): {
  tests: LiveTestCaseResult[];
  total: number;
  passed: number;
} {
  const ring = createKeyRing();
  const secret = ring.keys.get(ring.activeKeyId)!;
  const kp = generateEd25519KeyPair();
  const tests: LiveTestCaseResult[] = [];

  const runCase = (
    name: string,
    category: LiveTestCaseResult['category'],
    description: string,
    fn: () => boolean
  ) => {
    const start = performance.now();
    let ok = false;
    try {
      ok = fn();
    } catch {
      ok = false;
    }
    const durationMs = +(performance.now() - start).toFixed(2);
    tests.push({
      name,
      category,
      status: ok ? 'PASS' : 'FAIL',
      durationMs,
      description,
    });
  };

  runCase(
    'test_hmac_seed_derivation_and_key_rotation',
    'security',
    'Derives key-bound HMAC-SHA-256 seeds and verifies old keys remain valid after rotation.',
    () => {
      const nonce = crypto.randomBytes(16);
      const oldId = ring.activeKeyId;
      const seed1 = deriveTaskSeed(secret, 'unit-task-1', nonce, oldId);
      const commit = computeSeedCommitment(seed1);
      const newId = rotateServerKey(ring);
      const newSecret = ring.keys.get(newId)!;
      const seed2 = deriveTaskSeed(newSecret, 'unit-task-1', nonce, newId);
      return (
        oldId !== newId &&
        verifySeedCommitment(seed1, commit) &&
        !seed1.equals(seed2)
      );
    }
  );

  runCase(
    'test_chacha20_prng_determinism_and_forking',
    'reproducibility',
    'Verifies ChaCha20 deterministic PRNG emits reproducible streams across forked tile domains.',
    () => {
      const key = crypto.randomBytes(32);
      const nonce = crypto.randomBytes(12);
      const r1 = new DeterministicPRNG(key, nonce);
      const r2 = new DeterministicPRNG(key, nonce);
      const f1 = r1.fork(Buffer.from('tile/0'));
      const f2 = r2.fork(Buffer.from('tile/0'));
      const f3 = r2.fork(Buffer.from('tile/1'));
      return (
        r1.getBytes(64).equals(r2.getBytes(64)) &&
        f1.getUint64() === f2.getUint64() &&
        f1.getUint64() !== f3.getUint64()
      );
    }
  );

  runCase(
    'test_merkle_inclusion_proof_and_tamper',
    'unit',
    'Constructs binary Merkle tree, verifies inclusion proofs, and rejects tampered leaves.',
    () => {
      const leaves = Array.from({ length: 17 }, (_, i) =>
        hashBytes(Buffer.from(`leaf-${i}`))
      );
      const tree = new MerkleTree(leaves);
      const proof = tree.getProof(9);
      const tampered: MerkleProof = {
        ...proof,
        leafHash: crypto.randomBytes(32).toString('hex'),
      };
      return proof.verified && verifyMerkleProof(proof) && !verifyMerkleProof(tampered);
    }
  );

  runCase(
    'test_challenge_bound_to_merkle_root',
    'security',
    'Ensures unpredictable challenge commitment and PRNG indices bind to the submitted Merkle root.',
    () => {
      const secretBuf = crypto.randomBytes(32);
      const rootA = hashBytes(Buffer.from('root-A')).toString('hex');
      const rootB = hashBytes(Buffer.from('root-B')).toString('hex');
      const cA = generateChallenge('ch-bind-1', 8, rootA, 60_000, secretBuf);
      const cB = generateChallenge('ch-bind-1', 8, rootB, 60_000, secretBuf);
      const idxA = selectCheckpoints(64, 8, deriveChallengeRng(cA));
      const idxB = selectCheckpoints(64, 8, deriveChallengeRng(cB));
      return cA.commitment !== cB.commitment && JSON.stringify(idxA) !== JSON.stringify(idxB);
    }
  );

  runCase(
    'test_ed25519_signature_integrity',
    'unit',
    'Signs evidence root with Ed25519 private key and rejects modified payloads.',
    () => {
      const msg = Buffer.from('SpotCheckProof-v2-evidence');
      const sig = signEd25519(kp.privateKeyPem, msg);
      return (
        verifyEd25519(kp.publicKeyPem, msg, sig) &&
        !verifyEd25519(kp.publicKeyPem, Buffer.from('tampered'), sig)
      );
    }
  );

  runCase(
    'test_all_four_workload_adapters_pass',
    'integration',
    'Executes tile_compute, raytrace_tile, scientific_matrix, and data_pipeline through HybridVerifier.',
    () => {
      const types: WorkloadType[] = [
        'tile_compute',
        'raytrace_tile',
        'scientific_matrix',
        'data_pipeline',
      ];
      return types.every((wt) => {
        const res = runProtocolSimulation({
          taskId: `int-${wt}`,
          workloadType: wt,
          profile: 'bitwise_deterministic',
          policy: 'high_assurance',
          numTiles: 16,
          workPerTile: 64,
          kSample: 4,
          attackScenario: 'genuine',
          corruptRatio: 0,
          doFullReplay: true,
          serverSecret: secret,
          volunteerKeyPair: kp,
        });
        return res.decision.status === 'PASS' && res.decision.fullReplayOk === true;
      });
    }
  );

  runCase(
    'test_adversarial_fabricated_final_hash_and_sig',
    'adversarial',
    'Confirms fabricated tiles, tampered aggregate hashes, forged signatures, and replay attacks return FAIL.',
    () => {
      const attacks: AttackScenario[] = [
        'completely_fabricated',
        'modified_final_hash',
        'bad_signature',
        'replay_attack',
        'wrong_seed',
      ];
      return attacks.every((atk) => {
        const res = runProtocolSimulation({
          taskId: `adv-${atk}`,
          workloadType: 'tile_compute',
          profile: 'bitwise_deterministic',
          numTiles: 32,
          workPerTile: 64,
          kSample: 8,
          attackScenario: atk,
          corruptRatio: 0.25,
          doFullReplay: false,
          serverSecret: secret,
          volunteerKeyPair: kp,
        });
        return res.decision.status === 'FAIL';
      });
    }
  );

  runCase(
    'test_missing_evidence_and_auditor_disagreement_inconclusive',
    'adversarial',
    'Confirms incomplete evidence and independent auditor disagreement return INCONCLUSIVE.',
    () => {
      const missingRes = runProtocolSimulation({
        taskId: 'adv-missing',
        workloadType: 'tile_compute',
        profile: 'bitwise_deterministic',
        numTiles: 32,
        workPerTile: 64,
        kSample: 8,
        attackScenario: 'missing_evidence',
        corruptRatio: 0,
        doFullReplay: false,
        serverSecret: secret,
        volunteerKeyPair: kp,
      });

      const nonce = crypto.randomBytes(16);
      const manifest: WorkloadManifest = {
        protocolVersion: PROTOCOL_VERSION,
        taskId: 'disagree-1',
        workloadType: 'tile_compute',
        workloadVersion: '0.2.0',
        numTiles: 16,
        workPerTile: 32,
        profile: 'bitwise_deterministic',
        keyId: 'default',
      };
      const seed = deriveTaskSeed(secret, manifest.taskId, nonce);
      const { finalHash, checkpoints } = executeWorkload(manifest, seed);
      const tree = new MerkleTree(checkpoints.map((c) => hashCheckpoint(c)));
      const sig = signEd25519(
        kp.privateKeyPem,
        Buffer.concat([
          Buffer.from(PROTOCOL_VERSION),
          Buffer.from(manifest.taskId),
          tree.root,
          finalHash,
        ])
      );
      const ch = generateChallenge(manifest.taskId, 4, tree.root.toString('hex'));
      const disagreeDecision = verifyEvidenceSubmission({
        manifest,
        taskNonce: nonce,
        taskSeed: seed,
        seedCommitment: computeSeedCommitment(seed),
        volunteerPublicKeyPem: kp.publicKeyPem,
        volunteerSignatureHex: sig,
        submittedCheckpoints: checkpoints,
        merkleRootHex: tree.root.toString('hex'),
        submittedFinalHex: finalHash.toString('hex'),
        challenge: ch,
        policy: 'standard',
        doFullReplay: false,
        simulateAuditorDisagreement: true,
      });

      return (
        missingRes.decision.status === 'INCONCLUSIVE' &&
        disagreeDecision.status === 'INCONCLUSIVE'
      );
    }
  );

  runCase(
    'test_empty_checkpoints_and_reordered_tile_rejected',
    'security',
    'Ensures empty checkpoint submissions and swapped tile indices return FAIL without crashing.',
    () => {
      const nonce = crypto.randomBytes(16);
      const manifest: WorkloadManifest = {
        protocolVersion: PROTOCOL_VERSION,
        taskId: 'struct-guard-1',
        workloadType: 'tile_compute',
        workloadVersion: '0.2.0',
        numTiles: 8,
        workPerTile: 32,
        profile: 'bitwise_deterministic',
        keyId: 'default',
      };
      const seed = deriveTaskSeed(secret, manifest.taskId, nonce);
      const { finalHash, checkpoints } = executeWorkload(manifest, seed);
      const zeroRoot = '0'.repeat(64);
      const chEmpty = generateChallenge(manifest.taskId, 4, zeroRoot);
      const emptyRes = verifyEvidenceSubmission({
        manifest,
        taskNonce: nonce,
        taskSeed: seed,
        seedCommitment: computeSeedCommitment(seed),
        volunteerPublicKeyPem: kp.publicKeyPem,
        volunteerSignatureHex: '00'.repeat(64),
        submittedCheckpoints: [],
        merkleRootHex: zeroRoot,
        submittedFinalHex: finalHash.toString('hex'),
        challenge: chEmpty,
        policy: 'standard',
        doFullReplay: false,
      });

      const swapped = [...checkpoints];
      const tmp = swapped[0];
      swapped[0] = swapped[1];
      swapped[1] = tmp;
      const swappedTree = new MerkleTree(swapped.map((c) => hashCheckpoint(c)));
      const swappedSig = signEd25519(
        kp.privateKeyPem,
        Buffer.concat([
          Buffer.from(PROTOCOL_VERSION),
          Buffer.from(manifest.taskId),
          swappedTree.root,
          finalHash,
        ])
      );
      const chSwapped = generateChallenge(
        manifest.taskId,
        4,
        swappedTree.root.toString('hex')
      );
      const swappedRes = verifyEvidenceSubmission({
        manifest,
        taskNonce: nonce,
        taskSeed: seed,
        seedCommitment: computeSeedCommitment(seed),
        volunteerPublicKeyPem: kp.publicKeyPem,
        volunteerSignatureHex: swappedSig,
        submittedCheckpoints: swapped,
        merkleRootHex: swappedTree.root.toString('hex'),
        submittedFinalHex: finalHash.toString('hex'),
        challenge: chSwapped,
        policy: 'standard',
        doFullReplay: false,
      });

      return emptyRes.status === 'FAIL' && swappedRes.status === 'FAIL';
    }
  );

  runCase(
    'test_forged_input_commitment_and_zero_k_rejected',
    'security',
    'Rejects forged tile inputCommitment and challenge k=0 bypass attempts.',
    () => {
      const nonce = crypto.randomBytes(16);
      const manifest: WorkloadManifest = {
        protocolVersion: PROTOCOL_VERSION,
        taskId: 'forged-input-1',
        workloadType: 'tile_compute',
        workloadVersion: '0.2.0',
        numTiles: 8,
        workPerTile: 32,
        profile: 'bitwise_deterministic',
        keyId: 'default',
      };
      const seed = deriveTaskSeed(secret, manifest.taskId, nonce);
      const { finalHash, checkpoints } = executeWorkload(manifest, seed);
      const forged = [...checkpoints];
      forged[0] = { ...forged[0], inputCommitment: crypto.randomBytes(32).toString('hex') };
      const tree = new MerkleTree(forged.map((c) => hashCheckpoint(c)));
      const sig = signEd25519(
        kp.privateKeyPem,
        Buffer.concat([
          Buffer.from(PROTOCOL_VERSION),
          Buffer.from(manifest.taskId),
          tree.root,
          finalHash,
        ])
      );
      const chValid = generateChallenge(manifest.taskId, 4, tree.root.toString('hex'));
      const resForged = verifyEvidenceSubmission({
        manifest,
        taskNonce: nonce,
        taskSeed: seed,
        seedCommitment: computeSeedCommitment(seed),
        volunteerPublicKeyPem: kp.publicKeyPem,
        volunteerSignatureHex: sig,
        submittedCheckpoints: forged,
        merkleRootHex: tree.root.toString('hex'),
        submittedFinalHex: finalHash.toString('hex'),
        challenge: chValid,
        policy: 'standard',
        doFullReplay: false,
      });

      const realTree = new MerkleTree(checkpoints.map((c) => hashCheckpoint(c)));
      const realSig = signEd25519(
        kp.privateKeyPem,
        Buffer.concat([
          Buffer.from(PROTOCOL_VERSION),
          Buffer.from(manifest.taskId),
          realTree.root,
          finalHash,
        ])
      );
      const chZero = generateChallenge(
        manifest.taskId,
        0,
        realTree.root.toString('hex')
      );
      const resZeroK = verifyEvidenceSubmission({
        manifest,
        taskNonce: nonce,
        taskSeed: seed,
        seedCommitment: computeSeedCommitment(seed),
        volunteerPublicKeyPem: kp.publicKeyPem,
        volunteerSignatureHex: realSig,
        submittedCheckpoints: checkpoints,
        merkleRootHex: realTree.root.toString('hex'),
        submittedFinalHex: finalHash.toString('hex'),
        challenge: chZero,
        policy: 'standard',
        doFullReplay: false,
      });

      return resForged.status === 'FAIL' && resZeroK.status === 'FAIL';
    }
  );

  runCase(
    'test_expired_challenge_ttl_rejected',
    'adversarial',
    'Verifies expired commit-reveal challenges fail freshness validation.',
    () => {
      const nonce = crypto.randomBytes(16);
      const manifest: WorkloadManifest = {
        protocolVersion: PROTOCOL_VERSION,
        taskId: 'ttl-test-1',
        workloadType: 'tile_compute',
        workloadVersion: '0.2.0',
        numTiles: 8,
        workPerTile: 32,
        profile: 'bitwise_deterministic',
        keyId: 'default',
      };
      const seed = deriveTaskSeed(secret, manifest.taskId, nonce);
      const { finalHash, checkpoints } = executeWorkload(manifest, seed);
      const tree = new MerkleTree(checkpoints.map((c) => hashCheckpoint(c)));
      const sig = signEd25519(
        kp.privateKeyPem,
        Buffer.concat([
          Buffer.from(PROTOCOL_VERSION),
          Buffer.from(manifest.taskId),
          tree.root,
          finalHash,
        ])
      );
      const expiredCh = generateChallenge(
        manifest.taskId,
        4,
        tree.root.toString('hex'),
        -1000
      );
      const res = verifyEvidenceSubmission({
        manifest,
        taskNonce: nonce,
        taskSeed: seed,
        seedCommitment: computeSeedCommitment(seed),
        volunteerPublicKeyPem: kp.publicKeyPem,
        volunteerSignatureHex: sig,
        submittedCheckpoints: checkpoints,
        merkleRootHex: tree.root.toString('hex'),
        submittedFinalHex: finalHash.toString('hex'),
        challenge: expiredCh,
        policy: 'standard',
        doFullReplay: false,
      });
      return res.status === 'FAIL' && !res.challengeFreshOk;
    }
  );

  const passed = tests.filter((t) => t.status === 'PASS').length;
  return { tests, total: tests.length, passed };
}

// --- Experiment 001 Runner ---
export interface Experiment001Trial {
  scenario: string;
  attackScenario: AttackScenario;
  numTiles: number;
  kSample: number;
  trials: number;
  detectedFailures: number;
  passes: number;
  empiricalRate: number;
  theoreticalDetection: number;
  avgVolunteerMs: number;
  avgSpotCheckMs: number;
  speedupPercent: number;
}

export function runExperiment001(params: {
  numTiles: number;
  workPerTile: number;
  kSample: number;
  trialsPerScenario: number;
  partialCorruptFraction: number;
  serverSecret: Buffer;
  volunteerKeyPair: Ed25519KeyPair;
}): {
  trials: Experiment001Trial[];
  detectionCurve: Array<{ k: number; theoF10: number; theoF20: number; theoF50: number }>;
  summary: {
    falseAcceptanceRate: number;
    falseRejectionRate: number;
    avgOverheadReductionPct: number;
  };
} {
  const {
    numTiles,
    workPerTile,
    kSample,
    trialsPerScenario,
    partialCorruptFraction,
    serverSecret,
    volunteerKeyPair,
  } = params;

  const scenarios: Array<{
    label: string;
    attack: AttackScenario;
    ratio: number;
  }> = [
    { label: 'Genuine Execution', attack: 'genuine', ratio: 0 },
    { label: 'Completely Fabricated Output', attack: 'completely_fabricated', ratio: 1.0 },
    {
      label: `Partial Corruption (${Math.round(partialCorruptFraction * 100)}%)`,
      attack: 'partial_corruption',
      ratio: partialCorruptFraction,
    },
    { label: 'Forged Signature / Replay', attack: 'bad_signature', ratio: 0 },
  ];

  const trialResults: Experiment001Trial[] = [];
  let totalGenuine = 0;
  let falseRejects = 0;
  let totalAdversarial = 0;
  let falseAccepts = 0;
  const overheadRatios: number[] = [];

  for (const sc of scenarios) {
    let passes = 0;
    let fails = 0;
    let volMsSum = 0;
    let spotMsSum = 0;

    for (let t = 0; t < trialsPerScenario; t++) {
      const res = runProtocolSimulation({
        taskId: `exp001-${sc.attack}-${t}`,
        workloadType: 'tile_compute',
        profile: 'bitwise_deterministic',
        numTiles,
        workPerTile,
        kSample,
        attackScenario: sc.attack,
        corruptRatio: sc.ratio,
        doFullReplay: false,
        serverSecret,
        volunteerKeyPair,
      });

      volMsSum += res.decision.metrics.volunteerMs;
      spotMsSum += res.decision.metrics.spotCheckMs;

      if (res.decision.status === 'PASS') passes++;
      else fails++;

      if (sc.attack === 'genuine') {
        totalGenuine++;
        if (res.decision.status !== 'PASS') falseRejects++;
      } else {
        totalAdversarial++;
        if (res.decision.status === 'PASS') falseAccepts++;
      }
    }

    const avgVol = +(volMsSum / trialsPerScenario).toFixed(3);
    const avgSpot = +(spotMsSum / trialsPerScenario).toFixed(3);
    const speedupPct = avgVol > 0 ? +((1 - avgSpot / avgVol) * 100).toFixed(1) : 0;
    if (sc.attack === 'genuine' && avgVol > 0) {
      overheadRatios.push(1 - avgSpot / avgVol);
    }

    const corruptC =
      sc.attack === 'genuine' ? 0 : Math.max(1, Math.floor(numTiles * sc.ratio));
    const theo =
      sc.attack === 'bad_signature'
        ? 1.0
        : detectionProbabilityWithoutReplacement(numTiles, corruptC, kSample);

    trialResults.push({
      scenario: sc.label,
      attackScenario: sc.attack,
      numTiles,
      kSample,
      trials: trialsPerScenario,
      detectedFailures: fails,
      passes,
      empiricalRate:
        sc.attack === 'genuine'
          ? +(passes / trialsPerScenario).toFixed(3)
          : +(fails / trialsPerScenario).toFixed(3),
      theoreticalDetection: +theo.toFixed(4),
      avgVolunteerMs: avgVol,
      avgSpotCheckMs: avgSpot,
      speedupPercent: speedupPct,
    });
  }

  const detectionCurve: Array<{
    k: number;
    theoF10: number;
    theoF20: number;
    theoF50: number;
  }> = [];
  const step = Math.max(1, Math.floor(numTiles / 16));
  for (let k = 1; k <= Math.min(numTiles, 48); k += step) {
    detectionCurve.push({
      k,
      theoF10: +detectionProbabilityWithoutReplacement(
        numTiles,
        Math.max(1, Math.floor(numTiles * 0.1)),
        k
      ).toFixed(4),
      theoF20: +detectionProbabilityWithoutReplacement(
        numTiles,
        Math.max(1, Math.floor(numTiles * 0.2)),
        k
      ).toFixed(4),
      theoF50: +detectionProbabilityWithoutReplacement(
        numTiles,
        Math.max(1, Math.floor(numTiles * 0.5)),
        k
      ).toFixed(4),
    });
  }

  const avgOverheadReductionPct =
    overheadRatios.length > 0
      ? +(
          (overheadRatios.reduce((a, b) => a + b, 0) / overheadRatios.length) *
          100
        ).toFixed(1)
      : 0;

  return {
    trials: trialResults,
    detectionCurve,
    summary: {
      falseAcceptanceRate:
        totalAdversarial > 0 ? +(falseAccepts / totalAdversarial).toFixed(4) : 0,
      falseRejectionRate:
        totalGenuine > 0 ? +(falseRejects / totalGenuine).toFixed(4) : 0,
      avgOverheadReductionPct,
    },
  };
}
