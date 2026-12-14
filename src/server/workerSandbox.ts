import os from 'os';
import { Worker } from 'worker_threads';
import { performance } from 'perf_hooks';
import {
  Checkpoint,
  WorkloadManifest,
  executeWorkload,
  hashBytes,
} from './spotCheckProof.js';

const SANDBOX_WORKER_CODE = `
const { parentPort, workerData } = require('worker_threads');
const crypto = require('crypto');

function hashBytes(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

class DeterministicPRNG {
  constructor(key, nonce) {
    this.key = Buffer.from(key);
    this.nonce = Buffer.from(nonce);
    this.counter = 0;
    this.buffer = Buffer.alloc(0);
    this.bufferPos = 0;
  }

  generateBlock() {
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
      const block1 = hashBytes(fullInput);
      const block2 = hashBytes(Buffer.concat([block1, counterBuf]));
      this.counter += 1;
      return Buffer.concat([block1, block2]);
    }
  }

  getBytes(n) {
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

  getUint32() { return this.getBytes(4).readUInt32BE(0); }
  getUint64() { return this.getBytes(8).readBigUInt64BE(0); }

  fork(domain) {
    const childKey = hashBytes(Buffer.concat([this.key, domain]));
    const childNonce = hashBytes(Buffer.concat([Buffer.from('nonce'), domain])).subarray(0, 12);
    return new DeterministicPRNG(childKey, childNonce);
  }
}

function computeTile(manifest, tileIndex, baseRng) {
  const idxBuf = Buffer.alloc(8);
  idxBuf.writeBigUInt64BE(BigInt(tileIndex), 0);

  if (manifest.workloadType === 'raytrace_tile') {
    const tileRng = baseRng.fork(Buffer.concat([Buffer.from('raytrace/'), idxBuf]));
    const pixelSamples = Math.max(16, Math.min(2000, manifest.workPerTile));
    const rgbBuffer = Buffer.alloc(3);
    let rSum = 0, gSum = 0, bSum = 0;
    for (let s = 0; s < pixelSamples; s++) {
      const jitterX = (tileRng.getUint32() % 2000) - 1000;
      const jitterY = (tileRng.getUint32() % 2000) - 1000;
      const dx = ((tileIndex % 16) - 8) * 180 + jitterX;
      const dy = (Math.floor(tileIndex / 16) - 8) * 180 + jitterY;
      const dz = 4000;
      const a = dx * dx + dy * dy + dz * dz;
      const b = -2 * dz * 4000;
      const c = 4000 * 4000 - 1500 * 1500;
      if (b * b - 4 * a * c >= 0) {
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
    const outputHash = hashBytes(Buffer.concat([Buffer.from(manifest.taskId, 'utf-8'), idxBuf, rgbBuffer, accumBuf]));
    return { outputHash, stateHash };
  }

  if (manifest.workloadType === 'scientific_matrix') {
    const tileRng = baseRng.fork(Buffer.concat([Buffer.from('matrix/'), idxBuf]));
    const dim = Math.max(8, Math.min(256, Math.floor(Math.sqrt(manifest.workPerTile) * 4)));
    let dot = 0, normSq = 0;
    for (let i = 0; i < dim; i++) {
      const a = (tileRng.getUint32() % 10000) / 1000.0;
      const b = (tileRng.getUint32() % 10000) / 1000.0;
      dot += a * b;
      normSq += a * a;
    }
    const quantized = manifest.profile === 'numerically_tolerant' ? Math.round(dot * 1e4) / 1e4 : dot;
    const buf = Buffer.alloc(16);
    buf.writeDoubleBE(quantized, 0);
    buf.writeDoubleBE(manifest.profile === 'numerically_tolerant' ? Math.round(normSq * 1e4) / 1e4 : normSq, 8);
    const stateHash = hashBytes(buf);
    const outputHash = hashBytes(Buffer.concat([Buffer.from(manifest.taskId, 'utf-8'), idxBuf, buf]));
    return { outputHash, stateHash };
  }

  if (manifest.workloadType === 'data_pipeline') {
    const tileRng = baseRng.fork(Buffer.concat([Buffer.from('data/'), idxBuf]));
    const batchSize = Math.max(16, Math.min(1024, manifest.workPerTile));
    const records = [];
    for (let i = 0; i < batchSize; i++) {
      const val = tileRng.getUint32();
      if (val % 2 === 0 || val % 3 === 0) records.push(val);
    }
    records.sort((a, b) => a - b);
    const sortedBuf = Buffer.alloc(records.length * 4);
    for (let i = 0; i < records.length; i++) sortedBuf.writeUInt32BE(records[i], i * 4);
    const stateHash = hashBytes(sortedBuf);
    const outputHash = hashBytes(Buffer.concat([Buffer.from(manifest.taskId, 'utf-8'), idxBuf, stateHash]));
    return { outputHash, stateHash };
  }

  // tile_compute default
  const tileRng = baseRng.fork(Buffer.concat([Buffer.from('tile/'), idxBuf]));
  let state = tileRng.getUint64();
  let acc = 0n;
  const mask64 = 0xffffffffffffffffn;
  const mulConst = 6364136223846793005n;
  const magicConst = 0x9e3779b97f4a7c15n;
  for (let i = 0; i < manifest.workPerTile; i++) {
    const r = BigInt(tileRng.getUint32());
    state = (state * mulConst + r + BigInt(i)) & mask64;
    acc = (acc + (state ^ (state >> 33n))) & mask64;
    state = (state + acc * magicConst) & mask64;
  }
  const stateBuf = Buffer.alloc(16);
  stateBuf.writeBigUInt64BE(state, 0);
  stateBuf.writeBigUInt64BE(acc, 8);
  const stateHash = hashBytes(stateBuf);
  const outputHash = hashBytes(Buffer.concat([Buffer.from(manifest.taskId, 'utf-8'), idxBuf, stateBuf]));
  return { outputHash, stateHash };
}

const { manifest, taskSeedHex, startIndex, endIndex } = workerData;
const taskSeed = Buffer.from(taskSeedHex, 'hex');
const workloadNonce = hashBytes(Buffer.from('workload/' + manifest.taskId)).subarray(0, 12);
const baseRng = new DeterministicPRNG(taskSeed, workloadNonce);

const results = [];
for (let i = startIndex; i < endIndex; i++) {
  const { outputHash, stateHash } = computeTile(manifest, i, baseRng);
  const idxBuf = Buffer.alloc(8);
  idxBuf.writeBigUInt64BE(BigInt(i), 0);
  const inputCommitment = hashBytes(Buffer.concat([Buffer.from(manifest.taskId), idxBuf])).toString('hex');
  results.push({
    taskId: manifest.taskId,
    checkpointId: i,
    workloadVersion: manifest.workloadVersion,
    tileIndex: i,
    inputCommitment,
    outputCommitment: outputHash.toString('hex'),
    stateCommitment: stateHash.toString('hex'),
  });
}
parentPort.postMessage(results);
`;

function runSandboxChunk(params: {
  manifest: WorkloadManifest;
  taskSeedHex: string;
  startIndex: number;
  endIndex: number;
  timeoutMs: number;
  maxHeapMb: number;
}): Promise<Checkpoint[]> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(SANDBOX_WORKER_CODE, {
      eval: true,
      workerData: {
        manifest: params.manifest,
        taskSeedHex: params.taskSeedHex,
        startIndex: params.startIndex,
        endIndex: params.endIndex,
      },
      resourceLimits: {
        maxOldGenerationSizeMb: params.maxHeapMb,
        maxYoungGenerationSizeMb: 16,
      },
    });

    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        worker.terminate().catch(() => {});
        reject(new Error(`Sandboxed worker exceeded ${params.timeoutMs}ms timeout`));
      }
    }, params.timeoutMs);

    worker.once('message', (msg: Checkpoint[]) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve(msg);
      }
    });
    worker.once('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });
    worker.once('exit', (code) => {
      if (!settled && code !== 0) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`Sandboxed worker exited with code ${code}`));
      }
    });
  });
}

export async function executeWorkloadParallelSandboxed(params: {
  manifest: WorkloadManifest;
  taskSeed: Buffer;
  threads?: number;
  timeoutMs?: number;
  maxHeapMb?: number;
}): Promise<{
  finalHash: Buffer;
  checkpoints: Checkpoint[];
  durationMs: number;
  threadsUsed: number;
}> {
  const start = performance.now();
  const maxThreads = Math.max(
    1,
    Math.min(params.threads ?? os.cpus().length, 4, params.manifest.numTiles)
  );
  const chunkSize = Math.ceil(params.manifest.numTiles / maxThreads);
  const taskSeedHex = params.taskSeed.toString('hex');

  const jobs: Promise<Checkpoint[]>[] = [];
  for (let startIndex = 0; startIndex < params.manifest.numTiles; startIndex += chunkSize) {
    const endIndex = Math.min(params.manifest.numTiles, startIndex + chunkSize);
    jobs.push(
      runSandboxChunk({
        manifest: params.manifest,
        taskSeedHex,
        startIndex,
        endIndex,
        timeoutMs: params.timeoutMs ?? 15_000,
        maxHeapMb: params.maxHeapMb ?? 64,
      })
    );
  }

  const chunkOutputs = await Promise.all(jobs);
  const checkpoints = chunkOutputs.flat();
  const finalHash = hashBytes(
    Buffer.concat(checkpoints.map((cp) => Buffer.from(cp.outputCommitment, 'hex')))
  );
  const durationMs = +(performance.now() - start).toFixed(3);
  return {
    finalHash,
    checkpoints,
    durationMs,
    threadsUsed: jobs.length,
  };
}

export interface ParallelBenchmarkResult {
  workloadType: WorkloadManifest['workloadType'];
  numTiles: number;
  workPerTile: number;
  threadsUsed: number;
  maxHeapMbPerWorker: number;
  sequentialMs: number;
  parallelMs: number;
  bitwiseParityVerified: boolean;
  sequentialFinalHash: string;
  parallelFinalHash: string;
}

export async function benchmarkSequentialVsParallel(params: {
  manifest: WorkloadManifest;
  taskSeed: Buffer;
  threads?: number;
}): Promise<ParallelBenchmarkResult> {
  const seqStart = performance.now();
  const seq = executeWorkload(params.manifest, params.taskSeed);
  const sequentialMs = +(performance.now() - seqStart).toFixed(3);

  const par = await executeWorkloadParallelSandboxed({
    manifest: params.manifest,
    taskSeed: params.taskSeed,
    threads: params.threads,
    maxHeapMb: 64,
  });

  const seqHex = seq.finalHash.toString('hex');
  const parHex = par.finalHash.toString('hex');
  const checkpointsMatch =
    seq.checkpoints.length === par.checkpoints.length &&
    seq.checkpoints.every(
      (cp, idx) =>
        cp.outputCommitment === par.checkpoints[idx].outputCommitment &&
        cp.stateCommitment === par.checkpoints[idx].stateCommitment
    );

  return {
    workloadType: params.manifest.workloadType,
    numTiles: params.manifest.numTiles,
    workPerTile: params.manifest.workPerTile,
    threadsUsed: par.threadsUsed,
    maxHeapMbPerWorker: 64,
    sequentialMs,
    parallelMs: par.durationMs,
    bitwiseParityVerified: seqHex === parHex && checkpointsMatch,
    sequentialFinalHash: seqHex,
    parallelFinalHash: parHex,
  };
}
