import crypto from 'crypto';
import { signEd25519, verifyEd25519 } from './spotCheckProof.js';

export interface SignedWorkerHeaders {
  'x-worker-id': string;
  'x-worker-timestamp': string;
  'x-worker-nonce': string;
  'x-worker-signature': string;
}

export function buildCanonicalAuthPayload(params: {
  method: string;
  path: string;
  workerId: string;
  timestampMs: string;
  nonceHex: string;
  bodyDigestHex: string;
}): Buffer {
  const lines = [
    'scp-auth-v1',
    params.method.toUpperCase(),
    params.path,
    params.workerId,
    params.timestampMs,
    params.nonceHex,
    params.bodyDigestHex,
  ].join('\n');
  return Buffer.from(lines, 'utf-8');
}

export function computeBodyDigestHex(body: unknown): string {
  const serialized =
    body === undefined || body === null ? '' : JSON.stringify(body);
  return crypto.createHash('sha256').update(serialized, 'utf-8').digest('hex');
}

export function signWorkerHttpRequest(params: {
  workerId: string;
  privateKeyPem: string;
  method: string;
  path: string;
  body?: unknown;
  timestampMs?: number;
  nonceHex?: string;
}): SignedWorkerHeaders {
  const timestampMs = String(params.timestampMs ?? Date.now());
  const nonceHex = params.nonceHex ?? crypto.randomBytes(16).toString('hex');
  const bodyDigestHex = computeBodyDigestHex(params.body);
  const payload = buildCanonicalAuthPayload({
    method: params.method,
    path: params.path,
    workerId: params.workerId,
    timestampMs,
    nonceHex,
    bodyDigestHex,
  });
  const signature = signEd25519(params.privateKeyPem, payload);
  return {
    'x-worker-id': params.workerId,
    'x-worker-timestamp': timestampMs,
    'x-worker-nonce': nonceHex,
    'x-worker-signature': signature,
  };
}

export class WorkerRequestAuthVerifier {
  private seenNonces: Map<string, number> = new Map();
  private readonly maxSkewMs = 60_000;

  private pruneExpired(now: number): void {
    if (this.seenNonces.size < 500) return;
    for (const [key, ts] of this.seenNonces.entries()) {
      if (now - ts > this.maxSkewMs * 2) {
        this.seenNonces.delete(key);
      }
    }
  }

  verifySignedRequest(params: {
    headers: Record<string, string | string[] | undefined> | SignedWorkerHeaders;
    method: string;
    path: string;
    body: unknown;
    lookupWorkerPublicKeyPem: (workerId: string) => string | null;
  }): { ok: true; workerId: string } | { ok: false; reason: string } {
    const hdrMap = params.headers as Record<string, string | string[] | undefined>;
    const getHeader = (name: string): string => {
      const val = hdrMap[name.toLowerCase()];
      if (Array.isArray(val)) return String(val[0] ?? '').trim();
      return String(val ?? '').trim();
    };

    const workerId = getHeader('x-worker-id');
    const tsRaw = getHeader('x-worker-timestamp');
    const nonceHex = getHeader('x-worker-nonce');
    const sigHex = getHeader('x-worker-signature');

    if (!workerId || !tsRaw || !nonceHex || !sigHex) {
      return { ok: false, reason: 'Missing signed worker authentication headers' };
    }

    const ts = Number(tsRaw);
    const now = Date.now();
    if (!Number.isFinite(ts) || Math.abs(now - ts) > this.maxSkewMs) {
      return { ok: false, reason: 'Worker request timestamp expired or out of window' };
    }

    if (!/^[0-9a-f]{16,64}$/i.test(nonceHex)) {
      return { ok: false, reason: 'Invalid worker auth nonce format' };
    }

    const nonceKey = `${workerId}:${nonceHex}`;
    if (this.seenNonces.has(nonceKey)) {
      return { ok: false, reason: 'Worker HTTP request replay detected (duplicate nonce)' };
    }

    const pubPem = params.lookupWorkerPublicKeyPem(workerId);
    if (!pubPem) {
      return { ok: false, reason: `Worker '${workerId}' not registered` };
    }

    const payload = buildCanonicalAuthPayload({
      method: params.method,
      path: params.path,
      workerId,
      timestampMs: tsRaw,
      nonceHex,
      bodyDigestHex: computeBodyDigestHex(params.body),
    });

    const sigValid = verifyEd25519(pubPem, payload, sigHex);
    if (!sigValid) {
      return { ok: false, reason: 'Invalid Ed25519 worker request signature' };
    }

    this.seenNonces.set(nonceKey, now);
    this.pruneExpired(now);
    return { ok: true, workerId };
  }
}
