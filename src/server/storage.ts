import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import {
  AuditLedgerEntry,
  Ed25519KeyPair,
  ServerKeyRing,
  generateEd25519KeyPair,
  hashBytes,
  verifyEd25519,
} from './spotCheckProof.js';

function resolveDataDir(): string {
  if (process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME) {
    return path.join(os.tmpdir(), 'spot-check-proof-data');
  }
  const localDir = path.resolve(process.cwd(), 'data');
  try {
    if (!fs.existsSync(localDir)) {
      fs.mkdirSync(localDir, { recursive: true });
    }
    fs.accessSync(localDir, fs.constants.W_OK);
    return localDir;
  } catch {
    return path.join(os.tmpdir(), 'spot-check-proof-data');
  }
}

const DATA_DIR = resolveDataDir();
const EVIDENCE_DIR = path.join(DATA_DIR, 'evidence');
const LEDGER_FILE = path.join(DATA_DIR, 'audit-ledger.jsonl');
const AUDITOR_KEY_FILE = path.join(DATA_DIR, 'auditor-keypair.json');
const KEYRING_FILE = path.join(DATA_DIR, 'keyring.json');
const CLUSTER_STATE_FILE = path.join(DATA_DIR, 'cluster-state.json');

function ensureDataDirs(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(EVIDENCE_DIR)) {
    fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
  }
}

function atomicWriteJson(filePath: string, data: unknown, mode = 0o600): void {
  try {
    ensureDataDirs();
    const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { encoding: 'utf-8', mode });
    fs.renameSync(tmp, filePath);
  } catch (err) {
    console.warn('Non-fatal storage write skip:', (err as Error).message);
  }
}

export function loadOrCreateAuditorKeyPair(): Ed25519KeyPair {
  ensureDataDirs();
  if (fs.existsSync(AUDITOR_KEY_FILE)) {
    try {
      const raw = fs.readFileSync(AUDITOR_KEY_FILE, 'utf-8');
      const parsed = JSON.parse(raw) as Ed25519KeyPair;
      if (parsed.publicKeyPem && parsed.privateKeyPem && parsed.publicKeyHex) {
        return parsed;
      }
    } catch {
      // Regenerate if corrupt
    }
  }
  const kp = generateEd25519KeyPair();
  atomicWriteJson(AUDITOR_KEY_FILE, kp, 0o600);
  return kp;
}

export function loadOrCreateKeyRing(): ServerKeyRing {
  ensureDataDirs();
  if (fs.existsSync(KEYRING_FILE)) {
    try {
      const raw = JSON.parse(fs.readFileSync(KEYRING_FILE, 'utf-8')) as {
        activeKeyId: string;
        keys: Record<string, string>;
      };
      if (raw.activeKeyId && raw.keys && typeof raw.keys === 'object') {
        const keys = new Map<string, Buffer>();
        for (const [k, hexVal] of Object.entries(raw.keys)) {
          const buf = Buffer.from(hexVal, 'hex');
          if (buf.length === 32) keys.set(k, buf);
        }
        if (keys.has(raw.activeKeyId)) {
          return { activeKeyId: raw.activeKeyId, keys };
        }
      }
    } catch {
      // Fall through to fresh keyring
    }
  }
  const keyId = `k-${Date.now().toString(36)}`;
  const keys = new Map<string, Buffer>();
  keys.set(keyId, crypto.randomBytes(32));
  const ring: ServerKeyRing = { activeKeyId: keyId, keys };
  saveKeyRing(ring);
  return ring;
}

export function saveKeyRing(ring: ServerKeyRing): void {
  const keysObj: Record<string, string> = {};
  for (const [id, buf] of ring.keys.entries()) {
    keysObj[id] = buf.toString('hex');
  }
  atomicWriteJson(
    KEYRING_FILE,
    {
      activeKeyId: ring.activeKeyId,
      keys: keysObj,
      updatedAt: new Date().toISOString(),
    },
    0o600
  );
}

export function saveEvidenceSnapshot(taskId: string, evidencePackage: unknown): void {
  ensureDataDirs();
  const safeName = taskId.replace(/[^a-zA-Z0-9._-]/g, '_');
  const target = path.join(EVIDENCE_DIR, `${safeName}.json`);
  atomicWriteJson(target, evidencePackage, 0o644);
}

export interface PersistedClusterState<W, T, A> {
  workers: W[];
  tasks: T[];
  taskOrder: string[];
  securityAlerts: A[];
}

export function loadClusterState<W, T, A>(): PersistedClusterState<W, T, A> | null {
  ensureDataDirs();
  if (!fs.existsSync(CLUSTER_STATE_FILE)) return null;
  try {
    const parsed = JSON.parse(
      fs.readFileSync(CLUSTER_STATE_FILE, 'utf-8')
    ) as PersistedClusterState<W, T, A>;
    if (
      Array.isArray(parsed.workers) &&
      Array.isArray(parsed.tasks) &&
      Array.isArray(parsed.taskOrder) &&
      Array.isArray(parsed.securityAlerts)
    ) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

export function saveClusterState<W, T, A>(
  state: PersistedClusterState<W, T, A>
): void {
  atomicWriteJson(CLUSTER_STATE_FILE, state, 0o600);
}

export function appendLedgerRecordToDisk(entry: AuditLedgerEntry): void {
  try {
    ensureDataDirs();
    fs.appendFileSync(LEDGER_FILE, JSON.stringify(entry) + '\n', 'utf-8');
  } catch (err) {
    console.warn('Non-fatal ledger append skip:', (err as Error).message);
  }
}

export function verifyLedgerEntries(
  entriesNewestFirst: AuditLedgerEntry[],
  auditorPublicKeyPem: string
): { valid: boolean; brokenAtSeq: number | null } {
  for (let i = 0; i < entriesNewestFirst.length; i++) {
    const entry = entriesNewestFirst[i];
    const sigOk = verifyEd25519(
      auditorPublicKeyPem,
      Buffer.from(entry.entryHash, 'hex'),
      entry.auditorSignature
    );
    if (!sigOk) {
      return { valid: false, brokenAtSeq: entry.seq };
    }

    const { entryHash: _h, auditorSignature: _s, ...core } = entry;
    const recomputedHash = hashBytes(
      Buffer.from(JSON.stringify(core), 'utf-8')
    ).toString('hex');
    if (recomputedHash !== entry.entryHash) {
      return { valid: false, brokenAtSeq: entry.seq };
    }

    if (i < entriesNewestFirst.length - 1) {
      const older = entriesNewestFirst[i + 1];
      if (entry.prevEntryHash !== older.entryHash) {
        return { valid: false, brokenAtSeq: entry.seq };
      }
    }
  }
  return { valid: true, brokenAtSeq: null };
}

export function loadPersistedLedger(auditorPublicKeyPem: string): {
  entries: AuditLedgerEntry[];
  lastSeq: number;
  chainValid: boolean;
} {
  ensureDataDirs();
  if (!fs.existsSync(LEDGER_FILE)) {
    return { entries: [], lastSeq: 0, chainValid: true };
  }
  const lines = fs
    .readFileSync(LEDGER_FILE, 'utf-8')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);

  const parsed: AuditLedgerEntry[] = [];
  for (const line of lines) {
    try {
      parsed.push(JSON.parse(line) as AuditLedgerEntry);
    } catch {
      return { entries: [], lastSeq: 0, chainValid: false };
    }
  }

  // File stores oldest -> newest; UI/API returns newest -> oldest
  const newestFirst = [...parsed].reverse();
  const check = verifyLedgerEntries(newestFirst, auditorPublicKeyPem);
  const lastSeq = parsed.length > 0 ? parsed[parsed.length - 1].seq : 0;

  return {
    entries: newestFirst.slice(0, 200),
    lastSeq,
    chainValid: check.valid,
  };
}
