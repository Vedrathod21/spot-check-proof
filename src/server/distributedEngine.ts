import crypto from 'crypto';
import { performance } from 'perf_hooks';
import {
  AttackScenario,
  Challenge,
  Checkpoint,
  Ed25519KeyPair,
  MerkleTree,
  PROTOCOL_VERSION,
  ReproducibilityProfile,
  ServerKeyRing,
  VerificationDecision,
  VerificationPolicy,
  WorkloadManifest,
  WorkloadType,
  computeEffectiveSampleSize,
  computeSeedCommitment,
  deriveTaskSeed,
  executeWorkload,
  generateChallenge,
  generateEd25519KeyPair,
  hashBytes,
  hashCheckpoint,
  signEd25519,
  verifyEvidenceSubmission,
} from './spotCheckProof.js';
import {
  loadClusterState,
  saveClusterState,
  saveEvidenceSnapshot,
} from './storage.js';

export type TaskLifecycleState =
  | 'CREATED'
  | 'LEASED'
  | 'COMMITTED'
  | 'CHALLENGED'
  | 'VERIFIED'
  | 'CANCELLED';

export type WorkerTrustTier = 'TRUSTED' | 'PROBATION' | 'FLAGGED';

export interface WorkerNode {
  workerId: string;
  label: string;
  publicKeyHex: string;
  publicKeyPem: string;
  privateKeyPem: string;
  status: 'ONLINE' | 'DEGRADED' | 'OFFLINE';
  lastHeartbeatAt: number;
  tasksCompleted: number;
  passedTasks: number;
  failedTasks: number;
  inconclusiveTasks: number;
  timeouts: number;
  avgLatencyMs: number;
  reputationScore: number; // 0.0 to 1.0
  trustTier: WorkerTrustTier;
}

export interface SecurityAlert {
  id: string;
  timestamp: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW';
  category: string;
  message: string;
  taskId?: string;
  workerId?: string;
}

export interface DistributedTaskRecord {
  taskId: string;
  state: TaskLifecycleState;
  createdAt: string;
  leaseExpiresAt: number | null;
  assignedWorkerId: string | null;
  manifest: WorkloadManifest;
  taskNonceHex: string;
  seedCommitment: string;
  policy: VerificationPolicy;
  baseKSample: number;
  attackScenario: AttackScenario;
  retryCount: number;
  cancelReason: string | null;
  submittedAt: string | null;
  merkleRoot: string | null;
  finalOutputHash: string | null;
  volunteerSignatureHex: string | null;
  checkpoints: Checkpoint[] | null;
  volunteerMs: number | null;
  corruptedCount: number;
  challenge: Challenge | null;
  decision: VerificationDecision | null;
}

export class DistributedCoordinator {
  private workers: Map<string, WorkerNode> = new Map();
  private tasks: Map<string, DistributedTaskRecord> = new Map();
  private taskOrder: string[] = [];
  private securityAlerts: SecurityAlert[] = [];

  constructor() {
    const loaded = loadClusterState<WorkerNode, DistributedTaskRecord, SecurityAlert>();
    if (loaded && loaded.workers.length > 0) {
      for (const w of loaded.workers) this.workers.set(w.workerId, w);
      for (const t of loaded.tasks) this.tasks.set(t.taskId, t);
      this.taskOrder = loaded.taskOrder;
      this.securityAlerts = loaded.securityAlerts;
    } else {
      // Register 3 initial deterministic CPU worker nodes
      this.registerWorker('worker-alpha', 'Node Alpha (x86_64 CPU)');
      this.registerWorker('worker-beta', 'Node Beta (ARM64 CPU)');
      this.registerWorker('worker-gamma', 'Node Gamma (Untrusted Edge)');
      this.persist();
    }
  }

  private persist(): void {
    saveClusterState({
      workers: Array.from(this.workers.values()),
      tasks: Array.from(this.tasks.values()),
      taskOrder: this.taskOrder,
      securityAlerts: this.securityAlerts,
    });
  }

  private pushAlert(alert: Omit<SecurityAlert, 'id' | 'timestamp'>): void {
    this.securityAlerts.unshift({
      id: `alt-${Date.now().toString(36)}-${crypto.randomBytes(2).toString('hex')}`,
      timestamp: new Date().toISOString(),
      ...alert,
    });
    if (this.securityAlerts.length > 50) {
      this.securityAlerts.pop();
    }
    this.persist();
  }

  recordAuthFailureAlert(workerId: string, reason: string): void {
    this.pushAlert({
      severity: 'HIGH',
      category: 'WORKER_AUTH_REJECTED',
      message: `${workerId || 'unknown'}: ${reason}`,
      workerId: workerId || undefined,
    });
  }

  listSecurityAlerts(): SecurityAlert[] {
    return this.securityAlerts;
  }

  getWorkerPublicKeyPem(workerId: string): string | null {
    return this.workers.get(workerId)?.publicKeyPem ?? null;
  }

  getWorkerPrivateKeyPem(workerId: string): string | null {
    return this.workers.get(workerId)?.privateKeyPem ?? null;
  }

  registerWorker(workerId: string, label: string): WorkerNode {
    const cleanId = workerId.trim();
    if (!cleanId) throw new Error('workerId is required');
    const existing = this.workers.get(cleanId);
    if (existing) {
      existing.lastHeartbeatAt = Date.now();
      existing.status = 'ONLINE';
      this.persist();
      return existing;
    }

    const kp: Ed25519KeyPair = generateEd25519KeyPair();
    const node: WorkerNode = {
      workerId: cleanId,
      label: label.trim() || cleanId,
      publicKeyHex: kp.publicKeyHex,
      publicKeyPem: kp.publicKeyPem,
      privateKeyPem: kp.privateKeyPem,
      status: 'ONLINE',
      lastHeartbeatAt: Date.now(),
      tasksCompleted: 0,
      passedTasks: 0,
      failedTasks: 0,
      inconclusiveTasks: 0,
      timeouts: 0,
      avgLatencyMs: 0,
      reputationScore: 1.0,
      trustTier: 'TRUSTED',
    };
    this.workers.set(cleanId, node);
    this.persist();
    return node;
  }

  heartbeat(workerId: string): WorkerNode {
    const node = this.workers.get(workerId);
    if (!node) throw new Error(`Worker '${workerId}' not registered`);
    node.lastHeartbeatAt = Date.now();
    node.status = 'ONLINE';
    this.persist();
    return node;
  }

  listWorkers(): Array<Omit<WorkerNode, 'privateKeyPem'>> {
    const now = Date.now();
    return Array.from(this.workers.values()).map((w) => {
      const staleMs = now - w.lastHeartbeatAt;
      const computedStatus: WorkerNode['status'] =
        staleMs > 180_000 ? 'DEGRADED' : w.status;
      const { privateKeyPem: _priv, ...pub } = w;
      return { ...pub, status: computedStatus };
    });
  }

  getWorker(workerId: string): Omit<WorkerNode, 'privateKeyPem'> | null {
    const w = this.workers.get(workerId);
    if (!w) return null;
    const { privateKeyPem: _priv, ...pub } = w;
    return pub;
  }

  private updateReputation(
    workerId: string,
    status: 'PASS' | 'FAIL' | 'INCONCLUSIVE',
    latencyMs: number
  ): void {
    const w = this.workers.get(workerId);
    if (!w) return;

    w.tasksCompleted += 1;
    const prevTotal = w.tasksCompleted - 1;
    w.avgLatencyMs = +(
      (w.avgLatencyMs * prevTotal + latencyMs) /
      w.tasksCompleted
    ).toFixed(2);

    if (status === 'PASS') {
      w.passedTasks += 1;
      w.reputationScore = Math.min(1.0, +(w.reputationScore + 0.04).toFixed(3));
    } else if (status === 'FAIL') {
      w.failedTasks += 1;
      // Sharp reputation penalty only for verified cryptographic/computation failure
      w.reputationScore = Math.max(0.05, +(w.reputationScore - 0.35).toFixed(3));
    } else {
      // Rule E: Do NOT mark worker malicious on INCONCLUSIVE or infrastructure/network error
      w.inconclusiveTasks += 1;
      w.reputationScore = Math.max(0.2, +(w.reputationScore - 0.02).toFixed(3));
    }

    if (w.reputationScore >= 0.85) w.trustTier = 'TRUSTED';
    else if (w.reputationScore >= 0.5) w.trustTier = 'PROBATION';
    else w.trustTier = 'FLAGGED';
  }

  createTask(params: {
    taskId?: string;
    workloadType: WorkloadType;
    profile: ReproducibilityProfile;
    policy: VerificationPolicy;
    numTiles: number;
    workPerTile: number;
    kSample: number;
    workerId?: string;
    keyRing: ServerKeyRing;
    leaseTtlMs?: number;
  }): DistributedTaskRecord {
    const taskId =
      params.taskId?.trim() ||
      `scp-${Date.now().toString(36)}-${crypto.randomBytes(2).toString('hex')}`;
    if (this.tasks.has(taskId)) {
      throw new Error(`Duplicate taskId '${taskId}' rejected`);
    }

    const activeKey = params.keyRing.keys.get(params.keyRing.activeKeyId);
    if (!activeKey) throw new Error('Active server HMAC key missing');

    const taskNonce = crypto.randomBytes(16);
    const taskSeed = deriveTaskSeed(
      activeKey,
      taskId,
      taskNonce,
      params.keyRing.activeKeyId
    );
    const seedCommitment = computeSeedCommitment(taskSeed);

    const manifest: WorkloadManifest = {
      protocolVersion: PROTOCOL_VERSION,
      taskId,
      workloadType: params.workloadType,
      workloadVersion: '0.2.0',
      numTiles: params.numTiles,
      workPerTile: params.workPerTile,
      profile: params.profile,
      keyId: params.keyRing.activeKeyId,
    };

    const assignedWorkerId = params.workerId ?? 'worker-alpha';
    if (!this.workers.has(assignedWorkerId)) {
      throw new Error(`Assigned worker '${assignedWorkerId}' does not exist`);
    }

    const record: DistributedTaskRecord = {
      taskId,
      state: 'LEASED',
      createdAt: new Date().toISOString(),
      leaseExpiresAt: Date.now() + (params.leaseTtlMs ?? 300_000),
      assignedWorkerId,
      manifest,
      taskNonceHex: taskNonce.toString('hex'),
      seedCommitment,
      policy: params.policy,
      baseKSample: params.kSample,
      attackScenario: 'genuine',
      retryCount: 0,
      cancelReason: null,
      submittedAt: null,
      merkleRoot: null,
      finalOutputHash: null,
      volunteerSignatureHex: null,
      checkpoints: null,
      volunteerMs: null,
      corruptedCount: 0,
      challenge: null,
      decision: null,
    };

    this.tasks.set(taskId, record);
    this.taskOrder.unshift(taskId);
    if (this.taskOrder.length > 60) {
      const dropped = this.taskOrder.pop();
      if (dropped) this.tasks.delete(dropped);
    }
    this.persist();
    return record;
  }

  submitTaskExecution(params: {
    taskId: string;
    workerId: string;
    attackScenario?: AttackScenario;
    corruptRatio?: number;
    keyRing: ServerKeyRing;
    externalEvidence?: {
      checkpoints: Checkpoint[];
      merkleRoot: string;
      finalOutputHash: string;
      volunteerSignatureHex: string;
      volunteerMs?: number;
    };
  }): DistributedTaskRecord {
    const task = this.tasks.get(params.taskId);
    if (!task) throw new Error(`Task '${params.taskId}' not found`);
    if (task.state === 'CANCELLED') {
      throw new Error('Task has been cancelled');
    }
    if (task.state !== 'LEASED' && task.state !== 'CREATED') {
      this.pushAlert({
        severity: 'MEDIUM',
        category: 'DUPLICATE_SUBMISSION',
        message: `Rejected duplicate/out-of-order submission for ${task.taskId} in state ${task.state}`,
        taskId: task.taskId,
        workerId: params.workerId,
      });
      throw new Error(
        `Duplicate or out-of-order submission rejected (current state=${task.state})`
      );
    }
    if (task.leaseExpiresAt && Date.now() > task.leaseExpiresAt) {
      const w = task.assignedWorkerId
        ? this.workers.get(task.assignedWorkerId)
        : undefined;
      if (w) w.timeouts += 1;
      this.pushAlert({
        severity: 'LOW',
        category: 'LEASE_EXPIRED',
        message: `Lease expired before submission for ${task.taskId}`,
        taskId: task.taskId,
        workerId: params.workerId,
      });
      throw new Error('Task lease expired before submission');
    }
    if (task.assignedWorkerId && task.assignedWorkerId !== params.workerId) {
      this.pushAlert({
        severity: 'HIGH',
        category: 'UNAUTHORIZED_WORKER',
        message: `Worker ${params.workerId} attempted submission for task leased to ${task.assignedWorkerId}`,
        taskId: task.taskId,
        workerId: params.workerId,
      });
      throw new Error(
        `Unauthorized submission from '${params.workerId}' (leased to '${task.assignedWorkerId}')`
      );
    }

    const worker = this.workers.get(params.workerId);
    if (!worker) throw new Error(`Worker '${params.workerId}' not found`);

    if (params.externalEvidence) {
      const ext = params.externalEvidence;
      task.state = 'COMMITTED';
      task.attackScenario = 'genuine';
      task.submittedAt = new Date().toISOString();
      task.checkpoints = ext.checkpoints;
      task.merkleRoot = ext.merkleRoot;
      task.finalOutputHash = ext.finalOutputHash;
      task.volunteerSignatureHex = ext.volunteerSignatureHex;
      task.volunteerMs = ext.volunteerMs ?? 0;
      task.corruptedCount = 0;
      this.persist();
      return task;
    }

    const serverSecret = params.keyRing.keys.get(task.manifest.keyId);
    if (!serverSecret) throw new Error('Key ID for task not found in keyring');

    const scenario = params.attackScenario ?? 'genuine';
    const corruptRatio = params.corruptRatio ?? 0.2;
    const taskNonce = Buffer.from(task.taskNonceHex, 'hex');
    const taskSeed = deriveTaskSeed(
      serverSecret,
      task.taskId,
      taskNonce,
      task.manifest.keyId
    );

    const execSeed =
      scenario === 'wrong_seed'
        ? deriveTaskSeed(
            serverSecret,
            task.taskId,
            crypto.randomBytes(16),
            task.manifest.keyId
          )
        : taskSeed;

    const start = performance.now();
    const { finalHash, checkpoints } = executeWorkload(task.manifest, execSeed);
    const volunteerMs = +(performance.now() - start).toFixed(3);

    let submittedCheckpoints = [...checkpoints];
    let submittedFinalHex = finalHash.toString('hex');
    let corruptedCount = 0;

    if (scenario === 'partial_corruption') {
      const targetCorrupt = Math.max(
        1,
        Math.floor(task.manifest.numTiles * corruptRatio)
      );
      const step = Math.max(1, Math.floor(task.manifest.numTiles / targetCorrupt));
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
    } else if (scenario === 'completely_fabricated') {
      submittedCheckpoints = submittedCheckpoints.map((cp) => ({
        ...cp,
        outputCommitment: crypto.randomBytes(32).toString('hex'),
      }));
      corruptedCount = task.manifest.numTiles;
      submittedFinalHex = crypto.randomBytes(32).toString('hex');
    } else if (scenario === 'modified_final_hash') {
      submittedFinalHex = crypto.randomBytes(32).toString('hex');
    } else if (scenario === 'missing_evidence') {
      submittedCheckpoints = submittedCheckpoints.slice(
        0,
        Math.max(1, Math.floor(task.manifest.numTiles * 0.75))
      );
    } else if (scenario === 'wrong_seed') {
      corruptedCount = task.manifest.numTiles;
    }

    const tree = new MerkleTree(submittedCheckpoints.map((c) => hashCheckpoint(c)));
    const merkleRootHex = tree.root.toString('hex');

    const payload = Buffer.concat([
      Buffer.from(PROTOCOL_VERSION, 'utf-8'),
      Buffer.from(scenario === 'replay_attack' ? 'stale-task-000' : task.taskId, 'utf-8'),
      tree.root,
      Buffer.from(submittedFinalHex, 'hex'),
    ]);
    let sigHex = signEd25519(worker.privateKeyPem, payload);
    if (scenario === 'bad_signature') {
      const b = Buffer.from(sigHex, 'hex');
      b[0] ^= 0xff;
      sigHex = b.toString('hex');
    }

    task.state = 'COMMITTED';
    task.attackScenario = scenario;
    task.submittedAt = new Date().toISOString();
    task.checkpoints = submittedCheckpoints;
    task.merkleRoot = merkleRootHex;
    task.finalOutputHash = submittedFinalHex;
    task.volunteerSignatureHex = sigHex;
    task.volunteerMs = volunteerMs;
    task.corruptedCount = corruptedCount;
    this.persist();
    return task;
  }

  issueChallenge(taskId: string): DistributedTaskRecord {
    const task = this.tasks.get(taskId);
    if (!task) throw new Error(`Task '${taskId}' not found`);
    if (task.state !== 'COMMITTED') {
      throw new Error(
        `Challenge requires COMMITTED evidence first (current state=${task.state})`
      );
    }
    if (!task.merkleRoot) throw new Error('Missing committed merkleRoot');

    const worker = task.assignedWorkerId
      ? this.workers.get(task.assignedWorkerId)
      : undefined;
    const effectiveK = computeEffectiveSampleSize(
      task.manifest.numTiles,
      task.baseKSample,
      task.policy,
      worker?.reputationScore ?? 1.0
    );

    task.challenge = generateChallenge(task.taskId, effectiveK, task.merkleRoot);
    task.state = 'CHALLENGED';
    this.persist();
    return task;
  }

  verifyTask(params: {
    taskId: string;
    doFullReplay?: boolean;
    keyRing: ServerKeyRing;
  }): DistributedTaskRecord {
    const task = this.tasks.get(params.taskId);
    if (!task) throw new Error(`Task '${params.taskId}' not found`);
    if (task.state !== 'CHALLENGED') {
      throw new Error(
        `Verification requires CHALLENGED state (current state=${task.state})`
      );
    }
    if (
      !task.challenge ||
      !task.checkpoints ||
      !task.merkleRoot ||
      !task.finalOutputHash ||
      !task.volunteerSignatureHex ||
      !task.assignedWorkerId
    ) {
      throw new Error('Task missing evidence artifacts for verification');
    }

    const worker = this.workers.get(task.assignedWorkerId);
    if (!worker) throw new Error('Assigned worker missing');

    const serverSecret = params.keyRing.keys.get(task.manifest.keyId);
    if (!serverSecret) throw new Error('Task keyId not found in keyring');

    const taskNonce = Buffer.from(task.taskNonceHex, 'hex');
    const taskSeed = deriveTaskSeed(
      serverSecret,
      task.taskId,
      taskNonce,
      task.manifest.keyId
    );

    const decision = verifyEvidenceSubmission({
      manifest: task.manifest,
      taskNonce,
      taskSeed,
      seedCommitment: task.seedCommitment,
      volunteerPublicKeyPem: worker.publicKeyPem,
      volunteerSignatureHex: task.volunteerSignatureHex,
      submittedCheckpoints: task.checkpoints,
      merkleRootHex: task.merkleRoot,
      submittedFinalHex: task.finalOutputHash,
      challenge: task.challenge,
      policy: task.policy,
      doFullReplay: Boolean(params.doFullReplay),
      volunteerMs: task.volunteerMs ?? 0,
      corruptedCount: task.corruptedCount,
    });

    task.decision = decision;
    task.state = 'VERIFIED';

    this.updateReputation(
      worker.workerId,
      decision.status,
      task.volunteerMs ?? 0
    );

    if (decision.status === 'FAIL') {
      this.pushAlert({
        severity: 'HIGH',
        category: 'VERIFICATION_FAILURE',
        message: `${worker.workerId} failed verification on ${task.taskId}: ${decision.reasons[0] ?? 'tampered evidence'}`,
        taskId: task.taskId,
        workerId: worker.workerId,
      });
      if (worker.trustTier === 'FLAGGED') {
        this.pushAlert({
          severity: 'HIGH',
          category: 'WORKER_FLAGGED',
          message: `Worker ${worker.workerId} downgraded to FLAGGED tier (reputation ${(worker.reputationScore * 100).toFixed(0)}%)`,
          workerId: worker.workerId,
        });
      }
    }

    saveEvidenceSnapshot(task.taskId, {
      protocolVersion: PROTOCOL_VERSION,
      verifiedAt: decision.verifiedAt,
      taskId: task.taskId,
      manifest: task.manifest,
      seedCommitment: task.seedCommitment,
      merkleRoot: task.merkleRoot,
      finalOutputHash: task.finalOutputHash,
      volunteerSignatureHex: task.volunteerSignatureHex,
      challenge: task.challenge,
      decision,
      checkpointCount: task.checkpoints.length,
    });
    this.persist();

    return task;
  }

  cancelTask(taskId: string, reason = 'Cancelled by operator'): DistributedTaskRecord {
    const task = this.tasks.get(taskId);
    if (!task) throw new Error(`Task '${taskId}' not found`);
    if (task.state === 'VERIFIED') {
      throw new Error('Cannot cancel an already VERIFIED task');
    }
    task.state = 'CANCELLED';
    task.cancelReason = reason;
    this.persist();
    return task;
  }

  retryTask(params: {
    taskId: string;
    workerId?: string;
    keyRing: ServerKeyRing;
    leaseTtlMs?: number;
  }): DistributedTaskRecord {
    const task = this.tasks.get(params.taskId);
    if (!task) throw new Error(`Task '${params.taskId}' not found`);
    if (task.state === 'VERIFIED' && task.decision?.status === 'PASS') {
      throw new Error('Passed tasks do not require retry');
    }

    const nextWorkerId = params.workerId ?? task.assignedWorkerId ?? 'worker-alpha';
    if (!this.workers.has(nextWorkerId)) {
      throw new Error(`Worker '${nextWorkerId}' does not exist`);
    }
    const activeKey = params.keyRing.keys.get(params.keyRing.activeKeyId);
    if (!activeKey) throw new Error('Active server HMAC key missing');

    const freshNonce = crypto.randomBytes(16);
    const freshSeed = deriveTaskSeed(
      activeKey,
      task.taskId,
      freshNonce,
      params.keyRing.activeKeyId
    );

    task.retryCount += 1;
    task.state = 'LEASED';
    task.cancelReason = null;
    task.assignedWorkerId = nextWorkerId;
    task.leaseExpiresAt = Date.now() + (params.leaseTtlMs ?? 300_000);
    task.manifest = {
      ...task.manifest,
      keyId: params.keyRing.activeKeyId,
    };
    task.taskNonceHex = freshNonce.toString('hex');
    task.seedCommitment = computeSeedCommitment(freshSeed);
    task.submittedAt = null;
    task.merkleRoot = null;
    task.finalOutputHash = null;
    task.volunteerSignatureHex = null;
    task.checkpoints = null;
    task.volunteerMs = null;
    task.corruptedCount = 0;
    task.challenge = null;
    task.decision = null;
    this.persist();
    return task;
  }

  getTask(taskId: string): DistributedTaskRecord | null {
    return this.tasks.get(taskId) ?? null;
  }

  listTasks(): Array<Omit<DistributedTaskRecord, 'checkpoints'>> {
    return this.taskOrder
      .map((id) => this.tasks.get(id))
      .filter((t): t is DistributedTaskRecord => Boolean(t))
      .map(({ checkpoints: _cps, ...summary }) => summary);
  }
}
