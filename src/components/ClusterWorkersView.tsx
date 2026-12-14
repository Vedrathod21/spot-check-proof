import React, { useEffect, useState } from 'react';
import {
  Play,
  RefreshCw,
  KeyRound,
  Download,
  UserPlus,
  HeartPulse,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  ShieldAlert,
  RotateCcw,
  Cpu,
  ShieldCheck,
} from 'lucide-react';

interface WorkerInfo {
  workerId: string;
  label: string;
  publicKeyHex: string;
  status: 'ONLINE' | 'DEGRADED' | 'OFFLINE';
  lastHeartbeatAt: number;
  tasksCompleted: number;
  passedTasks: number;
  failedTasks: number;
  inconclusiveTasks: number;
  timeouts: number;
  avgLatencyMs: number;
  reputationScore: number;
  trustTier: 'TRUSTED' | 'PROBATION' | 'FLAGGED';
}

interface DistributedTaskSummary {
  taskId: string;
  state: 'CREATED' | 'LEASED' | 'COMMITTED' | 'CHALLENGED' | 'VERIFIED' | 'CANCELLED';
  createdAt: string;
  assignedWorkerId: string | null;
  policy: 'standard' | 'adaptive' | 'high_assurance';
  baseKSample: number;
  attackScenario: string;
  merkleRoot: string | null;
  corruptedCount: number;
  manifest: {
    workloadType: string;
    numTiles: number;
    keyId: string;
  };
  challenge: {
    k: number;
    commitment: string;
  } | null;
  decision: {
    status: 'PASS' | 'FAIL' | 'INCONCLUSIVE';
    confidenceNote: string;
  } | null;
}

interface HealthInfo {
  protocolVersion: string;
  activeKeyId: string;
  totalKeysInRing: number;
  uptimeSeconds: number;
  workersOnline: number;
  totalWorkers: number;
  totalTasksInCoordinator: number;
  totalLedgerEntries: number;
}

interface SecurityAlert {
  id: string;
  timestamp: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW';
  category: string;
  message: string;
  taskId?: string;
  workerId?: string;
}

interface ParallelBenchmark {
  workloadType: string;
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

export const ClusterWorkersView: React.FC = () => {
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [workers, setWorkers] = useState<WorkerInfo[]>([]);
  const [tasks, setTasks] = useState<DistributedTaskSummary[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [benchmark, setBenchmark] = useState<ParallelBenchmark | null>(null);
  const [benchBusy, setBenchBusy] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Task creation form
  const [selectedWorkerId, setSelectedWorkerId] = useState('worker-alpha');
  const [workloadType, setWorkloadType] = useState('tile_compute');
  const [policy, setPolicy] = useState<'standard' | 'adaptive' | 'high_assurance'>('adaptive');
  const [attackScenario, setAttackScenario] = useState('genuine');
  const [numTiles, setNumTiles] = useState(48);

  // New worker form
  const [newWorkerId, setNewWorkerId] = useState('');
  const [newWorkerLabel, setNewWorkerLabel] = useState('');

  const loadCluster = async () => {
    try {
      const [hRes, wRes, tRes, aRes] = await Promise.all([
        fetch('/api/v1/health'),
        fetch('/api/v1/workers'),
        fetch('/api/v1/tasks'),
        fetch('/api/v1/security/alerts'),
      ]);
      const [hData, wData, tData, aData] = await Promise.all([
        hRes.json(),
        wRes.json(),
        tRes.json(),
        aRes.json(),
      ]);
      if (hData.success) setHealth(hData);
      if (wData.success) setWorkers(wData.workers);
      if (tData.success) setTasks(tData.tasks);
      if (aData.success) setAlerts(aData.alerts);
    } catch (e: any) {
      setErrorMsg(e.message || 'Failed to load cluster telemetry');
    }
  };

  useEffect(() => {
    loadCluster();
  }, []);

  const rotateKey = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/v1/keys/rotate', { method: 'POST' });
      const data = await res.json();
      if (!data.success) throw new Error(data.error);
      await loadCluster();
    } catch (e: any) {
      setErrorMsg(e.message);
    } finally {
      setBusy(false);
    }
  };

  const registerWorker = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newWorkerId.trim()) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/v1/workers/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          workerId: newWorkerId.trim(),
          label: newWorkerLabel.trim() || newWorkerId.trim(),
        }),
      });
      const data = await res.json();
      if (!data.success) throw new Error(data.error);
      setNewWorkerId('');
      setNewWorkerLabel('');
      await loadCluster();
    } catch (e: any) {
      setErrorMsg(e.message);
    } finally {
      setBusy(false);
    }
  };

  const sendHeartbeat = async (workerId: string) => {
    try {
      await fetch(`/api/v1/workers/${encodeURIComponent(workerId)}/heartbeat`, {
        method: 'POST',
      });
      await loadCluster();
    } catch (e: any) {
      setErrorMsg(e.message);
    }
  };

  // Executes full stateful 4-call commit-reveal distributed lifecycle
  const dispatchLifecycleTask = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      const createRes = await fetch('/api/v1/tasks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          workloadType,
          policy,
          numTiles,
          workPerTile: 160,
          kSample: 6,
          workerId: selectedWorkerId,
        }),
      });
      const createData = await createRes.json();
      if (!createData.success) throw new Error(createData.error);
      const taskId = createData.task.taskId;

      const submitRes = await fetch(`/api/v1/tasks/${encodeURIComponent(taskId)}/submit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          workerId: selectedWorkerId,
          attackScenario,
          corruptRatio: 0.25,
        }),
      });
      const submitData = await submitRes.json();
      if (!submitData.success) throw new Error(submitData.error);

      const challengeRes = await fetch(
        `/api/v1/tasks/${encodeURIComponent(taskId)}/challenge`,
        { method: 'POST' }
      );
      const challengeData = await challengeRes.json();
      if (!challengeData.success) throw new Error(challengeData.error);

      const verifyRes = await fetch(`/api/v1/tasks/${encodeURIComponent(taskId)}/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ doFullReplay: policy === 'high_assurance' }),
      });
      const verifyData = await verifyRes.json();
      if (!verifyData.success) throw new Error(verifyData.error);

      await loadCluster();
    } catch (e: any) {
      setErrorMsg(e.message);
    } finally {
      setBusy(false);
    }
  };

  const dispatchSignedParallel = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/v1/tasks/signed-parallel-dispatch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          workloadType,
          policy,
          numTiles,
          workPerTile: 240,
          kSample: 6,
          workerId: selectedWorkerId,
          threads: 2,
        }),
      });
      const data = await res.json();
      if (!data.success) throw new Error(data.error);
      await loadCluster();
    } catch (e: any) {
      setErrorMsg(e.message);
    } finally {
      setBusy(false);
    }
  };

  const runSandboxBenchmark = async () => {
    setBenchBusy(true);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/v1/benchmark', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          workloadType,
          numTiles: Math.max(32, numTiles),
          workPerTile: 450,
          threads: 2,
        }),
      });
      const data = await res.json();
      if (!data.success) throw new Error(data.error);
      setBenchmark(data.benchmark);
    } catch (e: any) {
      setErrorMsg(e.message);
    } finally {
      setBenchBusy(false);
    }
  };

  const retryTaskAndVerify = async (taskId: string) => {
    setBusy(true);
    setErrorMsg(null);
    try {
      const retryRes = await fetch(`/api/v1/tasks/${encodeURIComponent(taskId)}/retry`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ workerId: 'worker-alpha' }),
      });
      const retryData = await retryRes.json();
      if (!retryData.success) throw new Error(retryData.error);

      const submitRes = await fetch(`/api/v1/tasks/${encodeURIComponent(taskId)}/submit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ workerId: 'worker-alpha', attackScenario: 'genuine' }),
      });
      const submitData = await submitRes.json();
      if (!submitData.success) throw new Error(submitData.error);

      const challengeRes = await fetch(
        `/api/v1/tasks/${encodeURIComponent(taskId)}/challenge`,
        { method: 'POST' }
      );
      const challengeData = await challengeRes.json();
      if (!challengeData.success) throw new Error(challengeData.error);

      const verifyRes = await fetch(`/api/v1/tasks/${encodeURIComponent(taskId)}/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ doFullReplay: false }),
      });
      const verifyData = await verifyRes.json();
      if (!verifyData.success) throw new Error(verifyData.error);

      await loadCluster();
    } catch (e: any) {
      setErrorMsg(e.message);
    } finally {
      setBusy(false);
    }
  };

  const exportEvidence = async (taskId: string) => {
    try {
      const res = await fetch(`/api/v1/tasks/${encodeURIComponent(taskId)}/evidence`);
      const data = await res.json();
      if (!data.success) return;
      const blob = new Blob([JSON.stringify(data.evidencePackage, null, 2)], {
        type: 'application/json',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${taskId}-evidence.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      console.error(e);
    }
  };

  const exportFullLedger = async () => {
    try {
      const res = await fetch('/api/v1/ledger/export');
      const data = await res.json();
      if (!data.success) return;
      const blob = new Blob([JSON.stringify(data, null, 2)], {
        type: 'application/json',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'spot-check-proof-audit-ledger.json';
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      console.error(e);
    }
  };

  const tierClass = (tier: WorkerInfo['trustTier']) => {
    if (tier === 'TRUSTED') return 'text-emerald-400';
    if (tier === 'PROBATION') return 'text-amber-400';
    return 'text-rose-400';
  };

  return (
    <div className="space-y-6">
      {/* Header & Health Telemetry */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-slate-800/80">
        <div>
          <h1 className="font-display text-2xl font-bold text-slate-100">
            Distributed Cluster & Worker Reputation
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Stateful commit-reveal task leasing, adaptive sample scaling by worker trust, and HMAC key rotation over /api/v1.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          {health && (
            <span className="text-xs font-mono text-slate-400">
              {health.protocolVersion} · Key {health.activeKeyId} ({health.totalKeysInRing} active)
            </span>
          )}
          <button
            onClick={exportFullLedger}
            disabled={busy}
            className="px-3 py-2 text-xs font-medium bg-[#0F141E] hover:bg-slate-800 border border-slate-700 text-slate-200 rounded-md transition-colors flex items-center gap-1.5 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            Export Ledger
          </button>
          <button
            onClick={rotateKey}
            disabled={busy}
            className="px-3.5 py-2 text-xs font-medium bg-[#0F141E] hover:bg-slate-800 border border-slate-700 text-slate-200 rounded-md transition-colors flex items-center gap-1.5 cursor-pointer"
          >
            <KeyRound className="w-3.5 h-3.5 text-cyan-400" />
            Rotate HMAC Key
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="bg-rose-500/10 border border-rose-500/40 rounded-md px-4 py-2.5 text-xs font-mono text-rose-300">
          Error: {errorMsg}
        </div>
      )}

      {/* Cluster KPI Row */}
      {health && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <div className="bg-[#0F141E] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Workers Online</div>
            <div className="text-xl font-mono font-bold text-emerald-400 mt-1">
              {health.workersOnline} / {health.totalWorkers}
            </div>
          </div>
          <div className="bg-[#0F141E] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Distributed Tasks</div>
            <div className="text-xl font-mono font-bold text-slate-100 mt-1">
              {health.totalTasksInCoordinator}
            </div>
          </div>
          <div className="bg-[#0F141E] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Signed Ledger Records</div>
            <div className="text-xl font-mono font-bold text-cyan-400 mt-1">
              {health.totalLedgerEntries}
            </div>
          </div>
          <div className="bg-[#0F141E] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Coordinator Uptime</div>
            <div className="text-xl font-mono font-bold text-slate-100 mt-1">
              {health.uptimeSeconds}s
            </div>
          </div>
        </div>
      )}

      {/* Dispatch Distributed Task + Register Worker */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-8 bg-[#0F141E] border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">
              Dispatch Stateful Task Lifecycle (Create → Submit → Challenge → Verify)
            </h2>
            <span className="text-xs font-mono text-slate-400">POST /api/v1/tasks</span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Target Worker</label>
              <select
                value={selectedWorkerId}
                onChange={(e) => setSelectedWorkerId(e.target.value)}
                className="w-full bg-[#07090E] border border-slate-800 rounded px-2.5 py-2 text-xs text-slate-100"
              >
                {workers.map((w) => (
                  <option key={w.workerId} value={w.workerId}>
                    {w.workerId} ({Math.round(w.reputationScore * 100)}%)
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Workload</label>
              <select
                value={workloadType}
                onChange={(e) => setWorkloadType(e.target.value)}
                className="w-full bg-[#07090E] border border-slate-800 rounded px-2.5 py-2 text-xs text-slate-100"
              >
                <option value="tile_compute">tile_compute</option>
                <option value="raytrace_tile">raytrace_tile</option>
                <option value="scientific_matrix">scientific_matrix</option>
                <option value="data_pipeline">data_pipeline</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Verification Policy</label>
              <select
                value={policy}
                onChange={(e) =>
                  setPolicy(e.target.value as 'standard' | 'adaptive' | 'high_assurance')
                }
                className="w-full bg-[#07090E] border border-slate-800 rounded px-2.5 py-2 text-xs text-slate-100"
              >
                <option value="adaptive">Adaptive (scales k by trust)</option>
                <option value="standard">Standard Spot-Check</option>
                <option value="high_assurance">High Assurance (Full Replay)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Worker Behavior</label>
              <select
                value={attackScenario}
                onChange={(e) => setAttackScenario(e.target.value)}
                className="w-full bg-[#07090E] border border-slate-800 rounded px-2.5 py-2 text-xs text-slate-100"
              >
                <option value="genuine">Genuine Execution</option>
                <option value="partial_corruption">Partial Corruption (25%)</option>
                <option value="completely_fabricated">Completely Fabricated</option>
                <option value="bad_signature">Forged Signature</option>
                <option value="missing_evidence">Missing Evidence</option>
              </select>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
            <div className="flex items-center gap-3 text-xs">
              <span className="text-slate-400">Tiles:</span>
              <input
                type="range"
                min={16}
                max={128}
                step={16}
                value={numTiles}
                onChange={(e) => setNumTiles(Number(e.target.value))}
                className="w-32 accent-cyan-400 cursor-pointer"
              />
              <span className="font-mono text-cyan-400">{numTiles}</span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={dispatchSignedParallel}
                disabled={busy}
                className="px-3.5 py-2 bg-[#07090E] hover:bg-slate-800 border border-slate-700 text-cyan-300 font-medium text-xs rounded-md transition-colors flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
                Signed Parallel Dispatch
              </button>
              <button
                onClick={dispatchLifecycleTask}
                disabled={busy}
                className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs rounded-md transition-colors flex items-center gap-2 cursor-pointer disabled:opacity-50"
              >
                {busy ? (
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Play className="w-3.5 h-3.5 fill-current" />
                )}
                Dispatch &amp; Verify Task
              </button>
            </div>
          </div>
        </div>

        {/* Register Worker */}
        <form
          onSubmit={registerWorker}
          className="lg:col-span-4 bg-[#0F141E] border border-slate-800 rounded-lg p-5 space-y-3"
        >
          <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <UserPlus className="w-4 h-4 text-cyan-400" />
            Register Volunteer Node
          </h2>
          <input
            type="text"
            placeholder="Worker ID (e.g. worker-delta)"
            value={newWorkerId}
            onChange={(e) => setNewWorkerId(e.target.value)}
            className="w-full bg-[#07090E] border border-slate-800 rounded px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
          />
          <input
            type="text"
            placeholder="Node Label (e.g. Ryzen 9 CPU)"
            value={newWorkerLabel}
            onChange={(e) => setNewWorkerLabel(e.target.value)}
            className="w-full bg-[#07090E] border border-slate-800 rounded px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
          />
          <button
            type="submit"
            disabled={busy || !newWorkerId.trim()}
            className="w-full py-2 bg-slate-800 hover:bg-slate-700 text-slate-100 font-medium text-xs rounded-md transition-colors cursor-pointer disabled:opacity-40"
          >
            Generate Ed25519 Identity & Join
          </button>
        </form>
      </div>

      {/* Worker Reputation Table */}
      <div className="bg-[#0F141E] border border-slate-800 rounded-lg p-5 overflow-x-auto">
        <h3 className="text-sm font-semibold text-slate-100 mb-3">
          Worker Registry & Reputation Engine
        </h3>
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400">
              <th className="py-2 pr-4">Worker ID</th>
              <th className="py-2 pr-4">Node Label</th>
              <th className="py-2 pr-4">Trust Tier</th>
              <th className="py-2 pr-4 text-right">Reputation</th>
              <th className="py-2 pr-4 text-right">PASS / FAIL / INC</th>
              <th className="py-2 pr-4 text-right">Avg Latency</th>
              <th className="py-2 text-right">Heartbeat</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70 font-mono">
            {workers.map((w) => (
              <tr key={w.workerId} className="hover:bg-slate-800/30">
                <td className="py-2.5 pr-4 text-slate-100 font-semibold">{w.workerId}</td>
                <td className="py-2.5 pr-4 font-sans text-slate-300">{w.label}</td>
                <td className={`py-2.5 pr-4 font-semibold ${tierClass(w.trustTier)}`}>
                  {w.trustTier}
                </td>
                <td className="py-2.5 pr-4 text-right text-cyan-400">
                  {(w.reputationScore * 100).toFixed(1)}%
                </td>
                <td className="py-2.5 pr-4 text-right">
                  <span className="text-emerald-400">{w.passedTasks}</span> /{' '}
                  <span className="text-rose-400">{w.failedTasks}</span> /{' '}
                  <span className="text-amber-400">{w.inconclusiveTasks}</span>
                </td>
                <td className="py-2.5 pr-4 text-right text-slate-300">
                  {w.avgLatencyMs.toFixed(2)} ms
                </td>
                <td className="py-2.5 text-right">
                  <button
                    onClick={() => sendHeartbeat(w.workerId)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 bg-[#07090E] border border-slate-800 hover:border-cyan-500/50 rounded text-slate-300 cursor-pointer"
                  >
                    <HeartPulse className="w-3 h-3 text-emerald-400" /> Ping
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Distributed Task History */}
      <div className="bg-[#0F141E] border border-slate-800 rounded-lg p-5 overflow-x-auto">
        <h3 className="text-sm font-semibold text-slate-100 mb-3">
          Distributed Task Lifecycle History
        </h3>
        {tasks.length === 0 ? (
          <p className="text-xs text-slate-400 py-4">
            No distributed tasks dispatched yet. Click &ldquo;Dispatch &amp; Verify Task&rdquo; above to execute a stateful commit-reveal lifecycle.
          </p>
        ) : (
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-4">Task ID</th>
                <th className="py-2 pr-4">Worker</th>
                <th className="py-2 pr-4">Policy</th>
                <th className="py-2 pr-4">Sampled k</th>
                <th className="py-2 pr-4">Key ID</th>
                <th className="py-2 pr-4">Verdict</th>
                <th className="py-2 text-right">Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono">
              {tasks.map((t) => (
                <tr key={t.taskId} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-4 text-slate-100">{t.taskId}</td>
                  <td className="py-2.5 pr-4 text-slate-300">{t.assignedWorkerId}</td>
                  <td className="py-2.5 pr-4 text-slate-300">{t.policy}</td>
                  <td className="py-2.5 pr-4 text-cyan-400">
                    {t.challenge?.k ?? t.baseKSample} / {t.manifest.numTiles}
                  </td>
                  <td className="py-2.5 pr-4 text-slate-400">{t.manifest.keyId}</td>
                  <td className="py-2.5 pr-4">
                    {t.decision ? (
                      <span
                        className={`inline-flex items-center gap-1.5 font-semibold ${
                          t.decision.status === 'PASS'
                            ? 'text-emerald-400'
                            : t.decision.status === 'INCONCLUSIVE'
                              ? 'text-amber-400'
                              : 'text-rose-400'
                        }`}
                      >
                        {t.decision.status === 'PASS' && (
                          <CheckCircle2 className="w-3.5 h-3.5" />
                        )}
                        {t.decision.status === 'INCONCLUSIVE' && (
                          <AlertTriangle className="w-3.5 h-3.5" />
                        )}
                        {t.decision.status === 'FAIL' && (
                          <XCircle className="w-3.5 h-3.5" />
                        )}
                        {t.decision.status}
                      </span>
                    ) : (
                      <span className="text-slate-400">{t.state}</span>
                    )}
                  </td>
                  <td className="py-2.5 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      {t.decision && t.decision.status !== 'PASS' && (
                        <button
                          onClick={() => retryTaskAndVerify(t.taskId)}
                          disabled={busy}
                          className="inline-flex items-center gap-1 px-2.5 py-1 bg-[#07090E] border border-slate-800 hover:border-amber-500/50 rounded text-amber-300 cursor-pointer"
                        >
                          <RotateCcw className="w-3 h-3" /> Retry
                        </button>
                      )}
                      <button
                        onClick={() => exportEvidence(t.taskId)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 bg-[#07090E] border border-slate-800 hover:border-cyan-500/50 rounded text-slate-300 cursor-pointer"
                      >
                        <Download className="w-3 h-3 text-cyan-400" /> JSON
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Sandboxed Parallel Execution Benchmark */}
      <div className="bg-[#0F141E] border border-slate-800 rounded-lg p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Cpu className="w-4 h-4 text-cyan-400" />
              Sandboxed Worker-Threads Benchmark &amp; Bitwise Parity
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Compares single-thread execution against V8 heap-limited (64 MB) parallel worker_threads execution.
            </p>
          </div>
          <button
            onClick={runSandboxBenchmark}
            disabled={benchBusy}
            className="px-3.5 py-2 text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-100 rounded-md transition-colors flex items-center gap-1.5 shrink-0 cursor-pointer disabled:opacity-50"
          >
            {benchBusy ? (
              <RefreshCw className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Play className="w-3.5 h-3.5 fill-current" />
            )}
            Run Parallel Benchmark
          </button>
        </div>

        {benchmark ? (
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 font-mono text-xs pt-2 border-t border-slate-800">
            <div>
              <div className="text-slate-400 font-sans">Sequential Time</div>
              <div className="text-base font-bold text-slate-100 mt-0.5">
                {benchmark.sequentialMs.toFixed(2)} ms
              </div>
            </div>
            <div>
              <div className="text-slate-400 font-sans">
                Parallel ({benchmark.threadsUsed} threads, {benchmark.maxHeapMbPerWorker} MB cap)
              </div>
              <div className="text-base font-bold text-cyan-400 mt-0.5">
                {benchmark.parallelMs.toFixed(2)} ms
              </div>
            </div>
            <div>
              <div className="text-slate-400 font-sans">Bitwise Output Parity</div>
              <div
                className={`text-base font-bold mt-0.5 ${
                  benchmark.bitwiseParityVerified ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                {benchmark.bitwiseParityVerified ? 'EXACT MATCH' : 'MISMATCH'}
              </div>
            </div>
            <div>
              <div className="text-slate-400 font-sans">Final Aggregate Digest</div>
              <div className="text-slate-300 truncate mt-1">
                {benchmark.parallelFinalHash}
              </div>
            </div>
          </div>
        ) : (
          <p className="text-xs text-slate-400">
            Click &ldquo;Run Parallel Benchmark&rdquo; to execute real worker_threads timing and deterministic hash parity verification.
          </p>
        )}
      </div>

      {/* Live Security Alerts */}
      <div className="bg-[#0F141E] border border-slate-800 rounded-lg p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
            Security &amp; Verification Alerts
          </h3>
          <span className="text-xs font-mono text-slate-400">
            GET /api/v1/security/alerts · {alerts.length} recorded
          </span>
        </div>
        {alerts.length === 0 ? (
          <p className="text-xs text-slate-400">
            No security alerts triggered yet. Adversarial failures, duplicate submissions, unauthorized workers, or trust-tier downgrades appear here in real time.
          </p>
        ) : (
          <div className="divide-y divide-slate-800/70 text-xs font-mono">
            {alerts.slice(0, 10).map((a) => (
              <div
                key={a.id}
                className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
              >
                <div>
                  <span
                    className={
                      a.severity === 'HIGH'
                        ? 'text-rose-400 font-semibold'
                        : a.severity === 'MEDIUM'
                          ? 'text-amber-400 font-semibold'
                          : 'text-slate-300'
                    }
                  >
                    [{a.severity}] {a.category}
                  </span>{' '}
                  <span className="font-sans text-slate-300">{a.message}</span>
                </div>
                <span className="text-slate-500 shrink-0">{a.timestamp}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
