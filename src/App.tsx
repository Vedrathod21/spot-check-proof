import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Play,
  RefreshCw,
  Search,
  Shield,
  FlaskConical,
  FileCode2,
  BookOpen,
} from 'lucide-react';
import { DetectionCurveChart } from './components/DetectionCurveChart';
import { ClusterWorkersView } from './components/ClusterWorkersView';
import { CloudDynastyEmblem } from './components/CloudDynastyEmblem';

type ActiveTab = 'workbench' | 'cluster' | 'experiment' | 'ledger' | 'tests';

type WorkloadType =
  | 'tile_compute'
  | 'raytrace_tile'
  | 'scientific_matrix'
  | 'data_pipeline';

type ReproducibilityProfile = 'bitwise_deterministic' | 'numerically_tolerant';

type VerificationPolicy = 'standard' | 'adaptive' | 'high_assurance';

type AttackScenario =
  | 'genuine'
  | 'partial_corruption'
  | 'completely_fabricated'
  | 'modified_final_hash'
  | 'bad_signature'
  | 'wrong_seed'
  | 'missing_evidence'
  | 'replay_attack';

interface MerkleProof {
  leafIndex: number;
  leafHash: string;
  siblings: string[];
  root: string;
  verified: boolean;
}

interface Checkpoint {
  taskId: string;
  checkpointId: number;
  workloadVersion: string;
  tileIndex: number;
  inputCommitment: string;
  outputCommitment: string;
  stateCommitment: string;
}

interface ProtocolMessage {
  stage: number;
  type: string;
  actor: string;
  summary: string;
  digest: string;
  timestampMs: number;
}

interface AuditorVerdict {
  auditorId: string;
  status: 'PASS' | 'FAIL';
  checkedIndices: number[];
  mismatchedIndices: number[];
}

interface SimulationResponse {
  success: boolean;
  manifest: {
    protocolVersion: string;
    taskId: string;
    workloadType: WorkloadType;
    workloadVersion: string;
    numTiles: number;
    workPerTile: number;
    profile: ReproducibilityProfile;
    keyId: string;
  };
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
  challenge: {
    taskId: string;
    challengeSecret: string;
    commitment: string;
    merkleRootBound: string;
    k: number;
    issuedAt: number;
    expiresAt: number;
  };
  decision: {
    taskId: string;
    protocolVersion: string;
    policy: VerificationPolicy;
    status: 'PASS' | 'FAIL' | 'INCONCLUSIVE';
    staticOk: boolean;
    signatureOk: boolean;
    merkleRootOk: boolean;
    challengeFreshOk: boolean;
    spotCheck?: {
      selectedIndices: number[];
      matchedIndices: number[];
      mismatchedIndices: number[];
      merkleProofsVerified: number;
      merkleProofsFailed: number;
      sampleProofs: MerkleProof[];
      allMatched: boolean;
      details: string;
    };
    auditorConsensus?: AuditorVerdict[];
    fullReplayOk: boolean | null;
    reasons: string[];
    confidenceNote: string;
    metrics: {
      volunteerMs: number;
      staticValidationMs: number;
      spotCheckMs: number;
      fullReplayMs: number | null;
      overheadRatio: number;
      theoreticalDetectionWithReplacement: number;
      theoreticalDetectionWithoutReplacement: number;
    };
  };
  protocolTrace: ProtocolMessage[];
  checkpoints: Checkpoint[];
}

interface LedgerEntry {
  seq: number;
  timestamp: string;
  taskId: string;
  workloadType: WorkloadType;
  attackScenario: AttackScenario;
  policy?: VerificationPolicy;
  status: 'PASS' | 'FAIL' | 'INCONCLUSIVE';
  numTiles: number;
  kSample: number;
  corruptedCount: number;
  merkleRoot: string;
  prevEntryHash: string;
  entryHash: string;
  auditorSignature: string;
}

interface AuditFinding {
  id: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  status: string;
  title: string;
  detail: string;
}

interface LiveTestCase {
  name: string;
  category: string;
  status: 'PASS' | 'FAIL';
  durationMs: number;
  description: string;
}

interface ExperimentData {
  trials: Array<{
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
  }>;
  detectionCurve: Array<{
    k: number;
    theoF10: number;
    theoF20: number;
    theoF50: number;
  }>;
  summary: {
    falseAcceptanceRate: number;
    falseRejectionRate: number;
    avgOverheadReductionPct: number;
  };
}

interface BlueprintData {
  modules: Array<{
    id: string;
    name: string;
    package: string;
    responsibility: string;
  }>;
  departments: Array<{
    code: string;
    name: string;
    head: string;
    focus: string;
  }>;
  threats: Array<{
    threat: string;
    attack: string;
    defence: string;
  }>;
}

const WORKLOAD_LABELS: Record<WorkloadType, string> = {
  tile_compute: 'Algorithmic Tile Compute (Integer Mixing)',
  raytrace_tile: 'CPU Ray-Traced Tile Shading (Category A)',
  scientific_matrix: 'Scientific Matrix Dot-Norm (Category B)',
  data_pipeline: 'Deterministic Sort & Filter Batch (Category C)',
};

const ATTACK_LABELS: Record<AttackScenario, string> = {
  genuine: 'Genuine Honest Execution',
  partial_corruption: 'Partial Checkpoint Fabrication',
  completely_fabricated: 'Completely Fabricated Random Output',
  modified_final_hash: 'Modified Final Aggregate Hash Only',
  bad_signature: 'Forged / Corrupted Ed25519 Signature',
  wrong_seed: 'Seed Manipulation (Wrong Nonce)',
  missing_evidence: 'Incomplete / Missing Checkpoints',
  replay_attack: 'Old Task Replay Attack',
};

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('workbench');
  const [scrollProgress, setScrollProgress] = useState(0);

  // Audit Workbench parameters
  const [taskId, setTaskId] = useState('scp-task-001');
  const [workloadType, setWorkloadType] = useState<WorkloadType>('tile_compute');
  const [profile, setProfile] = useState<ReproducibilityProfile>('bitwise_deterministic');
  const [policy, setPolicy] = useState<VerificationPolicy>('standard');
  const [numTiles, setNumTiles] = useState(64);
  const [workPerTile, setWorkPerTile] = useState(250);
  const [kSample, setKSample] = useState(8);
  const [attackScenario, setAttackScenario] = useState<AttackScenario>('genuine');
  const [corruptRatio, setCorruptRatio] = useState(0.2);
  const [doFullReplay, setDoFullReplay] = useState(false);

  const [simLoading, setSimLoading] = useState(false);
  const [simError, setSimError] = useState<string | null>(null);
  const [simResult, setSimResult] = useState<SimulationResponse | null>(null);
  const [selectedProofIdx, setSelectedProofIdx] = useState<number>(0);

  // Experiment 001 state
  const [expTiles, setExpTiles] = useState(64);
  const [expKSample, setExpKSample] = useState(8);
  const [expTrials, setExpTrials] = useState(12);
  const [expCorrupt, setExpCorrupt] = useState(0.2);
  const [expLoading, setExpLoading] = useState(false);
  const [expData, setExpData] = useState<ExperimentData | null>(null);

  // Ledger state
  const [ledgerEntries, setLedgerEntries] = useState<LedgerEntry[]>([]);
  const [ledgerChainValid, setLedgerChainValid] = useState(true);
  const [auditorPubKey, setAuditorPubKey] = useState('');
  const [ledgerFilter, setLedgerFilter] = useState<'ALL' | 'PASS' | 'FAIL' | 'INCONCLUSIVE'>('ALL');
  const [ledgerSearch, setLedgerSearch] = useState('');

  // Tests & Audit state
  const [testsLoading, setTestsLoading] = useState(false);
  const [tests, setTests] = useState<LiveTestCase[]>([]);
  const [auditFindings, setAuditFindings] = useState<AuditFinding[]>([]);

  // Blueprint state
  const [blueprint, setBlueprint] = useState<BlueprintData | null>(null);

  const fetchLedger = async () => {
    try {
      const res = await fetch('/api/ledger');
      const data = await res.json();
      if (data.success) {
        setLedgerEntries(data.entries);
        setLedgerChainValid(data.chainValid);
        setAuditorPubKey(data.auditorPublicKeyHex);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const runSimulation = async () => {
    setSimLoading(true);
    setSimError(null);
    try {
      const res = await fetch('/api/run-simulation', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          taskId,
          workloadType,
          profile,
          policy,
          numTiles,
          workPerTile,
          kSample: Math.min(kSample, numTiles),
          attackScenario,
          corruptRatio,
          doFullReplay,
        }),
      });
      const contentType = res.headers.get('content-type') || '';
      if (!contentType.includes('application/json')) {
        throw new Error(
          `Simulation API returned HTTP ${res.status} without JSON payload. Ensure the /api backend function is deployed.`
        );
      }
      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.error || `Simulation failed with HTTP ${res.status}`);
      }
      setSimResult(data);
      setSelectedProofIdx(0);
      await fetchLedger();
    } catch (e: any) {
      console.error(e);
      setSimError(e?.message || 'Unable to execute verification pipeline');
    } finally {
      setSimLoading(false);
    }
  };

  const runExperiment = async () => {
    setExpLoading(true);
    try {
      const res = await fetch('/api/experiment-001', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          numTiles: expTiles,
          workPerTile: 120,
          kSample: Math.min(expKSample, expTiles),
          trialsPerScenario: expTrials,
          partialCorruptFraction: expCorrupt,
        }),
      });
      const data = await res.json();
      if (data.success) {
        setExpData(data);
      }
    } catch (e) {
      console.error(e);
    } finally {
      setExpLoading(false);
    }
  };

  const runTests = async () => {
    setTestsLoading(true);
    try {
      const res = await fetch('/api/run-tests', { method: 'POST' });
      const data = await res.json();
      if (data.success) {
        setTests(data.tests);
      }
    } catch (e) {
      console.error(e);
    } finally {
      setTestsLoading(false);
    }
  };

  const loadBlueprint = async () => {
    try {
      const res = await fetch('/api/blueprint');
      const data = await res.json();
      if (data.success) {
        setBlueprint(data);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const loadAuditReport = async () => {
    try {
      const res = await fetch('/api/v1/audit-report');
      const data = await res.json();
      if (data.success) {
        setAuditFindings(data.findings);
      }
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    runSimulation();
    loadBlueprint();
    loadAuditReport();
  }, []);

  useEffect(() => {
    const onScroll = () => {
      const doc = document.documentElement;
      const total = doc.scrollHeight - doc.clientHeight;
      setScrollProgress(total > 0 ? Math.min(100, Math.max(0, (window.scrollY / total) * 100)) : 0);
    };
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  useEffect(() => {
    if (activeTab === 'experiment' && !expData) runExperiment();
    if (activeTab === 'ledger') fetchLedger();
    if (activeTab === 'tests' && tests.length === 0) runTests();
  }, [activeTab]);

  const filteredLedger = ledgerEntries.filter((entry) => {
    const matchesStatus = ledgerFilter === 'ALL' || entry.status === ledgerFilter;
    const matchesQuery =
      !ledgerSearch.trim() ||
      entry.taskId.toLowerCase().includes(ledgerSearch.toLowerCase()) ||
      entry.workloadType.toLowerCase().includes(ledgerSearch.toLowerCase()) ||
      entry.attackScenario.toLowerCase().includes(ledgerSearch.toLowerCase());
    return matchesStatus && matchesQuery;
  });

  const activeProof =
    simResult?.decision.spotCheck?.sampleProofs[selectedProofIdx] ?? null;

  const statusMeta = (status: 'PASS' | 'FAIL' | 'INCONCLUSIVE') => {
    if (status === 'PASS') {
      return {
        text: 'text-emerald-400',
        border: 'border-emerald-500/40',
        bg: 'bg-emerald-500/10',
        icon: <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />,
      };
    }
    if (status === 'INCONCLUSIVE') {
      return {
        text: 'text-amber-400',
        border: 'border-amber-500/40',
        bg: 'bg-amber-500/10',
        icon: <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0" />,
      };
    }
    return {
      text: 'text-rose-400',
      border: 'border-rose-500/40',
      bg: 'bg-rose-500/10',
      icon: <XCircle className="w-5 h-5 text-rose-400 shrink-0" />,
    };
  };

  return (
    <div className="min-h-screen bg-[#030509] text-[#F4F3EF] flex flex-col">
      {/* Top Navigation Bar — Transparent Midnight Glass & 3-Zone Contract */}
      <header className="relative border-b border-[#252F3D] bg-[#080F1D]/85 backdrop-blur-md sticky top-0 z-40">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-6">
          {/* Zone 1: Cloud Dynasty Emblem + Wordmark */}
          <button
            onClick={() => setActiveTab('workbench')}
            className="flex items-center gap-3 text-left whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C8A96B] rounded-md pr-2"
          >
            <CloudDynastyEmblem className="w-7 h-7 shrink-0" />
            <div className="flex flex-col leading-none">
              <span className="font-cd-heading text-lg sm:text-xl font-semibold tracking-[0.06em] text-[#F4F3EF] uppercase">
                Spot-Check Proof
              </span>
              <span className="font-mono text-[9px] tracking-[0.24em] text-[#C8A96B] uppercase mt-0.5">
                Cloud Dynasty
              </span>
            </div>
          </button>

          {/* Zone 2: Navigation Links */}
          <nav
            aria-label="Primary"
            className="hidden md:flex items-center gap-7 text-xs font-cd-nav uppercase tracking-[0.12em]"
          >
            {(
              [
                ['workbench', 'Workbench'],
                ['cluster', 'Cluster'],
                ['experiment', 'Experiment 001'],
                ['ledger', 'Audit Ledger'],
                ['tests', 'Tests & Audit'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                onClick={() => setActiveTab(id)}
                className={`py-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer border-b ${
                  activeTab === id
                    ? 'text-[#C8A96B] border-[#C8A96B]'
                    : 'text-[#929CAB] border-transparent hover:text-[#F4F3EF]'
                }`}
              >
                {label}
              </button>
            ))}
          </nav>

          {/* Zone 3: Single Primary Action */}
          <div className="flex items-center gap-3 shrink-0">
            <button
              onClick={() => {
                if (activeTab !== 'workbench') setActiveTab('workbench');
                runSimulation();
              }}
              disabled={simLoading}
              className="cd-btn-metallic px-4 py-2 text-xs font-cd-nav font-medium tracking-[0.08em] uppercase rounded-[10px] whitespace-nowrap shrink-0 flex items-center gap-2 cursor-pointer disabled:opacity-50"
            >
              {simLoading ? (
                <RefreshCw className="w-3.5 h-3.5 animate-spin text-[#C8A96B]" />
              ) : (
                <Play className="w-3.5 h-3.5 text-[#C8A96B] fill-current" />
              )}
              Run Audit
            </button>
          </div>
        </div>

        {/* Mobile Nav Strip */}
        <div className="md:hidden border-t border-[#252F3D]/80 px-4 py-2 flex items-center gap-5 overflow-x-auto text-[11px] font-cd-nav uppercase tracking-[0.1em]">
          {(
            [
              ['workbench', 'Workbench'],
              ['cluster', 'Cluster'],
              ['experiment', 'Exp 001'],
              ['ledger', 'Ledger'],
              ['tests', 'Tests & Audit'],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              onClick={() => setActiveTab(id)}
              className={`py-1 whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === id ? 'text-[#C8A96B] font-medium' : 'text-[#929CAB]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {/* Celestial Scroll Progress Indicator */}
        <div
          aria-hidden="true"
          className="absolute bottom-0 left-0 h-[1.5px] transition-[width] duration-150 ease-out"
          style={{
            width: `${scrollProgress}%`,
            background: 'linear-gradient(90deg, #C8A96B 0%, #315D91 65%, #6550A0 100%)',
          }}
        />
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-[1440px] w-full mx-auto px-4 sm:px-6 py-8">
        {activeTab === 'workbench' && (
          <div className="space-y-6 cd-reveal">
            {/* Editorial Header */}
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-5 border-b border-[#252F3D]">
              <div>
                <div className="text-[11px] font-mono uppercase tracking-[0.22em] text-[#C8A96B] mb-1.5">
                  01 · The Entrance · Deterministic Verification
                </div>
                <h1 className="font-cd-heading text-3xl sm:text-4xl font-semibold tracking-tight text-[#F4F3EF]">
                  Spot-Check Verification Workbench
                </h1>
                <p className="text-sm text-[#929CAB] mt-1.5 max-w-3xl">
                  Blockchain-free CPU integrity combining key-versioned HMAC-SHA-256 seeds, Merkle-bound challenges, Ed25519 signatures, and multi-auditor quorum replay.
                </p>
              </div>
              <div className="flex items-center gap-2 text-xs text-[#AAB7C8] font-mono shrink-0">
                <span className="text-[#C8A96B]">v0.3.0</span>
                <span aria-hidden="true">·</span>
                <span>scp/v2</span>
                <span aria-hidden="true">·</span>
                <span>Quorum Engine</span>
              </div>
            </div>

            {/* Asymmetric Split Console */}
            <div className="flex flex-col lg:flex-row items-start gap-6">
              {/* Left Control & Parameter Column */}
              <aside className="w-full lg:w-[340px] shrink-0 cd-glass-card p-5 space-y-5">
                <div className="flex items-center justify-between">
                  <h2 className="font-cd-heading text-lg font-semibold text-[#F4F3EF]">
                    Task &amp; Attack Parameters
                  </h2>
                  <span className="text-xs font-mono text-[#C8A96B]">
                    N={numTiles}
                  </span>
                </div>

                <div className="space-y-4">
                  <div>
                    <label
                      htmlFor="task-id-input"
                      className="block text-xs font-medium text-[#D9E0E8] mb-1.5"
                    >
                      Task Identifier
                    </label>
                    <input
                      id="task-id-input"
                      type="text"
                      value={taskId}
                      onChange={(e) => setTaskId(e.target.value)}
                      className="w-full bg-[#030509] border border-[#252F3D] rounded-lg px-3 py-2 text-xs font-mono text-[#F4F3EF] focus:outline-none focus:border-[#C8A96B]"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="workload-select"
                      className="block text-xs font-medium text-[#D9E0E8] mb-1.5"
                    >
                      Workload Adapter
                    </label>
                    <select
                      id="workload-select"
                      value={workloadType}
                      onChange={(e) =>
                        setWorkloadType(e.target.value as WorkloadType)
                      }
                      className="w-full bg-[#030509] border border-[#252F3D] rounded-lg px-3 py-2 text-xs text-[#F4F3EF] focus:outline-none focus:border-[#C8A96B]"
                    >
                      {Object.entries(WORKLOAD_LABELS).map(([k, label]) => (
                        <option key={k} value={k}>
                          {label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-[#D9E0E8] mb-1.5">
                      Numerical Reproducibility Profile
                    </label>
                    <div className="grid grid-cols-2 gap-1 p-1 bg-[#030509] border border-[#252F3D] rounded-lg">
                      <button
                        type="button"
                        onClick={() => setProfile('bitwise_deterministic')}
                        className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                          profile === 'bitwise_deterministic'
                            ? 'bg-[#101827] text-[#C8A96B] border border-[#C8A96B]/40'
                            : 'text-[#929CAB] hover:text-[#F4F3EF] border border-transparent'
                        }`}
                      >
                        Bitwise (A)
                      </button>
                      <button
                        type="button"
                        onClick={() => setProfile('numerically_tolerant')}
                        className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                          profile === 'numerically_tolerant'
                            ? 'bg-[#101827] text-[#C8A96B] border border-[#C8A96B]/40'
                            : 'text-[#929CAB] hover:text-[#F4F3EF] border border-transparent'
                        }`}
                      >
                        Tolerant (B)
                      </button>
                    </div>
                  </div>

                  <div>
                    <label
                      htmlFor="policy-select"
                      className="block text-xs font-medium text-[#D9E0E8] mb-1.5"
                    >
                      Verification Policy
                    </label>
                    <select
                      id="policy-select"
                      value={policy}
                      onChange={(e) =>
                        setPolicy(e.target.value as VerificationPolicy)
                      }
                      className="w-full bg-[#030509] border border-[#252F3D] rounded-lg px-3 py-2 text-xs text-[#F4F3EF] focus:outline-none focus:border-[#C8A96B]"
                    >
                      <option value="standard">Standard Spot-Check</option>
                      <option value="adaptive">Adaptive (Trust-Scaled Sample)</option>
                      <option value="high_assurance">High Assurance (2x Sample + Replay)</option>
                    </select>
                  </div>

                  <div className="grid grid-cols-2 gap-4">
                    <div>
                      <div className="flex justify-between text-xs mb-1">
                        <span className="text-[#D9E0E8]">Tiles (N)</span>
                        <span className="font-mono text-[#C8A96B]">{numTiles}</span>
                      </div>
                      <input
                        type="range"
                        min={16}
                        max={256}
                        step={16}
                        value={numTiles}
                        onChange={(e) => {
                          const v = Number(e.target.value);
                          setNumTiles(v);
                          if (kSample > v) setKSample(v);
                        }}
                        className="w-full accent-[#C8A96B] cursor-pointer"
                      />
                    </div>
                    <div>
                      <div className="flex justify-between text-xs mb-1">
                        <span className="text-[#D9E0E8]">Sample (k)</span>
                        <span className="font-mono text-[#C8A96B]">{kSample}</span>
                      </div>
                      <input
                        type="range"
                        min={2}
                        max={Math.min(64, numTiles)}
                        step={2}
                        value={kSample}
                        onChange={(e) => setKSample(Number(e.target.value))}
                        className="w-full accent-[#C8A96B] cursor-pointer"
                      />
                    </div>
                  </div>

                  <div>
                    <div className="flex justify-between text-xs mb-1">
                      <span className="text-[#D9E0E8]">Operations per Tile</span>
                      <span className="font-mono text-[#AAB7C8]">{workPerTile}</span>
                    </div>
                    <input
                      type="range"
                      min={50}
                      max={1500}
                      step={50}
                      value={workPerTile}
                      onChange={(e) => setWorkPerTile(Number(e.target.value))}
                      className="w-full accent-[#315D91] cursor-pointer"
                    />
                  </div>

                  <div className="pt-3 border-t border-[#252F3D] space-y-3">
                    <label
                      htmlFor="attack-select"
                      className="block text-xs font-medium text-[#D9E0E8]"
                    >
                      Volunteer Behavior / Attack Vector
                    </label>
                    <select
                      id="attack-select"
                      value={attackScenario}
                      onChange={(e) =>
                        setAttackScenario(e.target.value as AttackScenario)
                      }
                      className="w-full bg-[#030509] border border-[#252F3D] rounded-lg px-3 py-2 text-xs text-[#F4F3EF] focus:outline-none focus:border-[#C8A96B]"
                    >
                      {Object.entries(ATTACK_LABELS).map(([k, label]) => (
                        <option key={k} value={k}>
                          {label}
                        </option>
                      ))}
                    </select>

                    {attackScenario === 'partial_corruption' && (
                      <div>
                        <div className="flex justify-between text-xs mb-1">
                          <span className="text-rose-300">Corrupted Fraction (f)</span>
                          <span className="font-mono text-rose-400">
                            {Math.round(corruptRatio * 100)}%
                          </span>
                        </div>
                        <input
                          type="range"
                          min={0.05}
                          max={0.8}
                          step={0.05}
                          value={corruptRatio}
                          onChange={(e) => setCorruptRatio(Number(e.target.value))}
                          className="w-full accent-rose-500 cursor-pointer"
                        />
                      </div>
                    )}

                    <label className="flex items-center justify-between pt-1 cursor-pointer">
                      <span className="text-xs text-[#D9E0E8]">
                        Enable Layer 3 Full Replay
                      </span>
                      <input
                        type="checkbox"
                        checked={doFullReplay}
                        onChange={(e) => setDoFullReplay(e.target.checked)}
                        className="w-4 h-4 accent-[#C8A96B] rounded cursor-pointer"
                      />
                    </label>
                  </div>
                </div>

                <button
                  onClick={runSimulation}
                  disabled={simLoading}
                  className="cd-btn-metallic w-full py-2.5 px-4 font-cd-nav font-medium text-xs uppercase tracking-[0.1em] rounded-[10px] flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50"
                >
                  {simLoading ? (
                    <RefreshCw className="w-4 h-4 animate-spin text-[#C8A96B]" />
                  ) : (
                    <Play className="w-4 h-4 text-[#C8A96B] fill-current" />
                  )}
                  Execute Verification Pipeline
                </button>
              </aside>

              {/* Main Viewport */}
              <div className="flex-1 min-w-0 w-full space-y-6">
                {simResult ? (
                  <>
                    {/* Verdict & Telemetry Strip */}
                    {(() => {
                      const meta = statusMeta(simResult.decision.status);
                      const m = simResult.decision.metrics;
                      const reductionPct =
                        m.volunteerMs > 0
                          ? Math.max(
                              0,
                              (1 - m.spotCheckMs / m.volunteerMs) * 100
                            ).toFixed(1)
                          : '0.0';
                      return (
                        <div className="cd-glass-card p-5 space-y-5">
                          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-[#252F3D]">
                            <div className="flex items-start gap-3.5">
                              <div className={`p-2.5 rounded-lg border ${meta.border} ${meta.bg}`}>
                                {meta.icon}
                              </div>
                              <div>
                                <div className="flex items-center gap-3">
                                  <span className={`font-mono text-xl font-bold ${meta.text}`}>
                                    {simResult.decision.status}
                                  </span>
                                  <span className="text-xs font-mono text-[#929CAB]">
                                    {simResult.manifest.taskId} · {simResult.manifest.workloadType}
                                  </span>
                                </div>
                                <p className="text-sm text-[#D9E0E8] mt-1">
                                  {simResult.decision.confidenceNote}
                                </p>
                              </div>
                            </div>

                            <div className="text-xs font-mono text-[#929CAB] space-y-1 md:text-right shrink-0">
                              <div>
                                Static:{' '}
                                <span className={simResult.decision.staticOk ? 'text-emerald-400' : 'text-rose-400'}>
                                  {simResult.decision.staticOk ? 'OK' : 'REJECTED'}
                                </span>
                                {' · '}Ed25519:{' '}
                                <span className={simResult.decision.signatureOk ? 'text-emerald-400' : 'text-rose-400'}>
                                  {simResult.decision.signatureOk ? 'VALID' : 'INVALID'}
                                </span>
                              </div>
                              <div>
                                Challenge TTL:{' '}
                                <span className={simResult.decision.challengeFreshOk ? 'text-emerald-400' : 'text-amber-400'}>
                                  {simResult.decision.challengeFreshOk ? 'FRESH' : 'EXPIRED'}
                                </span>
                                {' · '}Policy:{' '}
                                <span className="text-[#C8A96B]">{simResult.decision.policy}</span>
                              </div>
                            </div>
                          </div>

                          {/* 4 Quantitative Telemetry Columns */}
                          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
                            <div>
                              <div className="text-xs text-[#929CAB]">Volunteer Compute</div>
                              <div className="text-xl font-mono font-semibold text-[#F4F3EF] mt-0.5">
                                {m.volunteerMs.toFixed(2)}{' '}
                                <span className="text-xs text-[#929CAB] font-normal">ms</span>
                              </div>
                            </div>
                            <div>
                              <div className="text-xs text-[#929CAB]">Auditor Spot-Check</div>
                              <div className="text-xl font-mono font-semibold text-[#C8A96B] mt-0.5">
                                {m.spotCheckMs.toFixed(2)}{' '}
                                <span className="text-xs text-[#929CAB] font-normal">ms</span>
                              </div>
                            </div>
                            <div>
                              <div className="text-xs text-[#929CAB]">Verification Savings</div>
                              <div className="text-xl font-mono font-semibold text-emerald-400 mt-0.5">
                                {reductionPct}
                                <span className="text-xs text-[#929CAB] font-normal">%</span>
                              </div>
                            </div>
                            <div>
                              <div className="text-xs text-[#929CAB]">P(Detection) Model</div>
                              <div className="text-xl font-mono font-semibold text-[#D9E0E8] mt-0.5">
                                {(m.theoreticalDetectionWithoutReplacement * 100).toFixed(1)}
                                <span className="text-xs text-[#929CAB] font-normal">%</span>
                              </div>
                            </div>
                          </div>

                          {simResult.decision.auditorConsensus &&
                            simResult.decision.auditorConsensus.length > 0 && (
                              <div className="pt-3 border-t border-[#252F3D] flex flex-wrap items-center gap-x-6 gap-y-2 text-xs font-mono">
                                <span className="text-[#929CAB]">Multi-Auditor Quorum:</span>
                                {simResult.decision.auditorConsensus.map((aud) => (
                                  <span key={aud.auditorId} className="text-[#D9E0E8]">
                                    {aud.auditorId}:{' '}
                                    <span
                                      className={
                                        aud.status === 'PASS'
                                          ? 'text-emerald-400 font-semibold'
                                          : 'text-rose-400 font-semibold'
                                      }
                                    >
                                      {aud.status}
                                    </span>{' '}
                                    ({aud.checkedIndices.length} tiles)
                                  </span>
                                ))}
                              </div>
                            )}

                          {simResult.decision.reasons.length > 0 && (
                            <div className="pt-3 border-t border-[#252F3D] space-y-1">
                              {simResult.decision.reasons.map((reason, idx) => (
                                <div key={idx} className="text-xs font-mono text-rose-400">
                                  Failure reason: {reason}
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      );
                    })()}

                    {/* Tile Checkpoint Matrix & Merkle Inclusion Proof Inspector */}
                    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
                      {/* Tile Matrix */}
                      <div className="xl:col-span-7 cd-glass-card p-5 space-y-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <h3 className="font-cd-heading text-lg font-semibold text-[#F4F3EF]">
                              Tile Audit Matrix ({simResult.checkpointsCount} / {simResult.manifest.numTiles} checkpoints)
                            </h3>
                            <p className="text-xs text-[#929CAB]">
                              Select any sampled tile to inspect its Merkle inclusion proof path.
                            </p>
                          </div>
                          <div className="flex items-center gap-3 text-xs font-mono text-[#929CAB]">
                            <span className="flex items-center gap-1.5">
                              <span className="w-2.5 h-2.5 rounded-xs bg-emerald-500 inline-block" /> Match
                            </span>
                            <span className="flex items-center gap-1.5">
                              <span className="w-2.5 h-2.5 rounded-xs bg-rose-500 inline-block" /> Tampered
                            </span>
                            <span className="flex items-center gap-1.5">
                              <span className="w-2.5 h-2.5 rounded-xs bg-[#252F3D] inline-block" /> Unsampled
                            </span>
                          </div>
                        </div>

                        <div
                          className="grid gap-1"
                          style={{
                            gridTemplateColumns: `repeat(${simResult.manifest.numTiles <= 64 ? 8 : 16}, minmax(0, 1fr))`,
                          }}
                        >
                          {Array.from({ length: simResult.manifest.numTiles }, (_, idx) => {
                            const spot = simResult.decision.spotCheck;
                            const isMatched = spot?.matchedIndices.includes(idx);
                            const isFailed = spot?.mismatchedIndices.includes(idx);
                            const proofPos = spot?.sampleProofs.findIndex(
                              (p) => p.leafIndex === idx
                            ) ?? -1;
                            const isSelectedProof = proofPos !== -1 && proofPos === selectedProofIdx;
                            const isMissing = idx >= simResult.checkpointsCount;

                            let cellClass =
                              'bg-[#030509] border-[#252F3D] text-[#929CAB]/60';
                            if (isMissing) {
                              cellClass =
                                'bg-amber-500/15 border-amber-500/40 text-amber-400';
                            } else if (isFailed) {
                              cellClass =
                                'bg-rose-500/25 border-rose-500 text-rose-300 font-semibold';
                            } else if (isMatched) {
                              cellClass =
                                'bg-emerald-500/20 border-emerald-500/70 text-emerald-300 font-semibold';
                            }

                            return (
                              <button
                                key={idx}
                                type="button"
                                disabled={proofPos === -1}
                                onClick={() => {
                                  if (proofPos !== -1) setSelectedProofIdx(proofPos);
                                }}
                                title={`Tile #${idx}`}
                                className={`h-7 text-[10px] font-mono border rounded-xs flex items-center justify-center transition-colors ${cellClass} ${
                                  proofPos !== -1 ? 'cursor-pointer hover:border-[#C8A96B]' : 'cursor-default'
                                } ${isSelectedProof ? 'ring-2 ring-[#C8A96B]' : ''}`}
                              >
                                {idx}
                              </button>
                            );
                          })}
                        </div>
                      </div>

                      {/* Merkle Proof Inspector */}
                      <div className="xl:col-span-5 cd-glass-card p-5 space-y-3">
                        <div className="flex items-center justify-between">
                          <h3 className="font-cd-heading text-lg font-semibold text-[#F4F3EF]">
                            Merkle Inclusion Proof
                          </h3>
                          {activeProof && (
                            <span
                              className={`text-xs font-mono font-semibold ${
                                activeProof.verified ? 'text-emerald-400' : 'text-rose-400'
                              }`}
                            >
                              Tile #{activeProof.leafIndex} ·{' '}
                              {activeProof.verified ? 'VERIFIED' : 'INVALID'}
                            </span>
                          )}
                        </div>

                        {activeProof ? (
                          <div className="space-y-2.5 text-xs font-mono">
                            <div>
                              <div className="text-[#929CAB] mb-0.5">Leaf Checkpoint Hash</div>
                              <div className="bg-[#030509] border border-[#252F3D] rounded-lg px-2.5 py-1.5 text-[#D9E0E8] truncate select-all">
                                {activeProof.leafHash}
                              </div>
                            </div>
                            <div>
                              <div className="text-[#929CAB] mb-1">
                                Sibling Path ({activeProof.siblings.length} levels)
                              </div>
                              <div className="space-y-1 max-h-36 overflow-y-auto pr-1">
                                {activeProof.siblings.map((sib, i) => (
                                  <div
                                    key={i}
                                    className="flex items-center gap-2 bg-[#030509] border border-[#252F3D]/80 rounded-lg px-2 py-1 text-[#AAB7C8]"
                                  >
                                    <span className="text-[#C8A96B] shrink-0">L{i}</span>
                                    <span className="truncate">{sib}</span>
                                  </div>
                                ))}
                              </div>
                            </div>
                            <div>
                              <div className="text-[#929CAB] mb-0.5">Committed Root</div>
                              <div className="bg-[#030509] border border-[#252F3D] rounded-lg px-2.5 py-1.5 text-emerald-300 truncate select-all">
                                {activeProof.root}
                              </div>
                            </div>
                          </div>
                        ) : (
                          <div className="h-44 flex items-center justify-center text-xs text-[#929CAB] border border-[#252F3D] rounded-lg bg-[#030509] p-4 text-center">
                            No spot-check proofs available (audit halted at Layer 1 static validation).
                          </div>
                        )}
                      </div>
                    </div>

                    {/* 7-Stage Protocol Trace & Cryptographic Commitments */}
                    <div className="cd-glass-card p-5 space-y-4">
                      <div className="flex items-center justify-between">
                        <h3 className="font-cd-heading text-lg font-semibold text-[#F4F3EF]">
                          7-Stage Protocol Execution Trace
                        </h3>
                        <span className="text-xs font-mono text-[#929CAB]">
                          Ed25519 Key: {simResult.volunteerPublicKeyHex.slice(0, 16)}...
                        </span>
                      </div>

                      <div className="overflow-x-auto">
                        <table className="w-full text-left border-collapse text-xs">
                          <thead>
                            <tr className="border-b border-[#252F3D] text-[#929CAB] font-medium">
                              <th className="py-2 pr-3">Stage</th>
                              <th className="py-2 pr-3">Message</th>
                              <th className="py-2 pr-3">Actor</th>
                              <th className="py-2 pr-3">Summary</th>
                              <th className="py-2 pr-3">Digest</th>
                              <th className="py-2 text-right">Time</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#252F3D]/70">
                            {simResult.protocolTrace.map((msg) => (
                              <tr key={`${msg.stage}-${msg.type}`} className="hover:bg-[#101827]/50">
                                <td className="py-2.5 pr-3 font-mono text-[#929CAB]">
                                  0{msg.stage}
                                </td>
                                <td className="py-2.5 pr-3 font-mono text-[#C8A96B] font-medium whitespace-nowrap">
                                  {msg.type}
                                </td>
                                <td className="py-2.5 pr-3 text-[#D9E0E8] whitespace-nowrap">
                                  {msg.actor}
                                </td>
                                <td className="py-2.5 pr-3 text-[#D9E0E8]">{msg.summary}</td>
                                <td className="py-2.5 pr-3 font-mono text-[#AAB7C8] max-w-[140px] truncate">
                                  {msg.digest}
                                </td>
                                <td className="py-2.5 text-right font-mono text-[#929CAB] whitespace-nowrap">
                                  +{msg.timestampMs.toFixed(2)} ms
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2 border-t border-[#252F3D] text-xs font-mono">
                        <div className="bg-[#030509] border border-[#252F3D] rounded-lg p-2.5">
                          <span className="text-[#929CAB]">Seed Commitment: </span>
                          <span className="text-[#D9E0E8] break-all">{simResult.seedCommitment}</span>
                        </div>
                        <div className="bg-[#030509] border border-[#252F3D] rounded-lg p-2.5">
                          <span className="text-[#929CAB]">Challenge Commitment: </span>
                          <span className="text-[#D9E0E8] break-all">{simResult.challenge.commitment}</span>
                        </div>
                      </div>
                    </div>
                  </>
                ) : simError ? (
                  <div className="cd-glass-card p-8 sm:p-10 text-center space-y-4 border-rose-500/40">
                    <div className="inline-flex items-center gap-2 text-rose-400 font-mono text-sm font-semibold">
                      <XCircle className="w-5 h-5 shrink-0" />
                      Simulation Request Failed
                    </div>
                    <p className="text-xs font-mono text-[#D9E0E8] max-w-xl mx-auto">
                      {simError}
                    </p>
                    <button
                      onClick={runSimulation}
                      disabled={simLoading}
                      className="cd-btn-metallic px-5 py-2 text-xs font-cd-nav uppercase tracking-[0.08em] rounded-[10px] inline-flex items-center gap-2 cursor-pointer"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 text-[#C8A96B] ${simLoading ? 'animate-spin' : ''}`} />
                      Retry Audit Simulation
                    </button>
                  </div>
                ) : (
                  <div className="cd-glass-card p-12 text-center text-sm text-[#929CAB]">
                    Running initial cryptographic audit simulation...
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {activeTab === 'cluster' && <ClusterWorkersView />}

        {activeTab === 'experiment' && (
          <div className="space-y-6 cd-reveal">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-5 border-b border-[#252F3D]">
              <div>
                <div className="text-[11px] font-mono uppercase tracking-[0.22em] text-[#C8A96B] mb-1.5">
                  04 · The Creation · Statistical Assurance
                </div>
                <h1 className="font-cd-heading text-3xl sm:text-4xl font-semibold text-[#F4F3EF] flex items-center gap-2.5">
                  <FlaskConical className="w-6 h-6 text-[#C8A96B] shrink-0" />
                  Experiment 001: Independent CPU Verification
                </h1>
                <p className="text-sm text-[#929CAB] mt-1.5">
                  Multi-trial statistical evaluation measuring empirical detection rates, false acceptance, false rejection, and verification cost reduction.
                </p>
              </div>
              <button
                onClick={runExperiment}
                disabled={expLoading}
                className="cd-btn-metallic px-4 py-2 font-cd-nav font-medium text-xs uppercase tracking-[0.08em] rounded-[10px] flex items-center gap-2 shrink-0 cursor-pointer disabled:opacity-50"
              >
                {expLoading ? (
                  <RefreshCw className="w-3.5 h-3.5 animate-spin text-[#C8A96B]" />
                ) : (
                  <Play className="w-3.5 h-3.5 text-[#C8A96B] fill-current" />
                )}
                Run Multi-Trial Experiment
              </button>
            </div>

            {/* Experiment Parameter Bar */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 cd-glass-card p-4">
              <div>
                <div className="flex justify-between text-xs mb-1">
                  <span className="text-[#D9E0E8]">Checkpoints (N)</span>
                  <span className="font-mono text-[#C8A96B]">{expTiles}</span>
                </div>
                <input
                  type="range"
                  min={32}
                  max={256}
                  step={32}
                  value={expTiles}
                  onChange={(e) => {
                    const v = Number(e.target.value);
                    setExpTiles(v);
                    if (expKSample > v) setExpKSample(v);
                  }}
                  className="w-full accent-[#C8A96B] cursor-pointer"
                />
              </div>
              <div>
                <div className="flex justify-between text-xs mb-1">
                  <span className="text-[#D9E0E8]">Sample Size (k)</span>
                  <span className="font-mono text-[#C8A96B]">{expKSample}</span>
                </div>
                <input
                  type="range"
                  min={2}
                  max={Math.min(48, expTiles)}
                  step={2}
                  value={expKSample}
                  onChange={(e) => setExpKSample(Number(e.target.value))}
                  className="w-full accent-[#C8A96B] cursor-pointer"
                />
              </div>
              <div>
                <div className="flex justify-between text-xs mb-1">
                  <span className="text-[#D9E0E8]">Trials / Scenario</span>
                  <span className="font-mono text-[#AAB7C8]">{expTrials}</span>
                </div>
                <input
                  type="range"
                  min={5}
                  max={25}
                  step={5}
                  value={expTrials}
                  onChange={(e) => setExpTrials(Number(e.target.value))}
                  className="w-full accent-[#315D91] cursor-pointer"
                />
              </div>
              <div>
                <div className="flex justify-between text-xs mb-1">
                  <span className="text-[#D9E0E8]">Partial Corrupt (f)</span>
                  <span className="font-mono text-amber-400">
                    {Math.round(expCorrupt * 100)}%
                  </span>
                </div>
                <input
                  type="range"
                  min={0.05}
                  max={0.6}
                  step={0.05}
                  value={expCorrupt}
                  onChange={(e) => setExpCorrupt(Number(e.target.value))}
                  className="w-full accent-amber-400 cursor-pointer"
                />
              </div>
            </div>

            {expData && (
              <>
                {/* Summary KPIs */}
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                  <div className="cd-glass-card p-5">
                    <div className="text-xs text-[#929CAB]">False Acceptance Rate (FAR)</div>
                    <div className="text-2xl font-mono font-bold text-[#F4F3EF] mt-1">
                      {(expData.summary.falseAcceptanceRate * 100).toFixed(2)}%
                    </div>
                    <div className="text-xs text-[#929CAB] mt-1">
                      Research target: &lt; 1.00% under adequate k
                    </div>
                  </div>
                  <div className="cd-glass-card p-5">
                    <div className="text-xs text-[#929CAB]">False Rejection Rate (FRR)</div>
                    <div className="text-2xl font-mono font-bold text-emerald-400 mt-1">
                      {(expData.summary.falseRejectionRate * 100).toFixed(2)}%
                    </div>
                    <div className="text-xs text-[#929CAB] mt-1">
                      Genuine deterministic workloads rejected
                    </div>
                  </div>
                  <div className="cd-glass-card p-5">
                    <div className="text-xs text-[#929CAB]">
                      Mean Verification Overhead Reduction
                    </div>
                    <div className="text-2xl font-mono font-bold text-[#C8A96B] mt-1">
                      {expData.summary.avgOverheadReductionPct.toFixed(1)}%
                    </div>
                    <div className="text-xs text-[#929CAB] mt-1">
                      CPU time saved vs. independent full replay
                    </div>
                  </div>
                </div>

                {/* Detection Probability Curve */}
                <div className="cd-glass-card p-5">
                  <DetectionCurveChart
                    data={expData.detectionCurve}
                    activeK={expKSample}
                  />
                </div>

                {/* Scenario Results Table */}
                <div className="cd-glass-card p-5 overflow-x-auto">
                  <h3 className="font-cd-heading text-lg font-semibold text-[#F4F3EF] mb-3">
                    Empirical Trial Results ({expTrials} independent runs per scenario)
                  </h3>
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-[#252F3D] text-[#929CAB]">
                        <th className="py-2 pr-4">Scenario</th>
                        <th className="py-2 pr-4 text-right">PASS / FAIL</th>
                        <th className="py-2 pr-4 text-right">Empirical Accuracy</th>
                        <th className="py-2 pr-4 text-right">Theoretical Bound</th>
                        <th className="py-2 pr-4 text-right">Avg Volunteer</th>
                        <th className="py-2 pr-4 text-right">Avg Audit</th>
                        <th className="py-2 text-right">Savings</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#252F3D]/70 font-mono">
                      {expData.trials.map((row) => (
                        <tr key={row.scenario} className="hover:bg-[#101827]/50">
                          <td className="py-2.5 pr-4 font-sans text-[#F4F3EF] font-medium">
                            {row.scenario}
                          </td>
                          <td className="py-2.5 pr-4 text-right">
                            <span className="text-emerald-400">{row.passes}</span> /{' '}
                            <span className="text-rose-400">{row.detectedFailures}</span>
                          </td>
                          <td className="py-2.5 pr-4 text-right text-[#F4F3EF]">
                            {(row.empiricalRate * 100).toFixed(1)}%
                          </td>
                          <td className="py-2.5 pr-4 text-right text-[#C8A96B]">
                            {row.attackScenario === 'genuine'
                              ? '100.0%'
                              : `${(row.theoreticalDetection * 100).toFixed(1)}%`}
                          </td>
                          <td className="py-2.5 pr-4 text-right text-[#D9E0E8]">
                            {row.avgVolunteerMs.toFixed(2)} ms
                          </td>
                          <td className="py-2.5 pr-4 text-right text-[#AAB7C8]">
                            {row.avgSpotCheckMs.toFixed(2)} ms
                          </td>
                          <td className="py-2.5 text-right text-emerald-400">
                            {row.speedupPercent.toFixed(1)}%
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </div>
        )}

        {activeTab === 'ledger' && (
          <div className="space-y-6 cd-reveal">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-5 border-b border-[#252F3D]">
              <div>
                <div className="text-[11px] font-mono uppercase tracking-[0.22em] text-[#C8A96B] mb-1.5">
                  02 · The Identity · Tamper-Evident Record
                </div>
                <h1 className="font-cd-heading text-3xl sm:text-4xl font-semibold text-[#F4F3EF]">
                  Append-Only Signed Audit Ledger
                </h1>
                <p className="text-sm text-[#929CAB] mt-1.5">
                  Hash-chained verification log signed with Ed25519 auditor keys — sovereign cryptographic evidence without blockchain consensus.
                </p>
              </div>
              <div className="flex items-center gap-3 text-xs font-mono shrink-0">
                <span
                  className={
                    ledgerChainValid ? 'text-emerald-400 font-semibold' : 'text-rose-400 font-semibold'
                  }
                >
                  {ledgerChainValid ? '● Hash Chain Intact' : '✖ Chain Broken'}
                </span>
                <span aria-hidden="true" className="text-[#252F3D]">·</span>
                <span className="text-[#AAB7C8]">
                  Key: {auditorPubKey ? `${auditorPubKey.slice(0, 14)}...` : '—'}
                </span>
              </div>
            </div>

            {/* Filter Bar */}
            <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
              <div className="relative flex-1 max-w-sm">
                <Search className="w-4 h-4 text-[#929CAB] absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  placeholder="Filter by task ID, workload, or attack..."
                  value={ledgerSearch}
                  onChange={(e) => setLedgerSearch(e.target.value)}
                  className="w-full bg-[#080F1D] border border-[#252F3D] rounded-lg pl-9 pr-3 py-2 text-xs text-[#F4F3EF] focus:outline-none focus:border-[#C8A96B]"
                />
              </div>

              <div className="flex items-center gap-1 p-1 bg-[#080F1D] border border-[#252F3D] rounded-lg text-xs font-medium">
                {(['ALL', 'PASS', 'FAIL', 'INCONCLUSIVE'] as const).map((st) => (
                  <button
                    key={st}
                    onClick={() => setLedgerFilter(st)}
                    className={`px-3 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                      ledgerFilter === st
                        ? 'bg-[#101827] text-[#C8A96B] border border-[#C8A96B]/40'
                        : 'text-[#929CAB] hover:text-[#F4F3EF] border border-transparent'
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>
            </div>

            {filteredLedger.length === 0 ? (
              <div className="cd-glass-card p-10 text-center space-y-3">
                <p className="text-sm text-[#D9E0E8]">
                  No audit ledger records match your current filter.
                </p>
                <button
                  onClick={() => {
                    setLedgerFilter('ALL');
                    setLedgerSearch('');
                    setActiveTab('workbench');
                  }}
                  className="cd-btn-metallic px-4 py-2 text-xs font-cd-nav font-medium rounded-[10px] cursor-pointer"
                >
                  Open Audit Workbench
                </button>
              </div>
            ) : (
              <div className="cd-glass-card overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-[#252F3D] text-[#929CAB]">
                      <th className="py-3 px-4">#</th>
                      <th className="py-3 px-4">Task ID</th>
                      <th className="py-3 px-4">Workload</th>
                      <th className="py-3 px-4">Policy</th>
                      <th className="py-3 px-4">Scenario</th>
                      <th className="py-3 px-4">Status</th>
                      <th className="py-3 px-4 text-right">k / N</th>
                      <th className="py-3 px-4">Entry Hash</th>
                      <th className="py-3 px-4">Ed25519 Signature</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#252F3D]/70 font-mono">
                    {filteredLedger.map((entry) => {
                      const sm = statusMeta(entry.status);
                      return (
                        <tr key={entry.seq} className="hover:bg-[#101827]/50">
                          <td className="py-2.5 px-4 text-[#929CAB]">{entry.seq}</td>
                          <td className="py-2.5 px-4 text-[#F4F3EF]">{entry.taskId}</td>
                          <td className="py-2.5 px-4 text-[#D9E0E8]">{entry.workloadType}</td>
                          <td className="py-2.5 px-4 text-[#C8A96B]">{entry.policy ?? 'standard'}</td>
                          <td className="py-2.5 px-4 font-sans text-[#D9E0E8]">
                            {entry.attackScenario}
                          </td>
                          <td className={`py-2.5 px-4 font-semibold ${sm.text}`}>
                            {entry.status}
                          </td>
                          <td className="py-2.5 px-4 text-right text-[#D9E0E8]">
                            {entry.kSample}/{entry.numTiles}
                          </td>
                          <td className="py-2.5 px-4 text-[#AAB7C8] max-w-[130px] truncate">
                            {entry.entryHash}
                          </td>
                          <td className="py-2.5 px-4 text-[#929CAB] max-w-[130px] truncate">
                            {entry.auditorSignature}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {activeTab === 'tests' && (
          <div className="space-y-8 cd-reveal">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-5 border-b border-[#252F3D]">
              <div>
                <div className="text-[11px] font-mono uppercase tracking-[0.22em] text-[#C8A96B] mb-1.5">
                  06 · Architecture &amp; Verification · Cryptographic Assurance
                </div>
                <h1 className="font-cd-heading text-3xl sm:text-4xl font-semibold text-[#F4F3EF] flex items-center gap-2.5">
                  <FileCode2 className="w-6 h-6 text-[#C8A96B] shrink-0" />
                  Live Cryptographic Tests, Security Audit &amp; Blueprint
                </h1>
                <p className="text-sm text-[#929CAB] mt-1.5">
                  Executes live verification tests alongside Phase 1 security remediation findings and the Cloud Dynasty architecture.
                </p>
              </div>
              <button
                onClick={runTests}
                disabled={testsLoading}
                className="cd-btn-metallic px-4 py-2 font-cd-nav font-medium text-xs uppercase tracking-[0.08em] rounded-[10px] flex items-center gap-2 shrink-0 cursor-pointer disabled:opacity-50"
              >
                {testsLoading ? (
                  <RefreshCw className="w-3.5 h-3.5 animate-spin text-[#C8A96B]" />
                ) : (
                  <Play className="w-3.5 h-3.5 text-[#C8A96B] fill-current" />
                )}
                Re-run Live Tests
              </button>
            </div>

            <div className="cd-glass-card overflow-hidden">
              <div className="px-5 py-3 border-b border-[#252F3D] flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-[#929CAB]">
                <span>
                  Executed {tests.length} test cases ·{' '}
                  <span className="text-emerald-400">
                    {tests.filter((t) => t.status === 'PASS').length} passed
                  </span>
                </span>
                <span>Backend Engine: Node Crypto + Ed25519 + SHA-256 (scp/v2)</span>
              </div>
              <div className="divide-y divide-[#252F3D]/80">
                {tests.map((t) => (
                  <div
                    key={t.name}
                    className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-[#101827]/40"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-2.5">
                        {t.status === 'PASS' ? (
                          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                        ) : (
                          <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                        )}
                        <span className="font-mono text-sm font-medium text-[#F4F3EF]">
                          {t.name}
                        </span>
                        <span className="text-xs font-mono text-[#929CAB]">
                          · {t.category}
                        </span>
                      </div>
                      <p className="text-xs text-[#929CAB] pl-6">{t.description}</p>
                    </div>
                    <div className="flex items-center gap-4 pl-6 sm:pl-0 font-mono text-xs shrink-0">
                      <span
                        className={
                          t.status === 'PASS'
                            ? 'text-emerald-400 font-semibold'
                            : 'text-rose-400 font-semibold'
                        }
                      >
                        {t.status}
                      </span>
                      <span className="text-[#AAB7C8] w-16 text-right">
                        {t.durationMs.toFixed(2)} ms
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {auditFindings.length > 0 && (
              <section className="space-y-3">
                <h2 className="font-cd-heading text-xl font-semibold text-[#F4F3EF] flex items-center gap-2">
                  <Shield className="w-4 h-4 text-[#C8A96B]" />
                  Phase 1 Code Audit Findings (v0.1 → v0.3)
                </h2>
                <div className="cd-glass-card divide-y divide-[#252F3D]/80">
                  {auditFindings.map((f) => (
                    <div
                      key={f.id}
                      className="p-4 flex flex-col md:flex-row md:items-start justify-between gap-3"
                    >
                      <div className="space-y-1">
                        <div className="flex items-center gap-2.5 text-xs font-mono">
                          <span className="text-[#C8A96B] font-semibold">{f.id}</span>
                          <span
                            className={
                              f.severity === 'CRITICAL'
                                ? 'text-rose-400 font-semibold'
                                : f.severity === 'HIGH'
                                  ? 'text-amber-400 font-semibold'
                                  : 'text-[#D9E0E8]'
                            }
                          >
                            {f.severity}
                          </span>
                          <span className="text-emerald-400 font-semibold">· {f.status}</span>
                        </div>
                        <h3 className="text-sm font-semibold text-[#F4F3EF]">{f.title}</h3>
                        <p className="text-xs text-[#929CAB] leading-relaxed">{f.detail}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {blueprint && (
              <div className="space-y-8 pt-6 border-t border-[#252F3D]">
                <div className="flex items-center gap-2.5">
                  <BookOpen className="w-5 h-5 text-[#C8A96B]" />
                  <h2 className="font-cd-heading text-2xl font-semibold text-[#F4F3EF]">
                    Master System Blueprint &amp; Organization (v0.3)
                  </h2>
                </div>

                {/* 7 Primary Modules */}
                <section className="space-y-3">
                  <h3 className="text-xs font-mono uppercase tracking-[0.18em] text-[#AAB7C8]">
                    01 · Seven Primary System Modules
                  </h3>
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                    {blueprint.modules.map((mod) => (
                      <div
                        key={mod.id}
                        className="cd-glass-card p-5 space-y-2"
                      >
                        <div className="flex items-center justify-between text-xs font-mono">
                          <span className="text-[#C8A96B] font-semibold">{mod.id}</span>
                          <span className="text-[#929CAB]">{mod.package}</span>
                        </div>
                        <h4 className="font-cd-heading text-lg font-semibold text-[#F4F3EF]">{mod.name}</h4>
                        <p className="text-xs text-[#929CAB] leading-relaxed">
                          {mod.responsibility}
                        </p>
                      </div>
                    ))}
                  </div>
                </section>

                {/* 5 Departments */}
                <section className="space-y-3">
                  <h3 className="text-xs font-mono uppercase tracking-[0.18em] text-[#AAB7C8]">
                    02 · Multidisciplinary Engineering Organization
                  </h3>
                  <div className="cd-glass-card divide-y divide-[#252F3D]/80">
                    {blueprint.departments.map((dept) => (
                      <div
                        key={dept.code}
                        className="p-4 flex flex-col md:flex-row md:items-center justify-between gap-2"
                      >
                        <div className="space-y-0.5">
                          <div className="text-xs font-mono text-[#C8A96B]">
                            {dept.code} · {dept.head}
                          </div>
                          <div className="text-sm font-semibold text-[#F4F3EF]">
                            {dept.name}
                          </div>
                        </div>
                        <p className="text-xs text-[#929CAB] md:max-w-xl">{dept.focus}</p>
                      </div>
                    ))}
                  </div>
                </section>

                {/* Threat Model Matrix */}
                <section className="space-y-3">
                  <h3 className="text-xs font-mono uppercase tracking-[0.18em] text-[#AAB7C8]">
                    03 · Adversarial Threat Model &amp; Defenses
                  </h3>
                  <div className="cd-glass-card overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="border-b border-[#252F3D] text-[#929CAB]">
                          <th className="py-3 px-4">Threat Vector</th>
                          <th className="py-3 px-4">Attack Mechanism</th>
                          <th className="py-3 px-4">Architectural Defence</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#252F3D]/70">
                        {blueprint.threats.map((t) => (
                          <tr key={t.threat} className="hover:bg-[#101827]/40">
                            <td className="py-3 px-4 font-semibold text-[#F4F3EF] whitespace-nowrap">
                              {t.threat}
                            </td>
                            <td className="py-3 px-4 text-[#929CAB]">{t.attack}</td>
                            <td className="py-3 px-4 text-[#D9E0E8]">{t.defence}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>
              </div>
            )}

            {/* 05 · A DIFFERENT DIMENSION — The Light Realm & Dynasty Manifesto */}
            <section className="bg-[#F4F3EF] text-[#030509] border border-[#C8A96B]/45 rounded-[14px] p-8 sm:p-12 space-y-6 shadow-[0_20px_60px_#00000055]">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono uppercase tracking-[0.22em] text-[#315D91]">
                <span>05 · A Different Dimension</span>
                <span>The Light Realm · Eternal Ivory</span>
              </div>

              <p className="font-cd-heading text-2xl sm:text-3xl font-semibold text-[#080F1D] max-w-3xl leading-snug">
                &ldquo;Not everything extraordinary lives in darkness. Some things are born in light.&rdquo;
              </p>

              <div className="border-t border-[#080F1D]/15 pt-6 space-y-3">
                <div className="font-mono text-[10px] uppercase tracking-[0.24em] text-[#6550A0]">
                  The Dynasty Manifesto
                </div>
                <h2 className="font-cd-heading text-3xl sm:text-5xl font-semibold tracking-tight text-[#030509]">
                  WE WERE NEVER MADE TO FIT THE SKY.
                </h2>
                <p className="font-cd-display italic text-2xl sm:text-3xl text-[#315D91]">
                  We were made to redefine infinity.
                </p>
                <div className="pt-2 font-mono text-[11px] uppercase tracking-[0.22em] text-[#080F1D]/70">
                  Cloud Dynasty · Founding Philosophy
                </div>
              </div>
            </section>
          </div>
        )}
      </main>

      {/* Monumental Dynasty Footer */}
      <footer className="border-t border-[#252F3D] bg-[#030509] py-10 px-6 mt-8">
        <div className="max-w-[1440px] mx-auto flex flex-col items-center text-center space-y-3">
          <div className="flex items-center gap-3">
            <CloudDynastyEmblem className="w-7 h-7" />
            <span className="font-cd-heading text-2xl sm:text-3xl font-semibold tracking-[0.2em] text-[#F4F3EF] uppercase">
              Cloud Dynasty
            </span>
          </div>
          <p className="font-cd-display italic text-lg text-[#C8A96B]">
            Beyond Boundaries. Beyond Time.
          </p>
          <p className="font-mono text-[11px] tracking-[0.22em] text-[#929CAB] uppercase">
            Built on Vision · United by Purpose · Defined by Infinity
          </p>
          <p className="text-xs text-[#929CAB]/75 pt-1">
            Spot-Check Proof v0.3.0 (scp/v2) · Infinite Possibilities, One Eternal Dynasty
          </p>
        </div>
      </footer>
    </div>
  );
}
