import React from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer
} from 'recharts';
import { AlertTriangle, FlaskConical, ShieldAlert, Lock, Gauge } from 'lucide-react';
import { SectionHeader } from '../common/SectionHeader';
import { MetricCard } from '../common/MetricCard';
import { LifecycleBadge, StatusBadge } from '../common/Badges';
import { ChartContainer } from '../common/ChartContainer';
import {
  FROZEN_W6_RESEARCH_EVALUATION,
  OTHER_RESEARCH_MODELS_STATUS
} from '../../utils/mlIntelligence';

export function ResearchEvaluationPanel() {
  const frozen = FROZEN_W6_RESEARCH_EVALUATION;
  const { model, integrity, datasetAndMetrics, familyMetrics, unavailableAttackMetrics, benchmark, limitations } = frozen;

  const chartData = familyMetrics.validation.map((valRow) => {
    const b4Row = familyMetrics.lockedB4.find((r) => r.family === valRow.family);
    return {
      family: valRow.family,
      validationPct: Number((valRow.rate * 100).toFixed(2)),
      lockedB4Pct: b4Row ? Number((b4Row.rate * 100).toFixed(2)) : 0
    };
  });

  return (
    <div className="space-y-6">
      {/* Mandatory Research-Only Banner */}
      <div className="p-4 rounded-xl bg-amber-500/15 border-2 border-amber-500/60 flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="flex items-start gap-3">
          <FlaskConical className="w-5 h-5 text-amber-600 dark:text-amber-300 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <div className="text-xs font-mono font-bold uppercase tracking-wider text-amber-800 dark:text-amber-200">
              {frozen.bannerLabel}
            </div>
            <p className="text-xs text-soc-text-secondary">
              Sanitized static research summary from frozen W6-D.4 artifacts. This model is NOT registered in the operational ML registry and performs zero live inference.
            </p>
          </div>
        </div>
        <div className="text-[11px] font-mono text-soc-text-secondary space-y-0.5 shrink-0">
          <div>Checkpoint: <span className="text-soc-text-main font-semibold">{frozen.sourceCheckpoint.slice(0, 12)}</span></div>
          <div>Operation: <span className="text-soc-text-main font-semibold">{frozen.operationId}</span></div>
        </div>
      </div>

      {/* Permanent Qualification Warnings (cannot be hidden by positive global metric) */}
      <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/40 space-y-2">
        <div className="flex items-center gap-2 text-xs font-mono font-bold text-rose-700 dark:text-rose-300 uppercase">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          Scope & Qualification Limitations (Non-Suppressible)
        </div>
        <ul className="list-disc pl-5 space-y-1 text-xs text-soc-text-secondary">
          {limitations.map((item, idx) => (
            <li key={idx}>{item}</li>
          ))}
        </ul>
      </div>

      {/* Global Gate vs Deployment Readiness */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Locked B4 Benign Exceedance"
          value={`${datasetAndMetrics.b4ExceedancePercent.toFixed(4)}%`}
          subtitle={`${datasetAndMetrics.b4AnomalousCount} / ${datasetAndMetrics.b4TestCount.toLocaleString()} benign obs (NOT attack accuracy)`}
          tone="info"
        />
        <MetricCard
          title="Experimental Benign Gate"
          value={`<= ${datasetAndMetrics.predeclaredGlobalGatePercent}% PASS`}
          subtitle={`B3 val: ${datasetAndMetrics.valExceedancePercent.toFixed(4)}% (${datasetAndMetrics.valAnomalousCount}/${datasetAndMetrics.b3ValCount.toLocaleString()})`}
          tone="success"
        />
        <MetricCard
          title="Qualification Verdict"
          value="BENIGN BASELINE ONLY"
          subtitle={`${datasetAndMetrics.physicalHostsCount} physical host, ${datasetAndMetrics.verifiedPositiveExamples} verified positives`}
          tone="warning"
        />
        <MetricCard
          title="Operational Deployment"
          value={model.deploymentReadiness}
          subtitle={`Lifecycle: ${model.lifecycleState} | Execution: ${model.executionMode}`}
          tone="danger"
        />
      </div>

      {/* Frozen Model Metadata + Integrity Hashes */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
          <SectionHeader
            title="Frozen Candidate Metadata"
            subtitle="Preserved W6-D.3/D.4 Isolation Forest specification"
          />
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs font-mono">
            <dt className="text-soc-text-muted">Model ID</dt>
            <dd className="text-soc-text-main font-semibold text-right">{model.modelId}</dd>
            <dt className="text-soc-text-muted">Version / Algorithm</dt>
            <dd className="text-soc-text-main text-right">{model.version} / {model.algorithm}</dd>
            <dt className="text-soc-text-muted">External Feature Contract</dt>
            <dd className="text-soc-text-main text-right">{model.featureSchema} ({model.featureColumnCount} cols)</dd>
            <dt className="text-soc-text-muted">Hyperparameters</dt>
            <dd className="text-soc-text-main text-right">trees={model.nEstimators}, max_samples={model.maxSamples}, seed={model.randomSeed}</dd>
            <dt className="text-soc-text-muted">Preprocessing</dt>
            <dd className="text-soc-text-secondary text-right">{model.preprocessing}</dd>
            <dt className="text-soc-text-muted">Threshold & Operator</dt>
            <dd className="text-soc-text-main text-right tabular-nums">{model.thresholdComparison} {model.threshold} (ties={model.thresholdTieCount})</dd>
            <dt className="text-soc-text-muted">Lifecycle / Execution</dt>
            <dd className="flex justify-end gap-1.5">
              <LifecycleBadge state={model.lifecycleState} />
              <StatusBadge status={model.executionMode} />
            </dd>
            <dt className="text-soc-text-muted">Dataset Splits (B3 / B4)</dt>
            <dd className="text-soc-text-main text-right tabular-nums">
              {datasetAndMetrics.b3TrainCount.toLocaleString()} train / {datasetAndMetrics.b3ValCount.toLocaleString()} val / {datasetAndMetrics.b4TestCount.toLocaleString()} test
            </dd>
            <dt className="text-soc-text-muted">B4 Anomalous / Hour</dt>
            <dd className="text-soc-text-main text-right tabular-nums">{datasetAndMetrics.b4AnomalousPerHour.toFixed(2)} / hr</dd>
          </dl>

          <div className="p-3 rounded-lg bg-soc-panel border border-soc-border text-[11px] space-y-1">
            <div className="font-mono font-semibold text-soc-text-main">
              Wilson 95% CI (B4 Global Exceedance): [{datasetAndMetrics.wilson95Ci.lower}, {datasetAndMetrics.wilson95Ci.upper}]
            </div>
            <p className="text-soc-text-muted leading-relaxed">
              {datasetAndMetrics.wilson95Ci.caveat}
            </p>
          </div>
        </div>

        {/* Integrity & Unavailable Supervised Metrics */}
        <div className="space-y-5">
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3">
            <SectionHeader
              title="Source Artifact Integrity (SHA-256)"
              subtitle={`Boundary: ${integrity.authenticityBoundary}`}
            />
            <dl className="space-y-1.5 text-[11px] font-mono">
              <div>
                <dt className="text-soc-text-muted">Artifact SHA-256</dt>
                <dd className="text-soc-text-main break-all">{integrity.artifactSha256}</dd>
              </div>
              <div>
                <dt className="text-soc-text-muted">Manifest SHA-256</dt>
                <dd className="text-soc-text-main break-all">{integrity.manifestSha256}</dd>
              </div>
              <div>
                <dt className="text-soc-text-muted">Composite Dataset SHA-256</dt>
                <dd className="text-soc-text-secondary break-all">{integrity.compositeDatasetSha256}</dd>
              </div>
              <div>
                <dt className="text-soc-text-muted">Composite Sessions SHA-256</dt>
                <dd className="text-soc-text-secondary break-all">{integrity.compositeSessionsSha256}</dd>
              </div>
              <div>
                <dt className="text-soc-text-muted">Feature Extractor Revision</dt>
                <dd className="text-soc-text-secondary break-all">{integrity.extractorRevision}</dd>
              </div>
            </dl>
          </div>

          <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3">
            <SectionHeader
              title="Attack & Generalization Metrics (Unavailable)"
              subtitle="Zero positive attack labels exist in B3/B4 benign baseline captures"
            />
            <div className="space-y-2">
              {unavailableAttackMetrics.map((m) => (
                <div key={m.label} className="flex items-start justify-between gap-3 p-2.5 rounded-lg bg-soc-panel border border-soc-border text-xs">
                  <div>
                    <div className="font-mono font-semibold text-soc-text-main">{m.label}</div>
                    <div className="text-[11px] text-soc-text-muted">{m.reason}</div>
                  </div>
                  <span className="px-2 py-0.5 rounded font-mono text-[10px] font-semibold bg-slate-500/15 text-soc-text-muted border border-soc-border shrink-0">
                    UNAVAILABLE
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Family-level Exceedance Chart & Exact Table */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <ChartContainer
          title="Per-Family Benign Exceedance (%)"
          subtitle="Validation (B3) vs Locked Test (B4) — high noise on sysmon_dns and sysmon_net"
        >
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 10, right: 16, left: 0, bottom: 10 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--soc-border)" />
                <XAxis dataKey="family" tick={{ fill: 'var(--soc-text-secondary)', fontSize: 11 }} />
                <YAxis unit="%" tick={{ fill: 'var(--soc-text-secondary)', fontSize: 11 }} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: 'var(--soc-card)',
                    borderColor: 'var(--soc-border)',
                    color: 'var(--soc-text-main)',
                    fontSize: '12px'
                  }}
                />
                <Legend wrapperStyle={{ fontSize: '12px' }} />
                <Bar dataKey="validationPct" name="B3 Validation (%)" fill="#06b6d4" radius={[4, 4, 0, 0]} />
                <Bar dataKey="lockedB4Pct" name="B4 Locked Test (%)" fill="#f59e0b" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </ChartContainer>

        <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3">
          <SectionHeader
            title="Family-Level Denominators & Rates"
            subtitle="Exact counts and proportions without post-hoc family thresholds"
          />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono tabular-nums">
              <thead>
                <tr className="border-b border-soc-border text-soc-text-muted">
                  <th className="py-2 pr-3">Event Family</th>
                  <th className="py-2 px-3">B3 Validation</th>
                  <th className="py-2 pl-3">Locked B4 Test</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {familyMetrics.lockedB4.map((b4) => {
                  const val = familyMetrics.validation.find((v) => v.family === b4.family);
                  return (
                    <tr key={b4.family}>
                      <td className="py-2 pr-3 font-semibold text-soc-text-main">{b4.family}</td>
                      <td className="py-2 px-3 text-soc-text-secondary">
                        {val ? `${val.anomalous}/${val.total} (${val.percent.toFixed(2)}%)` : 'Unavailable'}
                      </td>
                      <td className="py-2 pl-3 text-soc-text-secondary">
                        {`${b4.anomalous}/${b4.total} (${b4.percent.toFixed(4)}%)`}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* W7-E.5 Performance Benchmark */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
        <SectionHeader
          title="Model-Only Performance Benchmark (Locked Evaluation)"
          subtitle="Preserved W6-D.4 inference timing; excludes upstream normalization, window lookup, and 53-feature extraction"
        />
        <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-xs text-soc-text-secondary flex items-start gap-2.5">
          <Gauge className="w-4 h-4 text-cyan-500 shrink-0 mt-0.5" />
          <span>{benchmark.measurementBoundary}</span>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-5 gap-3 text-xs font-mono tabular-nums">
          <div className="p-3 rounded-lg bg-soc-panel border border-soc-border">
            <div className="text-soc-text-muted">Artifact Size</div>
            <div className="text-sm font-bold text-soc-text-main mt-1">{benchmark.artifactSizeBytes.toLocaleString()} B</div>
          </div>
          <div className="p-3 rounded-lg bg-soc-panel border border-soc-border">
            <div className="text-soc-text-muted">Model Load (Wall)</div>
            <div className="text-sm font-bold text-soc-text-main mt-1">{benchmark.modelLoadWallMs.toFixed(2)} ms</div>
          </div>
          <div className="p-3 rounded-lg bg-soc-panel border border-soc-border">
            <div className="text-soc-text-muted">Cold Single Inference</div>
            <div className="text-sm font-bold text-soc-text-main mt-1">{benchmark.coldSingleInferenceMs.toFixed(2)} ms</div>
          </div>
          <div className="p-3 rounded-lg bg-soc-panel border border-soc-border">
            <div className="text-soc-text-muted">Warm p50 / p95 / p99</div>
            <div className="text-sm font-bold text-soc-text-main mt-1">
              {benchmark.warmP50Ms.toFixed(2)} / {benchmark.warmP95Ms.toFixed(2)} / {benchmark.warmP99Ms.toFixed(2)} ms
            </div>
          </div>
          <div className="p-3 rounded-lg bg-soc-panel border border-soc-border">
            <div className="text-soc-text-muted">Seq vs Batch (Model-Only)</div>
            <div className="text-sm font-bold text-soc-text-main mt-1">
              {benchmark.sequentialThroughputEps.toFixed(2)} vs {benchmark.batchThroughputEps.toLocaleString()} /s
            </div>
          </div>
        </div>
        <div className="text-[11px] font-mono text-soc-text-muted flex flex-wrap gap-4">
          <span>Process Peak RSS: {benchmark.processPeakRssMb.toFixed(2)} MB</span>
          <span>RSS Increment: +{benchmark.processRssIncrementMb.toFixed(2)} MB</span>
          <span>Vectorized Batch Rows: {benchmark.vectorizedBatchRows.toLocaleString()}</span>
        </div>
      </div>

      {/* W7-E.6 Other Model Research Status */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
        <SectionHeader
          title="Other Research Tracks & Historical Baselines (Static Reference)"
          subtitle="Separated from live registry data; historical B2 and LANL tracks are not directly comparable to B3/B4"
        />
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {OTHER_RESEARCH_MODELS_STATUS.map((item) => (
            <div key={item.id} className="p-3.5 rounded-lg bg-soc-panel border border-soc-border space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-soc-text-main">{item.name}</span>
                <StatusBadge status={item.status} />
              </div>
              <div className="text-[11px] font-mono text-cyan-600 dark:text-cyan-300">{item.track}</div>
              <p className="text-xs text-soc-text-secondary leading-relaxed">{item.summary}</p>
              <div className="text-[11px] text-soc-text-muted flex items-center gap-1.5">
                {item.status === 'HOLD' || item.status === 'NOT_QUALIFIED' ? (
                  <Lock className="w-3 h-3 text-amber-500 shrink-0" />
                ) : (
                  <AlertTriangle className="w-3 h-3 text-soc-text-muted shrink-0" />
                )}
                <span>{item.compatibility}</span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
