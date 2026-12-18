import React, { useMemo } from 'react';
import {
  ComposedChart,
  Line,
  Scatter,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer
} from 'recharts';
import { RefreshCw, ShieldAlert, Info, AlertTriangle } from 'lucide-react';
import { SectionHeader } from '../common/SectionHeader';
import { MetricCard } from '../common/MetricCard';
import { StatusBadge } from '../common/Badges';
import { UnavailableState } from '../common/UnavailableState';
import { EmptyState } from '../common/EmptyState';
import { LoadingSkeleton } from '../common/LoadingSkeleton';
import { ChartContainer } from '../common/ChartContainer';
import {
  RELIABILITY_MATH_SPEC,
  summarizeDetectorReliability,
  classifyCalibrationState
} from '../../utils/mlGovernance';

const EMPTY_CONFIG = Object.freeze({});

export function ReliabilityCalibrationPanel({
  reliabilityPayload,
  reliabilityError,
  isLoading,
  onRefresh
}) {
  const config = reliabilityPayload?.config ?? EMPTY_CONFIG;
  const detectors = useMemo(
    () => (Array.isArray(reliabilityPayload?.detectors) ? reliabilityPayload.detectors : []),
    [reliabilityPayload]
  );

  const selectedDetector = detectors[0] || null;
  const relSummary = useMemo(
    () => (selectedDetector ? summarizeDetectorReliability(selectedDetector, config) : null),
    [selectedDetector, config]
  );
  const calState = useMemo(
    () => classifyCalibrationState(selectedDetector?.calibration),
    [selectedDetector]
  );

  const diagramData = useMemo(() => {
    if (!calState.isAvailable || calState.bins.length === 0) return [];
    return calState.bins.map((b) => ({
      predicted: Number((b.mean_predicted_confidence ?? 0).toFixed(4)),
      observed: Number((b.observed_tp_proportion ?? 0).toFixed(4)),
      perfect: Number((b.mean_predicted_confidence ?? 0).toFixed(4)),
      count: b.count
    }));
  }, [calState]);

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Adaptive Detector Reliability & Confidence Calibration"
        subtitle="Backend-authoritative Beta-Bernoulli reliability and diagnostic calibration from GET /api/v1/governance/detector-reliability?include_calibration=true."
        actions={
          <button
            type="button"
            onClick={onRefresh}
            disabled={isLoading}
            className="px-3 py-1.5 rounded-lg bg-soc-surface hover:bg-soc-panel text-xs font-mono text-soc-text-main border border-soc-border flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--soc-focus)]"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-500 ${isLoading ? 'animate-spin motion-reduce:animate-none' : ''}`} />
            Refresh Reliability
          </button>
        }
      />

      {/* Advisory & Mathematical Model Disclosure */}
      <div className="p-4 rounded-xl bg-soc-card border border-soc-border space-y-3">
        <div className="flex items-start gap-2.5 text-xs">
          <Info className="w-4 h-4 text-cyan-500 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <div className="font-mono font-semibold text-soc-text-main">
              {RELIABILITY_MATH_SPEC.formulaVersion} (Advisory Demotion Only)
            </div>
            <p className="text-soc-text-secondary">{RELIABILITY_MATH_SPEC.advisoryOnlyNote}</p>
          </div>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2 text-[11px] font-mono">
          {RELIABILITY_MATH_SPEC.equations.map((eq) => (
            <div key={eq} className="p-2 rounded bg-soc-panel border border-soc-border text-soc-text-main">
              {eq}
            </div>
          ))}
        </div>
        <div className="text-[11px] font-mono text-soc-text-muted flex flex-wrap gap-4">
          <span>Prior: Beta({config.prior_alpha ?? 5}, {config.prior_beta ?? 5})</span>
          <span>Half-life: {config.half_life_days ?? 30}d</span>
          <span>Min obs: {config.min_unique_observations ?? 10}</span>
          <span>Min decayed mass: {config.min_decayed_feedback_mass ?? 10}</span>
          <span>Demotion threshold: {config.demotion_min_reliability ?? 0.35}</span>
          <span>Mode: {config.governance_mode ?? 'advisory'}</span>
        </div>
      </div>

      {/* Shared-Token Assurance Limitation */}
      <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/40 flex items-start gap-2.5 text-xs">
        <ShieldAlert className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
        <span className="text-soc-text-secondary">
          <strong className="font-mono text-amber-700 dark:text-amber-300">SHARED_TOKEN_PRINCIPAL Limitation:</strong>{' '}
          Feedback authenticated via shared operator or admin credentials cannot cryptographically verify distinct human reviewers.
        </span>
      </div>

      {isLoading && !reliabilityPayload && !reliabilityError ? (
        <LoadingSkeleton count={3} type="card" />
      ) : reliabilityError ? (
        <UnavailableState
          title="Detector Reliability Unavailable"
          statusCode="RELIABILITY_UNAVAILABLE"
          reason={reliabilityError.message || 'Unable to query detector reliability.'}
          actionLabel="Retry"
          onAction={onRefresh}
        />
      ) : detectors.length === 0 ? (
        <EmptyState
          title="Zero Operational Feedback Records"
          description="No operational detector feedback has been adjudicated yet. Prior-only baseline is Beta(5,5) = 0.50; diagnostic calibration is CALIBRATION_UNAVAILABLE."
        />
      ) : (
        <div className="space-y-6">
          {/* Detector Summary Metrics */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <MetricCard
              title="Posterior Reliability (H)"
              value={typeof selectedDetector.reliability_estimate === 'number' ? selectedDetector.reliability_estimate.toFixed(4) : null}
              subtitle={relSummary?.isPriorOnly ? 'PRIOR-ONLY ESTIMATE (0 adjudicated)' : `Status: ${relSummary?.status}`}
              tone={relSummary?.advisoryDemotion ? 'danger' : 'info'}
            />
            <MetricCard
              title="Effective Sample Size (n_eff)"
              value={typeof selectedDetector.effective_sample_size === 'number' ? selectedDetector.effective_sample_size.toFixed(2) : null}
              subtitle={`Decayed mass: ${typeof selectedDetector.total_decayed_feedback_mass === 'number' ? selectedDetector.total_decayed_feedback_mass.toFixed(2) : 'Unavailable'}`}
              tone="info"
            />
            <MetricCard
              title="Eligible Independent Feedback"
              value={selectedDetector.independent_evidence_count ?? null}
              subtitle={`TP: ${selectedDetector.raw_tp_count ?? 0} | FP: ${selectedDetector.raw_fp_count ?? 0} | Overlap excl: ${selectedDetector.overlap_excluded_count ?? 0}`}
              tone="success"
            />
            <MetricCard
              title="95% Beta Credible Interval"
              value={
                selectedDetector.credible_interval_95
                  ? `[${Number(selectedDetector.credible_interval_95.lower).toFixed(3)}, ${Number(selectedDetector.credible_interval_95.upper).toFixed(3)}]`
                  : null
              }
              subtitle={relSummary?.advisoryDemotion ? 'ADVISORY DEMOTION RECOMMENDED' : 'Within advisory threshold'}
              tone={relSummary?.advisoryDemotion ? 'warning' : 'neutral'}
            />
          </div>

          {/* Detectors Table */}
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border overflow-x-auto">
            <table className="w-full text-left text-xs font-mono tabular-nums">
              <thead>
                <tr className="border-b border-soc-border text-soc-text-muted">
                  <th className="py-2 pr-3">Detector / Revision</th>
                  <th className="py-2 px-3">OS / Model</th>
                  <th className="py-2 px-3">TP / FP / Conflicting</th>
                  <th className="py-2 px-3">Mass / n_eff</th>
                  <th className="py-2 px-3">Reliability</th>
                  <th className="py-2 pl-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {detectors.map((d) => {
                  const sum = summarizeDetectorReliability(d, config);
                  return (
                    <tr key={d.detector_key}>
                      <td className="py-2.5 pr-3">
                        <div className="font-semibold text-soc-text-main">{d.identity?.detector_id || d.detector_key}</div>
                        <div className="text-[11px] text-soc-text-muted">{d.identity?.detector_revision || 'Unavailable'}</div>
                      </td>
                      <td className="py-2.5 px-3 text-soc-text-secondary">
                        <div>{d.identity?.os || 'Unknown'}</div>
                        <div className="text-[11px] text-soc-text-muted">{d.identity?.model_identity || 'Rule-based'}</div>
                      </td>
                      <td className="py-2.5 px-3 text-soc-text-secondary">
                        {d.raw_tp_count ?? 0} / {d.raw_fp_count ?? 0} / {d.conflicting_overlap_count ?? 0}
                      </td>
                      <td className="py-2.5 px-3 text-soc-text-secondary">
                        {(d.total_decayed_feedback_mass ?? 0).toFixed(2)} / {(d.effective_sample_size ?? 0).toFixed(2)}
                      </td>
                      <td className="py-2.5 px-3 font-bold text-soc-text-main">
                        {typeof d.reliability_estimate === 'number' ? d.reliability_estimate.toFixed(4) : 'Unavailable'}
                      </td>
                      <td className="py-2.5 pl-3">
                        <StatusBadge status={sum.status} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Confidence Calibration Section */}
          <div className="space-y-4">
            <SectionHeader
              title="Confidence Calibration Diagnostics"
              subtitle="Conditional on analyst-adjudicated emitted alerts only; does not establish full-population attack probability calibration."
            />

            {!calState.isAvailable ? (
              <UnavailableState
                title={`Calibration Not Ready (${calState.state})`}
                statusCode={calState.state}
                reason={`Sample count: ${calState.sampleCount} (minimum required: ${calState.minSamplesRequired ?? 'N/A'}). ECE and Brier score are unavailable and never displayed as zero.`}
              />
            ) : (
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="grid grid-cols-2 gap-4">
                  <MetricCard title="Calibration Samples" value={calState.sampleCount} subtitle="Overlap-deduplicated" tone="info" />
                  <MetricCard title="Expected Calibration Error (ECE)" value={calState.ece !== null ? calState.ece.toFixed(4) : null} subtitle="Lower is better" tone="info" />
                  <MetricCard title="Brier Score" value={calState.brierScore !== null ? calState.brierScore.toFixed(4) : null} subtitle="Proper scoring rule" tone="info" />
                  <MetricCard
                    title="Mean Conf vs Observed TP"
                    value={calState.meanPredictedConfidence !== null ? `${calState.meanPredictedConfidence.toFixed(3)} / ${calState.observedTpProportion?.toFixed(3)}` : null}
                    subtitle="Selected alerts only"
                    tone="neutral"
                  />
                </div>

                <ChartContainer
                  title="Reliability Diagram (Emitted Alerts Only)"
                  subtitle="Non-empty backend confidence bins vs observed TP proportion"
                >
                  <div className="h-56 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <ComposedChart data={diagramData} margin={{ top: 10, right: 16, left: 0, bottom: 10 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="var(--soc-border)" />
                        <XAxis dataKey="predicted" type="number" domain={[0, 1]} tick={{ fill: 'var(--soc-text-secondary)', fontSize: 11 }} />
                        <YAxis type="number" domain={[0, 1]} tick={{ fill: 'var(--soc-text-secondary)', fontSize: 11 }} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: 'var(--soc-card)',
                            borderColor: 'var(--soc-border)',
                            color: 'var(--soc-text-main)',
                            fontSize: '12px'
                          }}
                        />
                        <Line dataKey="perfect" stroke="#94a3b8" strokeDasharray="4 4" dot={false} name="Ideal" />
                        <Scatter dataKey="observed" fill="#06b6d4" name="Observed TP Fraction" />
                      </ComposedChart>
                    </ResponsiveContainer>
                  </div>
                </ChartContainer>
              </div>
            )}

            <div className="p-3 rounded-lg bg-soc-panel border border-soc-border text-[11px] text-soc-text-muted flex items-start gap-2">
              <AlertTriangle className="w-3.5 h-3.5 text-amber-500 shrink-0 mt-0.5" />
              <span>{selectedDetector.calibration?.sample_selection_limitation || 'Conditional on analyst-adjudicated emitted alerts only.'}</span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
