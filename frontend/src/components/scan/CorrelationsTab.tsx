import { memo } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { scanApi, formatEpoch, type ScanCorrelation, type ScanEvent } from '../../lib/api';
import { AlertTriangle, Shield, Info, Loader2, RefreshCw } from 'lucide-react';
import { TableSkeleton, EmptyState, Expandable } from '../ui';

const RESULTS_SHOWN = 100;

/** The results a correlation was made from; loaded when the correlation is opened. */
function AffectedResults({ scanId, correlationId }: { scanId: string; correlationId: string }) {
  const { data, isLoading, isError } = useQuery({
    queryKey: ['scan-correlation-events', scanId, correlationId],
    queryFn: ({ signal }) => scanApi.events(scanId, { correlation_id: correlationId, limit: RESULTS_SHOWN }, signal),
  });
  if (isLoading) return <TableSkeleton rows={2} cols={3} />;
  if (isError) return <p className="text-xs text-dark-500">The affected results could not be loaded.</p>;
  const events: ScanEvent[] = data?.events ?? [];
  if (events.length === 0) return <p className="text-xs text-dark-500">No results are linked to this correlation.</p>;
  return (
    <div className="overflow-auto max-h-72">
      <table className="w-full">
        <thead className="sticky top-0 bg-dark-800">
          <tr className="border-b border-dark-700/60">
            <th className="table-header">Affected result</th>
            <th className="table-header">Type</th>
            <th className="table-header">Module</th>
            <th className="table-header text-right">Time</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-dark-700/30">
          {events.map((e) => (
            <tr key={e.hash} className="table-row">
              <td className="table-cell font-mono text-xs text-dark-200 break-all max-w-md">
                <span className="line-clamp-3">{e.data}</span>
              </td>
              <td className="table-cell text-dark-400 text-xs">{e.type}</td>
              <td className="table-cell text-dark-400 text-xs whitespace-nowrap">{e.module?.replace('sfp_', '')}</td>
              <td className="table-cell text-right text-dark-500 text-xs whitespace-nowrap">{formatEpoch(e.generated)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {(data?.total ?? 0) > events.length && (
        <p className="text-xs text-dark-500 mt-2">Showing {events.length} of {data?.total}.</p>
      )}
    </div>
  );
}

function CorrelationsTab({ scanId }: { scanId: string }) {
  const queryClient = useQueryClient();

  const { data, isLoading } = useQuery({
    queryKey: ['scan-correlations', scanId],
    queryFn: ({ signal }) => scanApi.correlations(scanId, signal),
  });

  const runMut = useMutation({
    mutationFn: () => scanApi.runCorrelations(scanId),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['scan-correlations', scanId] }),
    onError: (err: Error) => {
      console.error('Failed to run correlations:', err);
    },
  });

  const correlations: ScanCorrelation[] = data?.correlations ?? [];

  const riskIcon = (risk: string) => {
    const r = risk?.toLowerCase();
    if (r === 'high' || r === 'critical') return <AlertTriangle className="h-4 w-4 corr-text-critical" />;
    if (r === 'medium') return <Info className="h-4 w-4 corr-text-medium" />;
    if (r === 'low') return <Shield className="h-4 w-4 corr-text-low" />;
    return <Info className="h-4 w-4 corr-text-info" />;
  };

  const riskBadge = (risk: string) => {
    const r = risk?.toLowerCase();
    if (r === 'high' || r === 'critical') return 'badge-critical';
    if (r === 'medium') return 'badge-medium';
    if (r === 'low') return 'badge-low';
    return 'badge-info';
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <p className="text-sm text-dark-400">{correlations.length} correlation(s) found</p>
        <button
          className="btn-secondary"
          onClick={() => runMut.mutate()}
          disabled={runMut.isPending}
        >
          {runMut.isPending ? (
            <><Loader2 className="h-4 w-4 animate-spin" /> Running...</>
          ) : (
            <><RefreshCw className="h-4 w-4" /> Run Correlations</>
          )}
        </button>
      </div>

      {isLoading ? (
        <TableSkeleton rows={5} cols={4} />
      ) : correlations.length > 0 ? (
        <div className="space-y-3">
          {correlations.map((c, i) => (
            <Expandable
              key={c.id || i}
              title={c.title || c.rule_name}
              badge={<span className={`badge ${riskBadge(c.rule_risk)}`}>{c.rule_risk}</span>}
              className="animate-fade-in"
            >
              <div className="space-y-3 pt-2">
                <div className="flex items-start gap-2">
                  {riskIcon(c.rule_risk)}
                  <div>
                    <p className="text-sm text-dark-200">{c.rule_descr}</p>
                    <p className="text-xs text-dark-500 mt-1">Rule: {c.rule_name || c.rule_id} · Events: {c.event_count}</p>
                    {c.rule_logic && (
                      <pre className="text-xs text-dark-500 mt-2 bg-dark-900/50 rounded p-2 overflow-x-auto">{c.rule_logic}</pre>
                    )}
                  </div>
                </div>
                <AffectedResults scanId={scanId} correlationId={c.id} />
              </div>
            </Expandable>
          ))}
        </div>
      ) : (
        <EmptyState
          icon={Shield}
          title="No correlations yet"
          description="Click 'Run Correlations' to analyze the scan data for patterns and insights."
          action={
            <button className="btn-primary" onClick={() => runMut.mutate()} disabled={runMut.isPending}>
              <RefreshCw className="h-4 w-4" /> Run Now
            </button>
          }
        />
      )}
    </div>
  );
}

export default memo(CorrelationsTab);
