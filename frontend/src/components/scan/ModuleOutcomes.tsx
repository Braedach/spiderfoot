import { useQuery } from '@tanstack/react-query';
import { scanApi, type ModuleOutcome } from '../../lib/api';

/** When a used-up quota comes back, in the reader's own time zone. */
function resetTime(iso?: string): string {
  const when = iso ? new Date(iso) : null;
  if (!when || Number.isNaN(when.getTime())) return 'the provider did not say when the quota resets';
  return `quota resets ${when.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}`;
}

function SourceLine({ item }: { item: ModuleOutcome }) {
  const notes = [
    item.state === 'partial' ? 'checked in part' : '',
    item.reason === 'quota' ? resetTime(item.resets_at) : '',
    item.reason === 'key-missing' ? '' : item.detail ?? '',
  ].filter(Boolean);
  return (
    <li className="text-xs text-dark-300">
      <span className="text-foreground">{item.source}</span> <span className="text-dark-500 font-mono">{item.module}</span>
      {notes.length > 0 && <span className="block text-dark-400 break-words">{notes.join('. ')}</span>}
    </li>
  );
}

/** The sources a scan did not fully check, grouped by why, so that "stopped" is never read as "found nothing". */
export default function ModuleOutcomes({ scanId, isRunning }: { scanId: string; isRunning: boolean }) {
  const { data } = useQuery({
    queryKey: ['scan-modules', scanId, isRunning],
    queryFn: ({ signal }) => scanApi.modules(scanId, signal),
    enabled: !!scanId,
    refetchInterval: isRunning ? 15000 : false,
  });
  const modules = data?.modules ?? [];
  if (modules.length === 0) return null;                    // a scan made before this was recorded

  const groups = new Map<string, ModuleOutcome[]>();
  modules.filter((m) => m.reason).forEach((m) => groups.set(m.reason!, [...(groups.get(m.reason!) ?? []), m]));
  // What a person can act on comes first; modules without a key are the usual case and come last, folded
  const order = ['quota', 'rate-limited', 'own-limit', 'key-refused', 'refused', 'key-or-quota', 'unreachable', 'timed-out', 'tool-failed', 'module-error', 'stopped', 'not-started', 'not-set-up', 'key-missing'];
  const sorted = [...groups.entries()].sort(([a], [b]) => order.indexOf(a) - order.indexOf(b));
  const ran = modules.length - modules.filter((m) => m.reason).length;

  return (
    <div className="card">
      <h3 className="text-sm font-semibold text-foreground">Sources not fully checked</h3>
      <p className="text-xs text-dark-400 mt-1 mb-4">
        {ran} of {modules.length} modules {isRunning ? 'have had no trouble so far' : 'finished their work'}.
        {sorted.length > 0 && ' Finding nothing from the sources below does not mean there is nothing.'}
      </p>
      <div className="space-y-3">
        {sorted.map(([reason, items]) => (
          <details key={reason} open={reason !== 'key-missing' && reason !== 'not-set-up'}>
            <summary className="cursor-pointer text-sm text-foreground">
              {items[0].reason_title} ({items.length}) <span className="text-xs text-dark-400">{items[0].reason_meaning}</span>
            </summary>
            <ul className="mt-2 ml-4 space-y-2">
              {items.map((item) => <SourceLine key={item.module} item={item} />)}
            </ul>
          </details>
        ))}
      </div>
    </div>
  );
}
