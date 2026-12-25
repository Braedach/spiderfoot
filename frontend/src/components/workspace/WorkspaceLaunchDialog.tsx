import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Loader2, Radar } from 'lucide-react';
import { workspaceApi, type WorkspaceLaunchResult } from '../../lib/api';
import { getErrorMessage } from '../../lib/errors';
import { ModalShell } from '../ui';

interface Props {
  workspaceId: string;
  onClose: () => void;
  /** Called when at least one scan started. */
  onStarted: (result: WorkspaceLaunchResult) => void;
}

/** Start a scan for each chosen target. Each runs the search New Scan would use for that kind of target. */
export default function WorkspaceLaunchDialog({ workspaceId, onClose, onStarted }: Props) {
  const [scope, setScope] = useState<'external' | 'internal'>('external');
  const [unticked, setUnticked] = useState<Set<string>>(new Set());
  const [authorised, setAuthorised] = useState(false);

  const { data, isLoading, isError } = useQuery({
    queryKey: ['workspace-launch-plan', workspaceId, scope],
    queryFn: ({ signal }) => workspaceApi.launchPlan(workspaceId, scope, signal),
    staleTime: 0,
  });
  const targets = data?.targets ?? [];
  const max = data?.max_targets ?? 20;
  const chosen = targets.filter((t) => t.profile && !unticked.has(t.target_id));
  const active = chosen.filter((t) => t.requires_authorisation);

  const launch = useMutation({
    mutationFn: () => workspaceApi.multiScan(workspaceId, {
      target_ids: chosen.map((t) => t.target_id),
      scope,
      ...(active.length > 0 ? { authorised_to_test: authorised } : {}),
    }),
    onSuccess: (r) => { if (r.started.length > 0) onStarted(r); },
  });
  const failed = launch.data?.failed ?? [];

  const toggle = (id: string) => {
    setAuthorised(false);   // the confirmation is about the targets that were ticked
    setUnticked((prev) => { const n = new Set(prev); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  };

  return (
    <ModalShell title="Launch Scans" onClose={onClose}>
      <p className="text-sm text-dark-400 mb-3">
        One scan starts for each ticked target, using the search for that kind of target, and is added to this workspace.
      </p>

      <div className="flex items-center gap-2 text-sm mb-3" role="radiogroup" aria-label="Where the targets are">
        {(['external', 'internal'] as const).map((s) => (
          <button
            key={s} type="button" role="radio" aria-checked={scope === s}
            className={`px-3 py-1 rounded-lg border ${scope === s ? 'border-spider-600 bg-spider-600/20 text-foreground' : 'border-dark-600 text-dark-400'}`}
            onClick={() => { setScope(s); setAuthorised(false); }}
          >
            {s === 'external' ? 'External (internet)' : 'Internal (this network)'}
          </button>
        ))}
      </div>

      {isLoading && <p className="text-dark-400 text-sm py-4 text-center">Loading targets...</p>}
      {isError && <p className="text-red-400 text-sm py-4 text-center">Could not work out what to run. Close and try again.</p>}

      <div className="space-y-2 max-h-[300px] overflow-y-auto mb-3">
        {targets.map((t) => (
          <label key={t.target_id} className="flex items-center gap-3 p-3 bg-dark-700/50 rounded-lg cursor-pointer">
            <input
              type="checkbox" className="accent-spider-500 flex-shrink-0"
              checked={!!t.profile && !unticked.has(t.target_id)} disabled={!t.profile}
              onChange={() => toggle(t.target_id)}
            />
            <span className="min-w-0 flex-1">
              <span className="block text-sm text-foreground font-mono truncate">{t.value}</span>
              <span className="block text-xs text-dark-500">
                {t.profile ? `${t.search} search · ${t.module_count} modules` : 'No search for this kind of target'}
                {t.requires_authorisation ? ' · tests the target actively' : ''}
              </span>
            </span>
          </label>
        ))}
      </div>

      {active.length > 0 && (
        <label className="flex items-start gap-3 p-3 mb-3 rounded-lg border border-amber-500/40 bg-amber-500/10 text-sm cursor-pointer">
          <input type="checkbox" className="mt-1" checked={authorised} onChange={(e) => setAuthorised(e.target.checked)} />
          <span>
            <strong>I am authorised to test these targets:</strong> {active.map((t) => t.value).join(', ')}. These scans
            probe them for weaknesses (port scans, web and TLS probes).
            {scope === 'internal' && ' Internal scans also test the private addresses that the targets\' names lead to, and other sites may share those addresses, for example behind a reverse proxy.'}
          </span>
        </label>
      )}

      {chosen.length > max && <p className="text-xs text-amber-400 mb-2">Choose at most {max} targets at a time.</p>}
      {launch.isError && <p className="text-sm text-red-400 mb-2">{getErrorMessage(launch.error, 'Could not start the scans')}</p>}
      {failed.map((f) => <p key={f.target_id} className="text-sm text-red-400 mb-1">{f.value}: {f.error}</p>)}

      <div className="flex justify-end gap-3">
        <button className="btn-secondary" onClick={onClose}>Cancel</button>
        <button
          className="btn-primary flex items-center gap-2"
          disabled={chosen.length === 0 || chosen.length > max || launch.isPending || (active.length > 0 && !authorised)}
          onClick={() => launch.mutate()}
        >
          {launch.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Radar className="h-4 w-4" />}
          Start {chosen.length} scan{chosen.length !== 1 ? 's' : ''}
        </button>
      </div>
    </ModalShell>
  );
}
