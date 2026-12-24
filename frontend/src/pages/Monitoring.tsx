/**
 * Monitoring page: the domains SpiderFoot watches, and what changed on them.
 *
 * `/monitoring` lists the domains; `/monitoring?domain=example.com` shows one with its changes and hosts.
 */
import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { clsx } from 'clsx';
import {
  Eye, PlusCircle, RefreshCw, Pause, Play, Trash2, ArrowLeft, ArrowRight, AlertTriangle, Loader2, BellRing,
  Plus, Minus, RotateCcw, MoveRight, Globe,
} from 'lucide-react';
import {
  monitorApi, notificationApi, formatEpoch, type MonitoredDomain, type DomainChange, type MonitoredHost,
} from '../lib/api';
import { useAuthStore } from '../lib/auth';
import { getErrorMessage } from '../lib/errors';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { timeAgo } from '../components/NotificationCenter';
import {
  PageHeader, EmptyState, TableSkeleton, ConfirmDialog, Toast, ModalShell, Tooltip, SearchInput, InfoNote,
  type ToastType,
} from '../components/ui';

const INTERVALS = [
  { hours: 6, label: 'Every 6 hours' }, { hours: 12, label: 'Every 12 hours' }, { hours: 24, label: 'Every day' },
  { hours: 72, label: 'Every 3 days' }, { hours: 168, label: 'Every week' },
];

const CHANGES: Record<DomainChange['kind'], { label: string; icon: typeof Plus; badge: string }> = {
  new: { label: 'New', icon: Plus, badge: 'badge-low' },
  gone: { label: 'Gone', icon: Minus, badge: 'badge-medium' },
  back: { label: 'Back', icon: RotateCcw, badge: 'badge-success' },
  moved: { label: 'Moved', icon: MoveRight, badge: 'badge-high' },
};

const HOSTS_SHOWN = 100;

function until(epoch: number): string {
  const minutes = Math.round((epoch * 1000 - Date.now()) / 60000);
  if (minutes < 2) return 'in a moment';
  if (minutes < 60) return `in ${minutes} min`;
  if (minutes < 48 * 60) return `in ${Math.round(minutes / 60)} h`;
  return `in ${Math.round(minutes / 1440)} days`;
}

function DomainState({ d }: { d: MonitoredDomain }) {
  if (d.checking_since) {
    return <span className="badge badge-running"><Loader2 className="h-3 w-3 animate-spin" /> Checking</span>;
  }
  if (d.failures > 0) {
    return <Tooltip content={d.last_error}><span className="badge badge-critical">Last check failed</span></Tooltip>;
  }
  if (!d.enabled) return <span className="badge badge-info">Paused</span>;
  return <span className="badge badge-success">Watching</span>;
}

export default function MonitoringPage() {
  useDocumentTitle('Monitoring');
  const queryClient = useQueryClient();
  const [params, setParams] = useSearchParams();
  const selected = params.get('domain') ?? '';
  const [toast, setToast] = useState<{ type: ToastType; message: string } | null>(null);
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState('');
  const canEdit = useAuthStore((s) => !s.authRequired || s.hasPermission('schedule:update'));
  const canRemove = useAuthStore((s) => !s.authRequired || s.hasPermission('scan:delete'));

  const list = useQuery({
    queryKey: ['monitor', 'domains'],
    queryFn: ({ signal }) => monitorApi.list(signal),
    refetchInterval: (q) => (q.state.data?.some((d) => d.checking_since) ? 4000 : 60_000),
  });
  const domains = list.data ?? [];
  const current = domains.find((d) => d.domain === selected);

  const refresh = () => queryClient.invalidateQueries({ queryKey: ['monitor'] });
  const fail = (fallback: string) => (e: unknown) => setToast({ type: 'error', message: getErrorMessage(e, fallback) });

  const check = useMutation({
    mutationFn: monitorApi.check, onSuccess: refresh, onError: fail('The check could not be started'),
  });
  const update = useMutation({
    mutationFn: ({ domain, ...data }: { domain: string; enabled?: boolean; interval_hours?: number }) => monitorApi.update(domain, data),
    onSuccess: refresh, onError: fail('The change could not be saved'),
  });
  const remove = useMutation({
    mutationFn: monitorApi.remove,
    onSuccess: (_r, domain) => {
      refresh();
      setRemoving('');
      if (domain === selected) setParams({});
      setToast({ type: 'success', message: `${domain} is no longer watched` });
    },
    onError: fail('The domain could not be removed'),
  });

  const actions = (d: MonitoredDomain) => (
    <div className="flex items-center gap-1 justify-end">
      {canEdit && (
        <>
          <Tooltip content="Check now">
            <button className="btn-icon" aria-label={`Check ${d.domain} now`} disabled={!!d.checking_since || check.isPending}
              onClick={() => check.mutate(d.domain)}>
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </Tooltip>
          <Tooltip content={d.enabled ? 'Pause' : 'Resume'}>
            <button className="btn-icon" aria-label={`${d.enabled ? 'Pause' : 'Resume'} ${d.domain}`}
              onClick={() => update.mutate({ domain: d.domain, enabled: !d.enabled })}>
              {d.enabled ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
            </button>
          </Tooltip>
        </>
      )}
      {canRemove && (
        <Tooltip content="Stop watching">
          <button className="btn-icon text-red-400 hover:text-red-300" aria-label={`Stop watching ${d.domain}`}
            onClick={() => setRemoving(d.domain)}>
            <Trash2 className="h-3.5 w-3.5" />
          </button>
        </Tooltip>
      )}
    </div>
  );

  return (
    <div className="space-y-6">
      {selected ? (
        <DomainDetail
          domain={selected} summary={current} loading={list.isLoading} canEdit={canEdit}
          actions={current && actions(current)}
          onInterval={(interval_hours) => update.mutate({ domain: selected, interval_hours })}
        />
      ) : (
        <>
          <PageHeader title="Monitoring" subtitle="Watch a domain and see when its hosts appear, disappear or move.">
            {canEdit && domains.length > 0 && (
              <button className="btn-primary" onClick={() => setAdding(true)}>
                <PlusCircle className="h-4 w-4" /> Watch a domain
              </button>
            )}
          </PageHeader>

          {list.isLoading && <TableSkeleton rows={4} cols={5} />}
          {list.isError && <p className="text-sm text-red-400">{getErrorMessage(list.error, 'The watched domains could not be loaded')}</p>}

          {list.isSuccess && domains.length === 0 && (
            <EmptyState
              icon={Eye}
              title="No domains watched yet"
              description="SpiderFoot looks for host names in public certificate logs and your past scans, and asks DNS where they are. It never contacts the hosts."
              action={canEdit ? (
                <button className="btn-primary" onClick={() => setAdding(true)}>
                  <PlusCircle className="h-4 w-4" /> Watch a domain
                </button>
              ) : undefined}
            />
          )}

          {domains.length > 0 && (
            <>
              <AlertHint />
              <div className="card overflow-x-auto animate-fade-in-up">
                <table className="w-full min-w-[44rem]">
                  <thead>
                    <tr className="border-b border-dark-700/60">
                      <th className="table-header">Domain</th>
                      <th className="table-header">Status</th>
                      <th className="table-header">Hosts</th>
                      <th className="table-header">Changes, 7 days</th>
                      <th className="table-header">Last check</th>
                      <th className="table-header">Next check</th>
                      <th className="table-header"><span className="sr-only">Actions</span></th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-dark-700/30">
                    {domains.map((d) => (
                      <tr key={d.domain} className="table-row">
                        <td className="table-cell">
                          <Link to={`/monitoring?domain=${encodeURIComponent(d.domain)}`} className="font-medium text-foreground hover:text-spider-400">
                            {d.domain}
                          </Link>
                        </td>
                        <td className="table-cell whitespace-nowrap"><DomainState d={d} /></td>
                        <td className="table-cell tabular-nums text-dark-300">{d.baseline ? d.hosts : '—'}</td>
                        <td className="table-cell tabular-nums">
                          {d.recent_changes > 0
                            ? <span className="font-semibold text-foreground">{d.recent_changes}</span>
                            : <span className="text-dark-500">{d.baseline ? 'None' : '—'}</span>}
                        </td>
                        <td className="table-cell text-xs text-dark-400 whitespace-nowrap">{d.last_check ? timeAgo(d.last_check * 1000) : 'Not yet'}</td>
                        <td className="table-cell text-xs text-dark-400 whitespace-nowrap">{d.enabled ? until(d.next_check) : '—'}</td>
                        <td className="table-cell">{actions(d)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <LatestChanges />
            </>
          )}
        </>
      )}

      {adding && (
        <AddDomain
          onClose={() => setAdding(false)}
          onAdded={(d) => {
            setAdding(false);
            refresh();
            setToast({ type: 'success', message: `Watching ${d.domain}. The first check is running` });
          }}
        />
      )}
      <ConfirmDialog
        open={!!removing}
        title={`Stop watching ${removing}?`}
        message="Its list of hosts and its history of changes are deleted. Scans are not affected."
        confirmLabel="Stop watching"
        danger
        onConfirm={() => remove.mutate(removing)}
        onCancel={() => setRemoving('')}
      />
      {toast && <Toast type={toast.type} message={toast.message} onClose={() => setToast(null)} />}
    </div>
  );
}

/** Offers a rule while none covers watched domains: without one, a change only shows here and on the bell. */
function AlertHint() {
  const { data: rules } = useQuery({
    queryKey: ['notifications', 'rules'], queryFn: ({ signal }) => notificationApi.rules(signal),
  });
  if (!rules || rules.some((r) => r.enabled && r.destinations.length > 0 && r.events.includes('domain.changed'))) return null;
  return (
    <InfoNote>
      <p>
        Changes show here and on the bell.{' '}
        <Link to="/notifications" className="text-spider-400 hover:underline inline-flex items-center gap-1">
          <BellRing className="h-3 w-3" /> Set up a message
        </Link>{' '}
        to hear about them by email, chat or phone.
      </p>
    </InfoNote>
  );
}

function ChangeList({ changes, showDomain }: { changes: DomainChange[]; showDomain?: boolean }) {
  return (
    <ul className="divide-y divide-dark-700/30">
      {changes.map((c) => {
        const cfg = CHANGES[c.kind];
        return (
          <li key={c.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5">
            <span className={clsx('badge w-20 justify-center', cfg.badge)}><cfg.icon className="h-3 w-3" /> {cfg.label}</span>
            <span className="font-mono text-sm text-foreground break-all">{c.hostname}</span>
            <span className="text-xs text-dark-400 font-mono flex flex-wrap items-center gap-1 break-all">
              {c.kind === 'moved' && <>{c.old.join(', ')} <ArrowRight className="h-3 w-3" aria-label="to" /> </>}
              {c.kind === 'gone' ? `was ${c.old.join(', ')}` : c.new.join(', ')}
            </span>
            <span className="ml-auto text-xs text-dark-500 whitespace-nowrap" title={formatEpoch(c.detected)}>
              {showDomain && <Link to={`/monitoring?domain=${encodeURIComponent(c.domain)}`} className="hover:text-spider-400">{c.domain}</Link>}
              {showDomain && ' · '}{timeAgo(c.detected * 1000)}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

function LatestChanges() {
  const { data } = useQuery({
    queryKey: ['monitor', 'changes'], queryFn: ({ signal }) => monitorApi.changes(20, signal), refetchInterval: 60_000,
  });
  if (!data) return null;
  return (
    <section className="card animate-fade-in-up">
      <h2 className="text-sm font-semibold text-foreground mb-2">Latest changes</h2>
      {data.length > 0
        ? <ChangeList changes={data} showDomain />
        : <p className="text-sm text-dark-400">Nothing has changed since the first checks.</p>}
    </section>
  );
}

function DomainDetail({ domain, summary, loading, canEdit, actions, onInterval }: {
  domain: string; summary?: MonitoredDomain; loading: boolean; canEdit: boolean; actions?: React.ReactNode;
  onInterval: (hours: number) => void;
}) {
  const [search, setSearch] = useState('');
  const [all, setAll] = useState(false);
  const { data, isError, error } = useQuery({
    queryKey: ['monitor', 'domain', domain, summary?.last_check, summary?.checking_since],
    queryFn: ({ signal }) => monitorApi.get(domain, signal),
    enabled: !!summary,
    placeholderData: (previous) => previous,
  });
  const back = (
    <Link to="/monitoring" className="inline-flex items-center gap-1.5 text-sm text-dark-400 hover:text-foreground">
      <ArrowLeft className="h-4 w-4" /> All watched domains
    </Link>
  );
  if (!summary) {
    return loading ? <TableSkeleton rows={4} cols={4} /> : (
      <div className="space-y-6">{back}<EmptyState icon={Globe} title={`${domain} is not watched`} description="It may have been removed." /></div>
    );
  }
  const q = search.trim().toLowerCase();
  const hosts: MonitoredHost[] = (data?.host_list ?? []).filter((h) => !q || h.hostname.includes(q) || h.addresses.some((a) => a.includes(q)));
  const shown = all ? hosts : hosts.slice(0, HOSTS_SHOWN);
  const known = INTERVALS.some((i) => i.hours === summary.interval_hours);

  return (
    <div className="space-y-6">
      {back}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-3 animate-fade-in">
        <h1 className="text-2xl font-bold text-foreground tracking-tight break-all">{domain}</h1>
        <DomainState d={summary} />
        <div className="ml-auto flex items-center gap-2">
          <label htmlFor="interval" className="sr-only">How often to check</label>
          <select id="interval" className="input-field w-auto py-1.5 pr-10" value={summary.interval_hours} disabled={!canEdit}
            onChange={(e) => onInterval(Number(e.target.value))}>
            {!known && <option value={summary.interval_hours}>Every {summary.interval_hours} hours</option>}
            {INTERVALS.map((i) => <option key={i.hours} value={i.hours}>{i.label}</option>)}
          </select>
          {actions}
        </div>
      </div>
      <p className="text-sm text-dark-400 !mt-2">
        {summary.last_check ? `Last checked ${timeAgo(summary.last_check * 1000)}` : 'Not checked yet'}
        {summary.enabled && !summary.checking_since && `, next check ${until(summary.next_check)}`}
      </p>

      {summary.failures > 0 && (
        <p role="alert" className="flex items-start gap-2 text-sm text-red-400">
          <AlertTriangle className="h-4 w-4 mt-0.5 flex-shrink-0" />
          {summary.last_error}. {summary.failures > 1 && `${summary.failures} checks in a row have failed. `}The hosts below are from the last check that worked.
        </p>
      )}
      {!summary.failures && summary.warning && (
        <p className="flex items-start gap-2 text-sm text-yellow-500">
          <AlertTriangle className="h-4 w-4 mt-0.5 flex-shrink-0" />{summary.warning}.
        </p>
      )}
      {isError && <p className="text-sm text-red-400">{getErrorMessage(error, 'This domain could not be loaded')}</p>}

      {data && !data.baseline && (
        <div className="card text-sm text-dark-300">
          {summary.checking_since
            ? 'The first check is running. It can take a few minutes. It notes which hosts exist; changes are counted from then on.'
            : 'No check has worked yet, so there is nothing to show.'}
        </div>
      )}
      {data?.baseline && (
        <>
          <section className="card animate-fade-in-up">
            <h2 className="text-sm font-semibold text-foreground mb-2">Changes</h2>
            {data.changes.length > 0
              ? <div className="max-h-96 overflow-y-auto pr-2"><ChangeList changes={data.changes} /></div>
              : <p className="text-sm text-dark-400">Nothing has changed since {formatEpoch(data.baseline)}.</p>}
          </section>
          <section className="card animate-fade-in-up">
            <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
              <h2 className="text-sm font-semibold text-foreground">Hosts ({data.hosts})</h2>
              <div className="w-full sm:w-72">
                <SearchInput value={search} onChange={setSearch} placeholder="Find a host or address" />
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[44rem]">
                <thead>
                  <tr className="border-b border-dark-700/60">
                    <th className="table-header">Host</th><th className="table-header">Addresses</th>
                    <th className="table-header">First seen</th><th className="table-header">Last seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-dark-700/30">
                  {shown.map((h) => (
                    <tr key={h.hostname} className={clsx('table-row', !h.up && 'opacity-60')}>
                      <td className="table-cell font-mono text-foreground break-all">
                        {h.hostname} {!h.up && <span className="badge badge-medium ml-1 font-sans">Gone</span>}
                      </td>
                      <td className="table-cell font-mono text-xs text-dark-300 break-all">{h.addresses.join(', ')}</td>
                      <td className="table-cell text-xs text-dark-400 whitespace-nowrap">{formatEpoch(h.first_seen)}</td>
                      <td className="table-cell text-xs text-dark-400 whitespace-nowrap">{formatEpoch(h.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {hosts.length === 0 && <p className="text-sm text-dark-400 pt-3">No host matches.</p>}
            {hosts.length > shown.length && (
              <button className="btn-ghost mt-3" onClick={() => setAll(true)}>Show all {hosts.length}</button>
            )}
          </section>
        </>
      )}
    </div>
  );
}

function AddDomain({ onClose, onAdded }: { onClose: () => void; onAdded: (d: MonitoredDomain) => void }) {
  const [domain, setDomain] = useState('');
  const [hours, setHours] = useState(24);
  const add = useMutation({ mutationFn: monitorApi.add, onSuccess: onAdded });
  return (
    <ModalShell title="Watch a domain" onClose={onClose}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); add.mutate({ domain: domain.trim(), interval_hours: hours }); }}>
        <div>
          <label htmlFor="watch-domain" className="block text-sm font-medium text-dark-300 mb-1">Domain</label>
          <input id="watch-domain" className="input-field" autoFocus value={domain} onChange={(e) => setDomain(e.target.value)}
            placeholder="example.com" autoComplete="off" spellCheck={false} required />
          <p className="mt-1 text-xs text-dark-500">Every host under it is included, such as www.example.com.</p>
        </div>
        <div>
          <label htmlFor="watch-interval" className="block text-sm font-medium text-dark-300 mb-1">Check</label>
          <select id="watch-interval" className="input-field" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            {INTERVALS.map((i) => <option key={i.hours} value={i.hours}>{i.label}</option>)}
          </select>
        </div>
        <p className="text-xs text-dark-400">
          The first check starts now and notes what is there. The domain's name is sent to crt.sh (a public certificate log) and to DNS; the hosts are not contacted.
        </p>
        {add.isError && <p role="alert" className="text-sm text-red-400">{getErrorMessage(add.error, 'The domain could not be added')}</p>}
        <div className="flex justify-end gap-3">
          <button type="button" className="btn-secondary" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn-primary" disabled={!domain.trim() || add.isPending}>
            {add.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Eye className="h-4 w-4" />} Watch
          </button>
        </div>
      </form>
    </ModalShell>
  );
}
