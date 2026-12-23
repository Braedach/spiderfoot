/**
 * Notifications page: which events send a message (rules), where messages go (destinations), and what was sent.
 *
 * The form for each kind of destination comes from the server (`/notifications/kinds`).
 */
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { clsx } from 'clsx';
import {
  BellRing, Hash, MessageCircle, Users, Smartphone, Mail, Webhook, PlusCircle, Edit3, Trash2, Send, Loader2, RotateCcw,
  ListChecks, History, AlertTriangle, ChevronLeft, ChevronRight, ArrowLeft, Check,
} from 'lucide-react';
import {
  notificationApi, formatEpoch,
  type DestinationField, type DestinationKind, type DestinationValues, type NotifyDestination, type NotifyEventType,
  type NotifyRule, type NotifyRuleBody, type RiskLevel,
} from '../lib/api';
import { useAuthStore } from '../lib/auth';
import { getErrorMessage } from '../lib/errors';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { timeAgo } from '../components/NotificationCenter';
import {
  PageHeader, EmptyState, TableSkeleton, ConfirmDialog, Toast, ModalShell, Tooltip, Tabs, type ToastType,
} from '../components/ui';

type Notify = (type: ToastType, message: string) => void;
type Tab = 'rules' | 'destinations' | 'history';

const KIND_ICONS: Record<string, typeof Hash> = {
  slack: Hash, discord: MessageCircle, teams: Users, ntfy: Smartphone, email: Mail, webhook: Webhook,
};

const RISK_CHOICES: { value: RiskLevel; label: string }[] = [
  { value: '', label: 'Whatever it found' },
  { value: 'INFO', label: 'Only with correlations' },
  { value: 'LOW', label: 'Only with low risk correlations or higher' },
  { value: 'MEDIUM', label: 'Only with medium risk correlations or higher' },
  { value: 'HIGH', label: 'Only with high risk correlations' },
];

/** Starting points for a first rule. */
const PRESETS: { name: string; summary: string; rule: Partial<NotifyRuleBody> }[] = [
  { name: 'Scans that end', summary: 'Every scan that finishes, fails or is stopped', rule: { events: ['scan.finished', 'scan.failed', 'scan.stopped'] } },
  { name: 'New high risks', summary: 'A finished scan with a high risk the previous scan of the target did not have', rule: { events: ['scan.finished'], min_risk: 'HIGH', only_new: true } },
  { name: 'Watched domains', summary: 'Hosts that appear, disappear or move, and checks that keep failing', rule: { events: ['domain.changed', 'domain.check_failed'] } },
];

const BLANK_RULE: NotifyRuleBody = {
  name: '', enabled: true, events: [], min_risk: '', only_new: false, targets: [], destinations: [],
};

function Switch({ on, label, disabled, onChange }: { on: boolean; label: string; disabled?: boolean; onChange: (on: boolean) => void }) {
  return (
    <button
      type="button" role="switch" aria-checked={on} aria-label={label} disabled={disabled} onClick={() => onChange(!on)}
      className={clsx('relative h-5 w-9 flex-shrink-0 rounded-full transition-colors focus:outline-none focus:ring-2 focus:ring-spider-500/50 disabled:opacity-50',
        on ? 'bg-spider-600' : 'bg-dark-600')}
    >
      <span className={clsx('absolute left-0.5 top-0.5 h-4 w-4 rounded-full bg-white transition-transform', on && 'translate-x-4')} />
    </button>
  );
}

export default function NotificationsPage() {
  useDocumentTitle('Notifications');
  const queryClient = useQueryClient();
  const [toast, setToast] = useState<{ type: ToastType; message: string } | null>(null);
  const [tab, setTab] = useState<Tab>('rules');
  const [destination, setDestination] = useState<NotifyDestination | 'new' | null>(null);
  const [rule, setRule] = useState<NotifyRuleBody & { id?: string } | null>(null);
  const canEdit = useAuthStore((s) => !s.authRequired || s.hasPermission('notification:write'));

  const kinds = useQuery({ queryKey: ['notifications', 'kinds'], queryFn: ({ signal }) => notificationApi.kinds(signal), staleTime: Infinity });
  const destinations = useQuery({ queryKey: ['notifications', 'destinations'], queryFn: ({ signal }) => notificationApi.destinations(signal) });
  const rules = useQuery({ queryKey: ['notifications', 'rules'], queryFn: ({ signal }) => notificationApi.rules(signal) });

  const notify: Notify = (type, message) => setToast({ type, message });
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['notifications'] });
  const failed = [kinds, destinations, rules].find((q) => q.isError);
  const ready = kinds.data && destinations.data && rules.data;
  const newRule = (preset: Partial<NotifyRuleBody> = {}) =>
    setRule({ ...BLANK_RULE, destinations: destinations.data?.length === 1 ? [destinations.data[0].id] : [], ...preset });

  return (
    <div className="space-y-6">
      <PageHeader title="Notifications" subtitle="Hear about finished scans and changes on watched domains by email, chat or phone.">
        {canEdit && ready && tab === 'destinations' && destinations.data.length > 0 && (
          <button className="btn-primary" onClick={() => setDestination('new')}><PlusCircle className="h-4 w-4" /> Add destination</button>
        )}
        {canEdit && ready && tab === 'rules' && rules.data.length > 0 && (
          <button className="btn-primary" onClick={() => newRule()}><PlusCircle className="h-4 w-4" /> Add rule</button>
        )}
      </PageHeader>

      {failed && <p className="text-sm text-red-400">{getErrorMessage(failed.error, 'Notifications could not be loaded')}</p>}
      {!ready && !failed && <TableSkeleton rows={4} cols={4} />}

      {ready && (
        <>
          <Tabs<Tab>
            active={tab} onChange={setTab}
            tabs={[
              { key: 'rules', label: 'Rules', icon: ListChecks, count: rules.data.length },
              { key: 'destinations', label: 'Destinations', icon: Send, count: destinations.data.length },
              { key: 'history', label: 'History', icon: History },
            ]}
          />
          {tab === 'rules' && (
            <Rules
              rules={rules.data} destinations={destinations.data} events={kinds.data.events} canEdit={canEdit} notify={notify}
              onChanged={refresh} onEdit={setRule} onNew={newRule} onAddDestination={() => setDestination('new')}
            />
          )}
          {tab === 'destinations' && (
            <Destinations
              destinations={destinations.data} kinds={kinds.data.kinds} rules={rules.data} canEdit={canEdit} notify={notify}
              onChanged={refresh} onEdit={setDestination}
            />
          )}
          {tab === 'history' && <DeliveryHistory canEdit={canEdit} notify={notify} />}

          {destination && (
            <DestinationForm
              destination={destination === 'new' ? null : destination} kinds={kinds.data.kinds}
              onClose={() => setDestination(null)}
              onSaved={(saved, test) => {
                setDestination(null);
                refresh();
                if (test.ok) notify('success', `${saved.name} is saved, and a test message arrived there`);
                else notify('warning', `${saved.name} is saved, but the test message did not arrive: ${test.error}`);
              }}
            />
          )}
          {rule && (
            <RuleForm
              rule={rule} destinations={destinations.data} events={kinds.data.events} onClose={() => setRule(null)}
              onSaved={() => { setRule(null); refresh(); notify('success', 'Rule saved'); }}
            />
          )}
        </>
      )}
      {toast && <Toast key={toast.message} type={toast.type} message={toast.message} onClose={() => setToast(null)} />}
    </div>
  );
}

/* ── Rules ─────────────────────────────────────────────────── */

const EVENT_WORDS: Record<string, string> = {
  'scan.finished': 'a scan finishes', 'scan.failed': 'a scan fails', 'scan.stopped': 'a scan is stopped',
  'domain.changed': 'a watched domain changes', 'domain.check_failed': 'a watched domain cannot be checked',
};

function join(words: string[], last: string): string {
  return words.length < 2 ? words.join('') : `${words.slice(0, -1).join(', ')} ${last} ${words[words.length - 1]}`;
}

/** The rule in words, such as "When a scan finishes with new high risk correlations, for example.com". */
function describeRule(rule: NotifyRuleBody): string {
  const risk = { '': '', INFO: '', LOW: 'low risk or higher ', MEDIUM: 'medium risk or higher ', HIGH: 'high risk ' }[rule.min_risk];
  const events = rule.events.map((e) =>
    e === 'scan.finished' && (rule.min_risk || rule.only_new)
      ? `a scan finishes with ${rule.only_new ? 'new ' : ''}${risk}correlations`
      : EVENT_WORDS[e] ?? e);
  return `When ${join(events, 'or')}${rule.targets.length ? `, for ${join(rule.targets, 'and')}` : ''}`;
}

function Rules({ rules, destinations, events, canEdit, notify, onChanged, onEdit, onNew, onAddDestination }: {
  rules: NotifyRule[]; destinations: NotifyDestination[]; events: NotifyEventType[]; canEdit: boolean; notify: Notify;
  onChanged: () => void; onEdit: (r: NotifyRule) => void; onNew: (preset?: Partial<NotifyRuleBody>) => void; onAddDestination: () => void;
}) {
  const [deleting, setDeleting] = useState<NotifyRule | null>(null);
  const toggle = useMutation({
    mutationFn: ({ id, created: _created, ...body }: NotifyRule) => notificationApi.saveRule(id, { ...body, enabled: !body.enabled }),
    onSuccess: onChanged, onError: (e) => notify('error', getErrorMessage(e, 'The rule could not be changed')),
  });
  const remove = useMutation({
    mutationFn: notificationApi.deleteRule,
    onSuccess: () => { setDeleting(null); onChanged(); notify('success', 'Rule deleted'); },
    onError: (e) => notify('error', getErrorMessage(e, 'The rule could not be deleted')),
  });

  if (destinations.length === 0) {
    return (
      <EmptyState
        icon={BellRing} title="First, choose where messages go"
        description="Add an email address, a chat channel, your phone or a webhook. Then pick what you want to hear about."
        action={canEdit ? <button className="btn-primary" onClick={onAddDestination}><PlusCircle className="h-4 w-4" /> Add destination</button> : undefined}
      />
    );
  }
  if (rules.length === 0) {
    return (
      <div className="card animate-fade-in-up">
        <h2 className="text-base font-semibold text-foreground">What do you want to hear about?</h2>
        <p className="text-sm text-dark-400 mt-1">No message is sent until there is a rule.{canEdit && ' Start with one of these and change it as you like.'}</p>
        {canEdit && (
          <>
            <div className="grid gap-3 sm:grid-cols-3 mt-5">
              {PRESETS.map((p) => (
                <button key={p.name} onClick={() => onNew({ name: p.name, ...p.rule })}
                  className="flex flex-col text-left rounded-xl border border-dark-700/60 p-4 hover:border-spider-600/60 hover:bg-dark-700/30 transition-colors">
                  <span className="block text-sm font-semibold text-foreground">{p.name}</span>
                  <span className="block text-xs text-dark-400 mt-1 leading-relaxed">{p.summary}</span>
                </button>
              ))}
            </div>
            <button className="btn-ghost mt-3 -ml-3" onClick={() => onNew()}><PlusCircle className="h-4 w-4" /> Start from an empty rule</button>
          </>
        )}
      </div>
    );
  }
  const known = new Set(events.map((e) => e.id));
  return (
    <>
      <ul className="card divide-y divide-dark-700/40 !py-2 animate-fade-in-up">
        {rules.map((r) => {
          const to = destinations.filter((d) => r.destinations.includes(d.id));
          const silent = to.length === 0 ? 'It has no destination, so it sends nothing'
            : to.every((d) => !d.enabled) ? 'Its destinations are switched off, so it sends nothing' : '';
          return (
            <li key={r.id} className="flex items-center gap-4 py-4">
              <Switch on={r.enabled} label={`Rule ${r.name}`} disabled={!canEdit || toggle.isPending || r.destinations.length === 0} onChange={() => toggle.mutate(r)} />
              <div className={clsx('flex-1 min-w-0', !r.enabled && 'opacity-60')}>
                <p className="text-sm font-semibold text-foreground">{r.name}</p>
                <p className="text-sm text-dark-300">{describeRule({ ...r, events: r.events.filter((e) => known.has(e)) })}</p>
                {silent
                  ? <p className="text-xs text-yellow-500 mt-1 flex items-center gap-1.5"><AlertTriangle className="h-3.5 w-3.5" />{silent}</p>
                  : <p className="text-xs text-dark-400 mt-1">Sent to {join(to.map((d) => d.name), 'and')}</p>}
              </div>
              {canEdit && (
                <div className="flex items-center gap-1">
                  <Tooltip content="Edit"><button className="btn-icon" aria-label={`Edit ${r.name}`} onClick={() => onEdit(r)}><Edit3 className="h-3.5 w-3.5" /></button></Tooltip>
                  <Tooltip content="Delete"><button className="btn-icon text-red-400 hover:text-red-300" aria-label={`Delete ${r.name}`} onClick={() => setDeleting(r)}><Trash2 className="h-3.5 w-3.5" /></button></Tooltip>
                </div>
              )}
            </li>
          );
        })}
      </ul>
      <ConfirmDialog
        open={!!deleting} title={`Delete ${deleting?.name ?? 'rule'}?`} message="Its messages are no longer sent. Destinations and history stay."
        confirmLabel="Delete" danger onConfirm={() => deleting && remove.mutate(deleting.id)} onCancel={() => setDeleting(null)}
      />
    </>
  );
}

function CheckRow({ checked, onChange, title, help }: { checked: boolean; onChange: (on: boolean) => void; title: string; help?: string }) {
  return (
    <label className="flex items-start gap-2.5 cursor-pointer py-1">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)}
        className="mt-0.5 rounded border-dark-600 bg-dark-700 text-spider-500 focus:ring-spider-600" />
      <span className="text-sm text-dark-100">{title}{help && <span className="block text-xs text-dark-500">{help}</span>}</span>
    </label>
  );
}

function RuleForm({ rule, destinations, events, onClose, onSaved }: {
  rule: NotifyRuleBody & { id?: string }; destinations: NotifyDestination[]; events: NotifyEventType[];
  onClose: () => void; onSaved: () => void;
}) {
  const [draft, setDraft] = useState<NotifyRuleBody>({
    name: rule.name, enabled: rule.enabled, events: rule.events, min_risk: rule.min_risk, only_new: rule.only_new,
    targets: rule.targets, destinations: rule.destinations,
  });
  const [targets, setTargets] = useState(rule.targets.join(', '));
  const save = useMutation({
    mutationFn: () => {
      const body = { ...draft, name: draft.name.trim(), targets: targets.split(/[,\n]/).map((t) => t.trim()).filter(Boolean) };
      if (!body.events.includes('scan.finished')) { body.min_risk = ''; body.only_new = false; }
      return rule.id ? notificationApi.saveRule(rule.id, body) : notificationApi.addRule(body);
    },
    onSuccess: onSaved,
  });
  const flip = (key: 'events' | 'destinations', id: string, on: boolean) =>
    setDraft((d) => ({ ...d, [key]: on ? [...d[key], id] : d[key].filter((x) => x !== id) }));
  const complete = draft.name.trim() && draft.events.length > 0 && draft.destinations.length > 0;

  return (
    <ModalShell title={rule.id ? 'Edit rule' : 'Add rule'} onClose={onClose}>
      <form className="space-y-5" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
        <div>
          <label htmlFor="rule-name" className="block text-sm font-medium text-dark-300 mb-1">Name</label>
          <input id="rule-name" className="input-field" value={draft.name} maxLength={100} required placeholder="New high risks"
            onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
        </div>
        <fieldset>
          <legend className="text-sm font-medium text-dark-300 mb-1">Send a message when</legend>
          {events.map((ev) => (
            <div key={ev.id}>
              <CheckRow checked={draft.events.includes(ev.id)} onChange={(on) => flip('events', ev.id, on)} title={ev.label} help={ev.help} />
              {ev.id === 'scan.finished' && draft.events.includes(ev.id) && (
                <div className="ml-6 mt-1 mb-2 pl-3 border-l border-dark-700 space-y-1.5">
                  <label htmlFor="rule-risk" className="sr-only">Which finished scans</label>
                  <select id="rule-risk" className="input-field" value={draft.min_risk}
                    onChange={(e) => setDraft({ ...draft, min_risk: e.target.value as RiskLevel })}>
                    {RISK_CHOICES.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
                  </select>
                  <CheckRow checked={draft.only_new} onChange={(only_new) => setDraft({ ...draft, only_new })}
                    title="Only count what is new" help="Leaves out what the previous scan of the same target already found" />
                </div>
              )}
            </div>
          ))}
        </fieldset>
        <div>
          <label htmlFor="rule-targets" className="block text-sm font-medium text-dark-300 mb-1">Only for these targets</label>
          <input id="rule-targets" className="input-field" value={targets} onChange={(e) => setTargets(e.target.value)}
            placeholder="All targets" autoComplete="off" />
          <p className="mt-1 text-xs text-dark-500">Separate several with commas. A domain covers its subdomains.</p>
        </div>
        <fieldset>
          <legend className="text-sm font-medium text-dark-300 mb-1">Send it to</legend>
          {destinations.map((d) => (
            <CheckRow key={d.id} checked={draft.destinations.includes(d.id)} onChange={(on) => flip('destinations', d.id, on)}
              title={d.name} help={d.enabled ? d.points_to : 'Switched off'} />
          ))}
        </fieldset>
        {save.isError && <p role="alert" className="text-sm text-red-400">{getErrorMessage(save.error, 'The rule could not be saved')}</p>}
        <div className="flex justify-end gap-3">
          <button type="button" className="btn-secondary" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn-primary" disabled={!complete || save.isPending}>
            {save.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Check className="h-4 w-4" />} Save rule
          </button>
        </div>
      </form>
    </ModalShell>
  );
}

/* ── Destinations ──────────────────────────────────────────── */

function Destinations({ destinations, kinds, rules, canEdit, notify, onChanged, onEdit }: {
  destinations: NotifyDestination[]; kinds: DestinationKind[]; rules: NotifyRule[]; canEdit: boolean; notify: Notify;
  onChanged: () => void; onEdit: (d: NotifyDestination | 'new') => void;
}) {
  const [deleting, setDeleting] = useState<NotifyDestination | null>(null);
  const toggle = useMutation({
    mutationFn: (d: NotifyDestination) => notificationApi.updateDestination(d.id, { enabled: !d.enabled }),
    onSuccess: onChanged, onError: (e) => notify('error', getErrorMessage(e, 'The destination could not be changed')),
  });
  const test = useMutation({
    mutationFn: (d: NotifyDestination) => notificationApi.testDestination(d.id),
    onSuccess: (r, d) => {
      onChanged();
      if (r.ok) notify('success', `A test message arrived at ${d.name}`);
      else notify('error', `The test message did not arrive: ${r.error}`);
    },
    onError: (e) => notify('error', getErrorMessage(e, 'The test message could not be sent')),
  });
  const remove = useMutation({
    mutationFn: notificationApi.deleteDestination,
    onSuccess: () => { setDeleting(null); onChanged(); notify('success', 'Destination deleted'); },
    onError: (e) => notify('error', getErrorMessage(e, 'The destination could not be deleted')),
  });

  if (destinations.length === 0) {
    return (
      <EmptyState
        icon={Send} title="No destinations yet" description="A destination is a place messages go: a mailbox, a chat channel, your phone or a webhook."
        action={canEdit ? <button className="btn-primary" onClick={() => onEdit('new')}><PlusCircle className="h-4 w-4" /> Add destination</button> : undefined}
      />
    );
  }
  const usedBy = deleting ? rules.filter((r) => r.destinations.includes(deleting.id)).map((r) => r.name) : [];
  return (
    <div className="space-y-6">
      <div className="grid gap-4 md:grid-cols-2 animate-fade-in-up">
        {destinations.map((d) => {
          const Icon = KIND_ICONS[d.kind] ?? Send;
          const testing = test.isPending && test.variables?.id === d.id;
          const problem = d.unreadable ? 'The saved address or password can no longer be read. Edit this and enter it again' : d.last_error;
          return (
            <div key={d.id} className="card flex flex-col gap-4">
              <div className="flex items-start gap-3">
                <div className="p-2.5 rounded-lg bg-dark-700/50 text-spider-400"><Icon className="h-5 w-5" /></div>
                <div className="flex-1 min-w-0">
                  <p className="text-sm font-semibold text-foreground truncate">{d.name}</p>
                  <p className="text-xs text-dark-400 truncate">{kinds.find((k) => k.id === d.kind)?.label ?? d.kind}{d.points_to && ` · ${d.points_to}`}</p>
                </div>
                <Switch on={d.enabled} label={`Destination ${d.name}`} disabled={!canEdit || toggle.isPending} onChange={() => toggle.mutate(d)} />
              </div>
              <p className={clsx('text-xs flex-1', problem ? 'text-red-400' : 'text-dark-400')}>
                {problem ? <>{problem}{d.last_error_at && !d.unreadable && ` (${timeAgo(d.last_error_at * 1000)})`}</>
                  : d.last_ok ? `Last message arrived ${timeAgo(d.last_ok * 1000)}` : 'Nothing sent yet'}
              </p>
              {canEdit && (
                <div className="flex items-center gap-1 -ml-2">
                  <button className="btn-ghost" onClick={() => test.mutate(d)} disabled={test.isPending}>
                    {testing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />} Send a test
                  </button>
                  <button className="btn-ghost" onClick={() => onEdit(d)}><Edit3 className="h-3.5 w-3.5" /> Edit</button>
                  <button className="btn-icon text-red-400 hover:text-red-300 ml-auto" aria-label={`Delete ${d.name}`} onClick={() => setDeleting(d)}><Trash2 className="h-3.5 w-3.5" /></button>
                </div>
              )}
            </div>
          );
        })}
      </div>
      <PublicAddress canEdit={canEdit} notify={notify} />
      <ConfirmDialog
        open={!!deleting} title={`Delete ${deleting?.name ?? 'destination'}?`}
        message={usedBy.length ? `These rules stop sending to it: ${usedBy.join(', ')}. Its history is deleted too.` : 'Its history is deleted too.'}
        confirmLabel="Delete" danger onConfirm={() => deleting && remove.mutate(deleting.id)} onCancel={() => setDeleting(null)}
      />
    </div>
  );
}

/** The address that links in messages open. Saved from the browser's own address when the first destination is added. */
function PublicAddress({ canEdit, notify }: { canEdit: boolean; notify: Notify }) {
  const queryClient = useQueryClient();
  const [draft, setDraft] = useState<string | null>(null);
  const { data } = useQuery({ queryKey: ['notifications', 'settings'], queryFn: ({ signal }) => notificationApi.settings(signal) });
  const save = useMutation({
    mutationFn: () => notificationApi.saveSettings({ public_url: draft ?? '' }),
    onSuccess: (r) => { queryClient.setQueryData(['notifications', 'settings'], r); setDraft(null); notify('success', 'Address saved'); },
    onError: (e) => notify('error', getErrorMessage(e, 'Enter a web address such as https://spiderfoot.example.com')),
  });
  if (!data) return null;
  if (draft === null) {
    return (
      <p className="text-xs text-dark-400">
        Links in messages open {data.public_url ? <span className="font-mono text-dark-200">{data.public_url}</span> : 'nothing: no address is set'}.{' '}
        {canEdit && <button className="text-spider-400 hover:underline" onClick={() => setDraft(data.public_url || window.location.origin)}>Change</button>}
      </p>
    );
  }
  return (
    <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
      <div className="w-full sm:w-96">
        <label htmlFor="public-url" className="block text-xs text-dark-400 mb-1">Address of this SpiderFoot, for the links in messages</label>
        <input id="public-url" className="input-field" value={draft} onChange={(e) => setDraft(e.target.value)} />
      </div>
      <button type="submit" className="btn-primary" disabled={save.isPending}>Save</button>
      <button type="button" className="btn-secondary" onClick={() => setDraft(null)}>Cancel</button>
    </form>
  );
}

function DestinationForm({ destination, kinds, onClose, onSaved }: {
  destination: NotifyDestination | null; kinds: DestinationKind[]; onClose: () => void;
  onSaved: (d: NotifyDestination, test: { ok: boolean; error: string }) => void;
}) {
  const [kindId, setKindId] = useState(destination?.kind ?? '');
  const [name, setName] = useState(destination?.name ?? '');
  const [values, setValues] = useState<DestinationValues>(destination?.values ?? {});
  const kind = kinds.find((k) => k.id === kindId);

  const save = useMutation({
    mutationFn: async () => {
      const data = { name: name.trim() || kind!.label, values };
      let saved: NotifyDestination;
      if (destination) {
        saved = await notificationApi.updateDestination(destination.id, data);
      } else {
        saved = await notificationApi.addDestination({ ...data, kind: kindId });
        // links in messages need this page's address; an address set by hand is kept
        await notificationApi.saveSettings({ public_url: window.location.origin, only_if_unset: true }).catch(() => undefined);
      }
      // It is saved by now: a test that cannot even be asked for is reported, not treated as a failed save
      const test = await notificationApi.testDestination(saved.id)
        .catch((e: unknown) => ({ ok: false, error: getErrorMessage(e, 'the test could not be started') }));
      return { saved, test };
    },
    onSuccess: ({ saved, test }) => onSaved(saved, test),
  });

  if (!kind) {
    return (
      <ModalShell title="Where should messages go?" onClose={onClose} wide>
        <div className="grid gap-3 sm:grid-cols-2">
          {kinds.map((k) => {
            const Icon = KIND_ICONS[k.id] ?? Send;
            return (
              <button key={k.id} onClick={() => setKindId(k.id)}
                className="flex items-center gap-3 text-left rounded-xl border border-dark-700 p-4 hover:border-spider-600/60 hover:bg-dark-700/40 transition-colors">
                <Icon className="h-5 w-5 text-spider-400 flex-shrink-0" />
                <span>
                  <span className="block text-sm font-semibold text-foreground">{k.label}</span>
                  <span className="block text-xs text-dark-400">{k.summary}</span>
                </span>
              </button>
            );
          })}
        </div>
      </ModalShell>
    );
  }

  const set = (f: DestinationField, value: string | boolean) => setValues((v) => {
    const next = { ...v, [f.key]: value };
    // the usual port goes with the kind of security, unless another one was typed
    if (kind.id === 'email' && f.key === 'security') {
      const usual: Record<string, string> = { starttls: '587', tls: '465', none: '25' };
      if (Object.values(usual).includes(String(v.port ?? 587))) next.port = usual[String(value)];
    }
    return next;
  });

  return (
    <ModalShell title={destination ? `Edit ${destination.name}` : `${kind.label} destination`} onClose={onClose}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
        <div>
          <label htmlFor="dest-name" className="block text-sm font-medium text-dark-300 mb-1">Name</label>
          <input id="dest-name" className="input-field" value={name} maxLength={100} placeholder={kind.label} onChange={(e) => setName(e.target.value)} />
        </div>
        {kind.fields.map((f) => (
          <Field key={f.key} field={f} value={values[f.key]} saved={!!destination?.secrets_set.includes(f.key)} onChange={(v) => set(f, v)} />
        ))}
        {save.isError && <p role="alert" className="text-sm text-red-400">{getErrorMessage(save.error, 'The destination could not be saved')}</p>}
        <div className="flex items-center gap-3">
          {!destination && (
            <button type="button" className="btn-ghost -ml-3" onClick={() => { setKindId(''); setValues({}); save.reset(); }}>
              <ArrowLeft className="h-4 w-4" /> Back
            </button>
          )}
          <button type="button" className="btn-secondary ml-auto" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn-primary" disabled={save.isPending}>
            {save.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />} Save and test
          </button>
        </div>
      </form>
    </ModalShell>
  );
}

function Field({ field: f, value, saved, onChange }: {
  field: DestinationField; value: string | number | boolean | undefined; saved: boolean; onChange: (v: string | boolean) => void;
}) {
  const id = `dest-${f.key}`;
  if (f.type === 'bool') return <CheckRow checked={!!value} onChange={onChange} title={f.label} help={f.help} />;
  const text = String(value ?? (f.secret ? '' : f.default ?? ''));
  // A saved secret is not shown. Left untouched it stays; an optional one can be removed.
  const removed = saved && value === '';
  return (
    <div>
      <div className="flex items-center justify-between mb-1">
        <label htmlFor={id} className="block text-sm font-medium text-dark-300">
          {f.label}{!f.required && f.type !== 'select' && <span className="text-dark-500 font-normal"> (optional)</span>}
        </label>
        {saved && !f.required && !removed && (
          <button type="button" className="text-xs text-dark-400 hover:text-red-400" onClick={() => onChange('')}>Remove</button>
        )}
      </div>
      {f.type === 'select' ? (
        <select id={id} className="input-field" value={text} onChange={(e) => onChange(e.target.value)}>
          {f.options?.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
      ) : (
        <input
          id={id} className="input-field" type={f.type === 'password' ? 'password' : f.type === 'number' ? 'number' : 'text'}
          value={text} onChange={(e) => onChange(e.target.value)} required={f.required && !saved}
          placeholder={removed ? 'Will be removed' : saved ? 'Saved. Type to replace it' : f.placeholder}
          autoComplete={f.type === 'password' ? 'new-password' : 'off'} data-1p-ignore data-lpignore="true" data-bwignore spellCheck={false}
        />
      )}
      {f.help && <p className="mt-1 text-xs text-dark-500">{f.help}</p>}
    </div>
  );
}

/* ── History ───────────────────────────────────────────────── */

const PAGE = 25;
const STATES = {
  sent: { label: 'Arrived', badge: 'badge-success' },
  waiting: { label: 'Waiting', badge: 'badge-running' },
  failed: { label: 'Not sent', badge: 'badge-critical' },
};

function DeliveryHistory({ canEdit, notify }: { canEdit: boolean; notify: Notify }) {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(0);
  const { data, isError, error } = useQuery({
    queryKey: ['notifications', 'deliveries', status, page],
    queryFn: ({ signal }) => notificationApi.deliveries({ limit: PAGE, offset: page * PAGE, status }, signal),
    placeholderData: (previous) => previous,
    refetchInterval: 15_000,
  });
  const retry = useMutation({
    mutationFn: notificationApi.retryDelivery,
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['notifications', 'deliveries'] }); notify('info', 'The message will be sent again in a moment'); },
    onError: (e) => notify('error', getErrorMessage(e, 'The message could not be sent again')),
  });
  if (isError) return <p className="text-sm text-red-400">{getErrorMessage(error, 'The history could not be loaded')}</p>;
  if (!data) return <TableSkeleton rows={5} cols={4} />;
  if (data.total === 0 && !status) {
    return <EmptyState icon={History} title="No messages yet" description="Messages sent by your rules in the last 30 days appear here, with the reason when one does not arrive." />;
  }
  const pages = Math.max(1, Math.ceil(data.total / PAGE));
  return (
    <div className="card animate-fade-in-up">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
        <p className="text-sm text-dark-400">Messages of the last 30 days</p>
        <div>
          <label htmlFor="history-status" className="sr-only">Show</label>
          <select id="history-status" className="input-field w-auto py-1.5 pr-10" value={status} onChange={(e) => { setStatus(e.target.value); setPage(0); }}>
            <option value="">All messages</option>
            {Object.entries(STATES).map(([k, s]) => <option key={k} value={k}>{s.label}</option>)}
          </select>
        </div>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[40rem]">
          <thead>
            <tr className="border-b border-dark-700/60">
              <th className="table-header">Status</th><th className="table-header">Message</th>
              <th className="table-header">Destination</th><th className="table-header">Time</th>
              <th className="table-header"><span className="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody className="divide-y divide-dark-700/30">
            {data.deliveries.map((d) => (
              <tr key={d.id} className="table-row">
                <td className="table-cell whitespace-nowrap"><span className={clsx('badge', STATES[d.status].badge)}>{STATES[d.status].label}</span></td>
                <td className="table-cell">
                  {d.link ? <Link to={d.link} className="text-foreground hover:text-spider-400">{d.title}</Link> : <span className="text-foreground">{d.title}</span>}
                  {d.status !== 'sent' && d.error && (
                    <p className={clsx('text-xs mt-0.5', d.status === 'failed' ? 'text-red-400' : 'text-dark-400')}>
                      {d.error}{d.status === 'waiting' && `. Trying again ${formatEpoch(d.next_attempt)}`}
                    </p>
                  )}
                </td>
                <td className="table-cell text-dark-300">{d.destination_name}</td>
                <td className="table-cell text-xs text-dark-400 whitespace-nowrap" title={formatEpoch(d.created)}>{timeAgo(d.created * 1000)}</td>
                <td className="table-cell text-right">
                  {canEdit && d.status === 'failed' && (
                    <button className="btn-ghost whitespace-nowrap" disabled={retry.isPending} onClick={() => retry.mutate(d.id)}><RotateCcw className="h-3.5 w-3.5" /> Send again</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {data.deliveries.length === 0 && <p className="text-sm text-dark-400 py-4">No messages here.</p>}
      {pages > 1 && (
        <div className="flex items-center justify-end gap-2 mt-3 text-xs text-dark-400">
          <button className="btn-icon" aria-label="Newer" disabled={page === 0} onClick={() => setPage(page - 1)}><ChevronLeft className="h-4 w-4" /></button>
          Page {page + 1} of {pages}
          <button className="btn-icon" aria-label="Older" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}><ChevronRight className="h-4 w-4" /></button>
        </div>
      )}
    </div>
  );
}
