/**
 * Settings > Mail Server: the server that email notifications go through. The form comes from the server.
 */
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, Loader2, Save, Send, Trash2, XCircle } from 'lucide-react';
import { mailServerApi, type DestinationValues, type MailServer } from '../lib/api';
import { useAuthStore } from '../lib/auth';
import { getErrorMessage } from '../lib/errors';
import { FormField } from './FormField';
import { ConfirmDialog, Skeleton, type ToastType } from './ui';

/** The usual port goes with the kind of security, unless another one was typed. */
const USUAL_PORT: Record<string, string> = { starttls: '587', tls: '465', none: '25' };

export function MailServerSettings({ notify }: { notify: (type: ToastType, message: string) => void }) {
  const queryClient = useQueryClient();
  const canEdit = useAuthStore((s) => !s.authRequired || s.hasPermission('config:write'));
  const { data, isError, error } = useQuery({ queryKey: ['mail-server'], queryFn: ({ signal }) => mailServerApi.get(signal) });
  const [edited, setEdited] = useState<DestinationValues>({});
  const [to, setTo] = useState('');
  const [removing, setRemoving] = useState(false);
  const dirty = Object.keys(edited).length > 0;

  const changed = (server?: MailServer) => {
    if (server) queryClient.setQueryData(['mail-server'], server);
    else queryClient.invalidateQueries({ queryKey: ['mail-server'] });
    queryClient.invalidateQueries({ queryKey: ['notifications', 'settings'] });
    setEdited({});
    test.reset();
  };
  const save = useMutation({
    mutationFn: () => mailServerApi.save({ ...data!.values, ...edited }),
    onSuccess: (server) => { changed(server); notify('success', 'Mail server saved'); },
  });
  const remove = useMutation({
    mutationFn: mailServerApi.remove,
    onSuccess: () => { changed(); setRemoving(false); notify('success', 'Mail server removed'); },
    onError: (e) => notify('error', getErrorMessage(e, 'The mail server could not be removed')),
  });
  const test = useMutation({ mutationFn: () => mailServerApi.test(to.trim()) });

  if (isError) return <p className="text-sm text-red-400 mt-4">{getErrorMessage(error, 'The mail server could not be loaded')}</p>;
  if (!data) return <div className="card mt-4"><Skeleton className="h-10 w-full" /></div>;

  const values = { ...data.values, ...edited };
  const set = (key: string, value: string | boolean) => {
    const next: DestinationValues = { ...edited, [key]: value };
    if (key === 'security' && Object.values(USUAL_PORT).includes(String(values.port ?? 587))) next.port = USUAL_PORT[String(value)];
    setEdited(next);
  };
  const result = test.data ?? (test.isError ? { ok: false, error: getErrorMessage(test.error, 'The test could not be run') } : null);

  return (
    <div className="mt-4 max-w-2xl space-y-4">
      <form className="card space-y-4 animate-fade-in" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
        {data.unreadable && <p role="alert" className="text-sm text-red-400">The saved password can no longer be read. Enter it again.</p>}
        <div className="grid gap-4 sm:grid-cols-2">
          {data.fields.map((f) => (
            <div key={f.key} className={f.key === 'host' || f.key === 'from' ? 'sm:col-span-2' : ''}>
              <FormField idPrefix="mail" field={f} value={values[f.key]} saved={data.secrets_set.includes(f.key)} disabled={!canEdit}
                onChange={(v) => set(f.key, v)} />
            </div>
          ))}
        </div>
        {save.isError && <p role="alert" className="text-sm text-red-400">{getErrorMessage(save.error, 'The mail server could not be saved')}</p>}
        {canEdit && (
          <div className="flex items-center gap-3">
            {data.set && (
              <button type="button" className="btn-ghost text-red-400 -ml-3" onClick={() => setRemoving(true)}><Trash2 className="h-4 w-4" /> Remove</button>
            )}
            <button type="submit" className="btn-primary ml-auto" disabled={!dirty || save.isPending}>
              {save.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />} Save
            </button>
          </div>
        )}
      </form>

      {canEdit && data.set && (
        <form className="card animate-fade-in" onSubmit={(e) => { e.preventDefault(); test.mutate(); }}>
          <label htmlFor="mail-test-to" className="block text-sm font-semibold text-foreground">Send a test message</label>
          <p className="text-xs text-dark-400 mt-1">{dirty ? 'Save your changes first: the test uses the saved settings.' : 'Goes through the saved mail server, to any address.'}</p>
          <div className="flex flex-wrap gap-2 mt-3">
            <input id="mail-test-to" type="email" className="input-field flex-1 min-w-[14rem]" placeholder="you@example.com" value={to} onChange={(e) => setTo(e.target.value)} />
            <button type="submit" className="btn-secondary" disabled={dirty || !to.trim() || test.isPending}>
              {test.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />} Send
            </button>
          </div>
          {result && (
            <p role="status" className="mt-3 flex items-start gap-2 text-sm text-foreground">
              {result.ok ? <CheckCircle2 className="h-4 w-4 mt-0.5 text-green-400 shrink-0" /> : <XCircle className="h-4 w-4 mt-0.5 text-red-400 shrink-0" />}
              {result.ok ? 'The mail server accepted the message. If it does not appear, look in the spam folder.' : result.error}
            </p>
          )}
        </form>
      )}
      <p className="text-xs text-dark-400">
        Who gets which emails is set on the <Link to="/notifications" className="text-spider-400 hover:underline">Notifications</Link> page.
      </p>
      <ConfirmDialog
        open={removing} title="Remove the mail server?" message="Email notifications stop until another one is set. Other destinations are not affected."
        confirmLabel="Remove" danger onConfirm={() => remove.mutate()} onCancel={() => setRemoving(false)}
      />
    </div>
  );
}
