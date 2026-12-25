/**
 * Account security: two-factor authentication (TOTP) and access tokens of the signed-in user.
 *
 * Turning it on: a QR code (or the secret, to type) for an authenticator app, then a code from the app to confirm,
 * then ten one-time recovery codes shown once. Turning it off or replacing the recovery codes needs the password
 * and a current code.
 */
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ShieldCheck, ShieldOff, KeyRound, AlertTriangle } from 'lucide-react';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { authApi } from '../lib/api';
import { getErrorMessage } from '../lib/errors';
import { CopyButton, InfoNote, PageHeader } from '../components/ui';
import { useAuthStore } from '../lib/auth';
import ApiKeys from './ApiKeys';

function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const text = codes.join('\n');
  const download = () => {
    const url = URL.createObjectURL(new Blob([text + '\n'], { type: 'text/plain' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'spiderfoot-recovery-codes.txt';
    a.click();
    URL.revokeObjectURL(url);
  };
  return (
    <div className="space-y-3">
      <InfoNote title="Save your recovery codes now">
        Each code signs you in once if you lose your phone. They are shown only now: keep them in a password manager
        or print them.
      </InfoNote>
      <pre className="bg-dark-900 border border-dark-700 rounded-lg p-4 font-mono text-sm grid grid-cols-2 gap-x-8 gap-y-1">
        {codes.map((c) => <span key={c}>{c}</span>)}
      </pre>
      <div className="flex items-center gap-3">
        <CopyButton text={text} />
        <button type="button" className="btn-secondary text-sm" onClick={download}>Download</button>
        <button type="button" className="btn-primary text-sm" onClick={onDone}>I have saved them</button>
      </div>
    </div>
  );
}

function PasswordAndCode({ label, onSubmit, pending, danger }: {
  label: string; onSubmit: (password: string, code: string) => void; pending: boolean; danger?: boolean;
}) {
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  return (
    <form
      className="flex flex-col sm:flex-row gap-2 sm:items-end"
      onSubmit={(e) => { e.preventDefault(); onSubmit(password, code.trim()); }}
    >
      <label className="flex-1 text-xs text-dark-400">Password
        <input type="password" className="input-field text-sm mt-1" autoComplete="current-password"
          value={password} onChange={(e) => setPassword(e.target.value)} required />
      </label>
      <label className="flex-1 text-xs text-dark-400">Code (or a recovery code)
        <input type="text" className="input-field text-sm font-mono mt-1" autoComplete="one-time-code"
          value={code} onChange={(e) => setCode(e.target.value)} required minLength={6} maxLength={20} />
      </label>
      <button type="submit" disabled={pending || !password || code.trim().length < 6}
        className={danger ? 'btn-ghost text-sm text-red-400' : 'btn-secondary text-sm'}>
        {label}
      </button>
    </form>
  );
}

export default function AccountPage() {
  useDocumentTitle('Account');
  const qc = useQueryClient();
  const isAuthenticated = useAuthStore((s) => s.isAuthenticated);
  const [error, setError] = useState('');
  const [setup, setSetup] = useState<{ secret: string; qr_svg: string } | null>(null);
  const [code, setCode] = useState('');
  const [codes, setCodes] = useState<string[] | null>(null);

  const { data: status, isLoading } = useQuery({
    queryKey: ['mfa-status'],
    queryFn: ({ signal }) => authApi.mfaStatus(signal),
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ['mfa-status'] });
  const fail = (e: unknown) => setError(getErrorMessage(e, 'That did not work. Try again.'));

  const startMut = useMutation({
    mutationFn: () => authApi.mfaSetup(),
    onMutate: () => setError(''),
    onSuccess: (r) => { setSetup(r); setCode(''); },
    onError: fail,
  });
  const enableMut = useMutation({
    mutationFn: () => authApi.mfaEnable(code.trim()),
    onMutate: () => setError(''),
    onSuccess: (r) => { setSetup(null); setCodes(r.recovery_codes); refresh(); },
    onError: fail,
  });
  const disableMut = useMutation({
    mutationFn: (d: { password: string; code: string }) => authApi.mfaDisable(d),
    onMutate: () => setError(''),
    onSuccess: () => refresh(),
    onError: fail,
  });
  const regenMut = useMutation({
    mutationFn: (d: { password: string; code: string }) => authApi.mfaRecoveryCodes(d),
    onMutate: () => setError(''),
    onSuccess: (r) => { setCodes(r.recovery_codes); refresh(); },
    onError: fail,
  });

  return (
    <div className="max-w-5xl">
      <PageHeader title="Account" subtitle="Sign-in security and access tokens of your own account." />
      <div className="card p-6 space-y-5">
        <div className="flex items-center gap-3">
          {status?.enabled
            ? <ShieldCheck className="h-5 w-5 text-green-400" />
            : <ShieldOff className="h-5 w-5 text-dark-400" />}
          <h2 className="text-lg font-semibold text-foreground">Two-factor authentication</h2>
          {!isLoading && (
            <span className={status?.enabled ? 'text-green-400 text-sm' : 'text-dark-400 text-sm'}>
              {status?.enabled ? 'On' : 'Off'}
            </span>
          )}
        </div>
        <p className="text-sm text-dark-400">
          After your password, sign-in asks for a six-digit code from an authenticator app on your phone (Aegis,
          Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden and others). It applies to local
          accounts; access tokens for the REST API are not affected.
        </p>

        {error && (
          <p className="text-sm text-red-400 flex items-center gap-1.5"><AlertTriangle className="h-4 w-4" />{error}</p>
        )}

        {codes && <RecoveryCodes codes={codes} onDone={() => setCodes(null)} />}

        {!codes && !status?.enabled && !setup && (
          <button type="button" className="btn-primary text-sm" disabled={startMut.isPending || isLoading}
            onClick={() => startMut.mutate()}>
            <KeyRound className="h-4 w-4" /> Turn on two-factor authentication
          </button>
        )}

        {!codes && setup && (
          <div className="space-y-4">
            <p className="text-sm text-dark-300">1. Scan this code with your authenticator app.</p>
            {setup.qr_svg && <img src={setup.qr_svg} alt="QR code for your authenticator app" className="w-48 h-48 rounded bg-white" />}
            <p className="text-xs text-dark-400">
              Cannot scan it? Enter this key in the app instead:{' '}
              <span className="font-mono text-dark-200 break-all">{setup.secret}</span>
            </p>
            <form className="flex gap-2 items-end" onSubmit={(e) => { e.preventDefault(); enableMut.mutate(); }}>
              <label className="text-xs text-dark-400">2. Enter the code the app shows
                <input type="text" inputMode="numeric" autoComplete="one-time-code" className="input-field font-mono mt-1 w-40"
                  value={code} onChange={(e) => setCode(e.target.value)} placeholder="123456" maxLength={8} autoFocus />
              </label>
              <button type="submit" className="btn-primary text-sm" disabled={enableMut.isPending || code.trim().length < 6}>
                Turn on
              </button>
              <button type="button" className="btn-ghost text-sm" onClick={() => setSetup(null)}>Cancel</button>
            </form>
          </div>
        )}

        {!codes && status?.enabled && (
          <div className="space-y-5">
            <p className="text-sm text-dark-300">
              Recovery codes left: <span className="font-mono">{status.recovery_codes_left}</span>
              {status.recovery_codes_left <= 3 && ' (make new ones soon)'}
            </p>
            <div>
              <h3 className="text-sm font-medium text-dark-200 mb-2">New recovery codes</h3>
              <PasswordAndCode label="Make new codes" pending={regenMut.isPending}
                onSubmit={(password, c) => regenMut.mutate({ password, code: c })} />
            </div>
            <div>
              <h3 className="text-sm font-medium text-dark-200 mb-2">Turn off two-factor authentication</h3>
              <PasswordAndCode label="Turn off" danger pending={disableMut.isPending}
                onSubmit={(password, c) => disableMut.mutate({ password, code: c })} />
            </div>
          </div>
        )}
      </div>
      {isAuthenticated && <div className="mt-8"><ApiKeys own /></div>}
    </div>
  );
}
