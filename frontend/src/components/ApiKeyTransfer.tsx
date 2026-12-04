import { useRef, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { Download, Upload } from 'lucide-react';
import { ModalShell, InfoNote } from './ui';
import { keyTransferApi, type KeyImportResult, type KeyImportAction } from '../lib/api';

const MIN_PASSPHRASE = 12;

const ACTION_TEXT: Record<KeyImportAction, string> = {
  add: 'will be added (no key set here yet)',
  same: 'already the same',
  overwrite: 'will replace the key set here',
  keep: 'kept: a key is already set here (tick "replace" to overwrite)',
  unknown_module: 'skipped: no such module here',
  unknown_option: 'skipped: the module has no such setting',
  not_a_key: 'skipped: not a key setting',
};

function errorText(e: unknown): string {
  const d = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
  return typeof d === 'string' ? d : 'Something went wrong. Nothing was changed.';
}

/** Export the modules' API keys to one encrypted file, or import such a file (administrators). */
export default function ApiKeyTransfer({ onResult }: { onResult: (type: 'success' | 'error', message: string) => void }) {
  const [mode, setMode] = useState<null | 'export' | 'import'>(null);
  const [pass, setPass] = useState('');
  const [pass2, setPass2] = useState('');
  const [bundle, setBundle] = useState<Record<string, unknown> | null>(null);
  const [fileName, setFileName] = useState('');
  const [overwrite, setOverwrite] = useState(false);
  const [preview, setPreview] = useState<KeyImportResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const fileRef = useRef<HTMLInputElement>(null);
  const qc = useQueryClient();

  const close = () => {
    setMode(null); setPass(''); setPass2(''); setBundle(null); setFileName(''); setOverwrite(false);
    setPreview(null); setErr(''); setBusy(false);
  };

  const doExport = async () => {
    setBusy(true); setErr('');
    try {
      const { bundle: b, count } = await keyTransferApi.export(pass);
      const blob = new Blob([JSON.stringify(b, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = `spiderfoot-api-keys-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
      onResult('success', `Exported ${count} API key${count === 1 ? '' : 's'} to an encrypted file`);
      close();
    } catch (e) { setErr(errorText(e)); setBusy(false); }
  };

  const readFile = async (f: File | undefined) => {
    setPreview(null); setErr('');
    if (!f) { setBundle(null); setFileName(''); return; }
    setFileName(f.name);
    try {
      const parsed = JSON.parse(await f.text());
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error('not an object');
      setBundle(parsed as Record<string, unknown>);
    } catch { setBundle(null); setErr('That file is not a SpiderFoot API key file.'); }
  };

  const doPreview = async (apply: boolean) => {
    if (!bundle) return;
    setBusy(true); setErr('');
    try {
      const r = await keyTransferApi.import(bundle, pass, apply, overwrite);
      if (apply) {
        await qc.invalidateQueries();
        onResult('success', `Imported ${r.applied} API key${r.applied === 1 ? '' : 's'}`);
        close();
      } else { setPreview(r); setBusy(false); }
    } catch (e) { setErr(errorText(e)); setBusy(false); }
  };

  const exportOk = pass.length >= MIN_PASSPHRASE && pass === pass2;
  const changes = (preview?.counts.add ?? 0) + (preview?.counts.overwrite ?? 0);

  return (
    <>
      <button type="button" className="btn-secondary text-sm" onClick={() => setMode('export')}>
        <Download className="h-4 w-4" /> Export keys
      </button>
      <button type="button" className="btn-secondary text-sm" onClick={() => setMode('import')}>
        <Upload className="h-4 w-4" /> Import keys
      </button>

      {mode === 'export' && (
        <ModalShell title="Export API keys" onClose={close}>
          <div className="space-y-4">
            <InfoNote>
              Saves every module API key to one file, encrypted with a passphrase you choose. Keep the passphrase somewhere safe:
              it cannot be recovered, and without it the file cannot be read.
            </InfoNote>
            <label className="block text-sm">Passphrase (at least {MIN_PASSPHRASE} characters)
              <input type="password" autoComplete="new-password" data-1p-ignore data-lpignore="true" data-bwignore aria-label="Passphrase" className="input-field mt-1 w-full" value={pass}
                onChange={(e) => setPass(e.target.value)} />
            </label>
            <label className="block text-sm">Repeat passphrase
              <input type="password" autoComplete="new-password" data-1p-ignore data-lpignore="true" data-bwignore aria-label="Repeat passphrase" className="input-field mt-1 w-full" value={pass2}
                onChange={(e) => setPass2(e.target.value)} />
            </label>
            {pass2 && pass !== pass2 && <p className="text-xs text-red-400">The passphrases do not match.</p>}
            {err && <p role="alert" className="text-sm text-red-400">{err}</p>}
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-secondary text-sm" onClick={close}>Cancel</button>
              <button type="button" className="btn-primary text-sm" disabled={!exportOk || busy} onClick={doExport}>
                {busy ? 'Exporting...' : 'Export'}
              </button>
            </div>
          </div>
        </ModalShell>
      )}

      {mode === 'import' && (
        <ModalShell title="Import API keys" onClose={close} wide>
          <div className="space-y-4">
            <InfoNote>
              Reads a file made by Export keys. It only sets API key settings of modules that exist here, fills keys that are blank,
              and never deletes anything. Check the preview before applying.
            </InfoNote>
            <div>
              <input ref={fileRef} type="file" accept="application/json,.json" aria-label="API key file" className="hidden"
                onChange={(e) => readFile(e.target.files?.[0])} />
              <button type="button" className="btn-secondary text-sm" onClick={() => fileRef.current?.click()}>Choose file</button>
              <span className="ml-3 text-sm text-dark-400">{fileName || 'No file chosen'}</span>
            </div>
            <label className="block text-sm">Passphrase
              <input type="password" autoComplete="new-password" data-1p-ignore data-lpignore="true" data-bwignore aria-label="Passphrase" className="input-field mt-1 w-full" value={pass}
                onChange={(e) => { setPass(e.target.value); setPreview(null); }} />
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={overwrite} onChange={(e) => { setOverwrite(e.target.checked); setPreview(null); }} />
              Replace keys that are already set here
            </label>
            {err && <p role="alert" className="text-sm text-red-400">{err}</p>}

            {preview && (
              <div data-testid="import-preview" className="rounded-lg border border-dark-700 p-3 max-h-64 overflow-auto text-sm">
                <p className="mb-2 font-medium">
                  {changes === 0 ? 'Nothing would change.' : `${changes} key${changes === 1 ? '' : 's'} would be set.`}
                </p>
                <ul className="space-y-1">
                  {preview.items.map((i) => (
                    <li key={`${i.module}:${i.option}`} className="font-mono text-xs">
                      {i.module} <span className="text-dark-500">{i.option}</span>: <span className="font-sans">{ACTION_TEXT[i.action]}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <div className="flex justify-end gap-2">
              <button type="button" className="btn-secondary text-sm" onClick={close}>Cancel</button>
              <button type="button" className="btn-secondary text-sm" disabled={!bundle || !pass || busy} onClick={() => doPreview(false)}>
                {busy && !preview ? 'Checking...' : 'Preview'}
              </button>
              <button type="button" className="btn-primary text-sm" disabled={!preview || changes === 0 || busy} onClick={() => doPreview(true)}>
                Apply
              </button>
            </div>
          </div>
        </ModalShell>
      )}
    </>
  );
}
