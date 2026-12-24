/**
 * Fields of a form that the server describes: notification destinations and the mail server.
 */
import type { DestinationField } from '../lib/api';

export function CheckRow({ checked, disabled, onChange, title, help }: { checked: boolean; disabled?: boolean; onChange: (on: boolean) => void; title: string; help?: string }) {
  return (
    <label className="flex items-start gap-2.5 cursor-pointer py-1">
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)}
        className="mt-0.5 rounded border-dark-600 bg-dark-700 text-spider-500 focus:ring-spider-600" />
      <span className="text-sm text-dark-100">{title}{help && <span className="block text-xs text-dark-500">{help}</span>}</span>
    </label>
  );
}

export function FormField({ idPrefix, field: f, value, saved, disabled, onChange }: {
  idPrefix: string; field: DestinationField; value: string | number | boolean | undefined; saved: boolean; disabled?: boolean;
  onChange: (v: string | boolean) => void;
}) {
  const id = `${idPrefix}-${f.key}`;
  if (f.type === 'bool') return <CheckRow checked={!!value} disabled={disabled} onChange={onChange} title={f.label} help={f.help} />;
  const text = String(value ?? (f.secret ? '' : f.default ?? ''));
  // A saved secret is not shown. Left untouched it stays; an optional one can be removed.
  const removed = saved && value === '';
  return (
    <div>
      <div className="flex items-center justify-between mb-1">
        <label htmlFor={id} className="block text-sm font-medium text-dark-300">
          {f.label}{!f.required && f.type !== 'select' && <span className="text-dark-500 font-normal"> (optional)</span>}
        </label>
        {saved && !f.required && !removed && !disabled && (
          <button type="button" className="text-xs text-dark-400 hover:text-red-400" onClick={() => onChange('')}>Remove</button>
        )}
      </div>
      {f.type === 'select' ? (
        <select id={id} className="input-field" disabled={disabled} value={text} onChange={(e) => onChange(e.target.value)}>
          {f.options?.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
      ) : (
        <input
          id={id} className="input-field" disabled={disabled} type={f.type === 'password' ? 'password' : f.type === 'number' ? 'number' : 'text'}
          value={text} onChange={(e) => onChange(e.target.value)} required={f.required && !saved}
          placeholder={removed ? 'Will be removed' : saved ? 'Saved. Type to replace it' : f.placeholder}
          autoComplete={f.type === 'password' ? 'new-password' : 'off'} data-1p-ignore data-lpignore="true" data-bwignore spellCheck={false}
        />
      )}
      {f.help && <p className="mt-1 text-xs text-dark-500">{f.help}</p>}
    </div>
  );
}
