import { useRef, useState } from 'react';
import { clsx } from 'clsx';
import { AlertCircle, Loader2, UploadCloud, X } from 'lucide-react';
import type { Upload } from './useDocumentUpload';

/** Files the server can read. Only filters the file picker: the server decides from the content. */
export const ACCEPT = '.pdf,.docx,.docm,.xlsx,.xlsm,.pptx,.pptm,.odt,.ods,.odp,.rtf,.eml,.html,.htm,.txt,.csv,.tsv,.log,.md,.json,.xml,'
  + '.yaml,.yml,.jpg,.jpeg,.png,.tif,.tiff,.webp,.heic';

/** The area to drop files on or choose them from, with the uploads that are under way or failed below it. */
export function DocumentDrop({ uploads, onFiles, onDismiss, compact = false }: {
  uploads: Upload[];
  onFiles: (files: File[]) => void;
  onDismiss: (key: number) => void;
  compact?: boolean;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  return (
    <div className="space-y-2">
      <button
        type="button"
        onClick={() => input.current?.click()}
        onDragOver={(e) => { e.preventDefault(); setOver(true); }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => { e.preventDefault(); setOver(false); onFiles([...e.dataTransfer.files]); }}
        className={clsx(
          'w-full rounded-xl border border-dashed flex items-center justify-center gap-3 text-left transition-colors',
          'focus:outline-none focus:ring-2 focus:ring-spider-500/50',
          compact ? 'px-3 py-3' : 'px-6 py-6',
          over ? 'border-spider-500 bg-spider-600/10' : 'border-dark-600 hover:border-dark-500 hover:bg-dark-700/30',
        )}
      >
        <UploadCloud className={clsx('flex-shrink-0 text-spider-400', compact ? 'h-5 w-5' : 'h-8 w-8')} aria-hidden="true" />
        <span>
          <span className="block text-sm font-medium text-foreground">
            {over ? 'Drop to upload' : 'Drop files here, or choose them'}
          </span>
          {!compact && (
            <span className="block text-xs text-dark-400 mt-0.5">
              PDF, Word, Excel, PowerPoint, OpenDocument, email (.eml), web pages, text and photos, up to 20 MB each
            </span>
          )}
        </span>
      </button>
      <input
        ref={input}
        type="file"
        multiple
        accept={ACCEPT}
        className="hidden"
        aria-label="Choose documents"
        onChange={(e) => { onFiles([...(e.target.files ?? [])]); e.target.value = ''; }}
      />
      {uploads.length > 0 && (
        <ul className="space-y-1.5" aria-live="polite">
          {uploads.map((u) => (
            <li
              key={u.key}
              className={clsx('flex items-start gap-2.5 rounded-lg px-3 py-2 text-sm',
                u.state === 'failed' ? 'bg-red-900/20 border border-red-800/30' : 'bg-dark-700/40')}
            >
              {u.state === 'failed'
                ? <AlertCircle className="h-4 w-4 mt-0.5 flex-shrink-0 text-red-400" aria-hidden="true" />
                : <Loader2 className="h-4 w-4 mt-0.5 flex-shrink-0 animate-spin text-spider-400" aria-hidden="true" />}
              <div className="min-w-0 flex-1">
                <p className="truncate text-dark-100">{u.name}</p>
                <p className={clsx('text-xs', u.state === 'failed' ? 'text-red-300' : 'text-dark-400')}>
                  {u.state === 'failed' ? u.error
                    : u.state === 'reading' ? 'Reading the text…'
                      : u.fraction > 0 ? `Uploading, ${Math.round(u.fraction * 100)}%` : 'Waiting to upload'}
                </p>
              </div>
              {u.state === 'failed' && (
                <button type="button" className="text-dark-400 hover:text-dark-200" onClick={() => onDismiss(u.key)} aria-label={`Dismiss ${u.name}`}>
                  <X className="h-4 w-4" />
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
