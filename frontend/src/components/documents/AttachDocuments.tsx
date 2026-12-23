import { useQuery } from '@tanstack/react-query';
import { FileSearch, FileText, X } from 'lucide-react';
import { documentApi } from '../../lib/api';
import { DocumentDrop } from './DocumentDrop';
import { useDocumentUpload } from './useDocumentUpload';

const DEFAULT_MAX = 10;

/** New Scan's "Documents" card: attach uploaded documents, or upload new ones, to investigate with the target. */
export function AttachDocuments({ attached, onChange }: { attached: string[]; onChange: (update: (ids: string[]) => string[]) => void }) {
  const { data } = useQuery({ queryKey: ['documents'], queryFn: ({ signal }) => documentApi.list(signal) });
  const documents = data?.documents ?? [];
  const max = data?.limits.per_scan ?? DEFAULT_MAX;
  const attach = (id: string) => onChange((ids) => (ids.includes(id) || ids.length >= max ? ids : [...ids, id]));
  const { uploads, add, dismiss } = useDocumentUpload((doc) => attach(doc.id), data?.limits.file_bytes);
  const others = documents.filter((d) => !attached.includes(d.id));
  const full = attached.length >= max;

  return (
    <div className="card animate-fade-in-up" style={{ animationDelay: '85ms' }} data-testid="attach-documents">
      <p className="section-label mb-2 flex items-center gap-2">
        <FileSearch className="h-4 w-4 text-spider-400" aria-hidden="true" /> Documents (optional)
      </p>
      <p className="text-xs text-dark-400 mb-3">
        Host names, addresses, emails and links found in them join the scan. What belongs to the target is treated as the
        target&apos;s; everything else is marked as an affiliate.
      </p>
      {attached.length > 0 && (
        <ul className="space-y-1.5 mb-3">
          {attached.map((id) => {
            const doc = documents.find((d) => d.id === id);
            const name = doc?.name ?? (data ? 'Deleted document' : 'Document');
            return (
              <li key={id} className="flex items-center gap-2.5 rounded-lg bg-dark-700/40 px-3 py-2 text-sm">
                <FileText className="h-4 w-4 flex-shrink-0 text-dark-400" aria-hidden="true" />
                <span className="truncate flex-1 text-dark-100">{name}</span>
                {doc && <span className="text-xs text-dark-400 flex-shrink-0">{doc.total_indicators} found</span>}
                <button
                  type="button"
                  className="text-dark-400 hover:text-dark-200"
                  onClick={() => onChange((ids) => ids.filter((i) => i !== id))}
                  aria-label={`Remove ${name}`}
                >
                  <X className="h-4 w-4" />
                </button>
              </li>
            );
          })}
        </ul>
      )}
      {full ? (
        <p className="text-xs text-dark-400">A scan can take {max} documents.</p>
      ) : (
        <div className="space-y-2">
          <DocumentDrop compact uploads={uploads} onFiles={add} onDismiss={dismiss} />
          {others.length > 0 && (
            <select
              className="input-field"
              aria-label="Attach an uploaded document"
              value=""
              onChange={(e) => e.target.value && attach(e.target.value)}
            >
              <option value="">Or attach one you uploaded before…</option>
              {others.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
            </select>
          )}
        </div>
      )}
    </div>
  );
}
