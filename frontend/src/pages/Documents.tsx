/**
 * Documents: upload a file, see what can be investigated in it, and start a scan from it.
 *
 * Backed by /api/v1/documents. The server reads the file once and keeps its text and findings, not the file.
 */
import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { clsx } from 'clsx';
import {
  AlertTriangle, FileCode, FileImage, FileSearch, FileSpreadsheet, FileText, Info, Loader2, Mail, Presentation, Radar,
  Sparkles, Trash2,
} from 'lucide-react';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { agentApi, documentApi, formatEpoch, type SpiderDocument } from '../lib/api';
import { useAuthStore } from '../lib/auth';
import { getErrorMessage } from '../lib/errors';
import { detectSearchType } from '../lib/searchTypes';
import {
  ConfirmDialog, CopyButton, EmptyState, InfoNote, PageHeader, SearchInput, Skeleton, Tabs, Toast, type ToastType,
} from '../components/ui';
import { DocumentDrop } from '../components/documents/DocumentDrop';
import { useDocumentUpload } from '../components/documents/useDocumentUpload';

const KIND_ICONS: Record<string, typeof FileText> = {
  xlsx: FileSpreadsheet, pptx: Presentation, email: Mail, image: FileImage, html: FileCode,
};
/** Findings a scan can be started from. */
const SCANNABLE = new Set(['email', 'domain', 'ip', 'internal_ip', 'phone', 'bitcoin']);
const SHOWN = 12;

function fileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} bytes`;
  return bytes < 1024 ** 2 ? `${Math.round(bytes / 1024)} KB` : `${(bytes / 1024 ** 2).toFixed(1)} MB`;
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`;
}

export default function DocumentsPage() {
  useDocumentTitle('Documents');
  const queryClient = useQueryClient();
  const [params, setParams] = useSearchParams();
  const [toast, setToast] = useState<{ type: ToastType; message: string } | null>(null);
  const [deleting, setDeleting] = useState<SpiderDocument | null>(null);
  const [search, setSearch] = useState('');
  const { hasPermission, authRequired } = useAuthStore();
  const may = (permission: string) => !authRequired || hasPermission(permission);

  const { data, isLoading, error } = useQuery({
    queryKey: ['documents'],
    queryFn: ({ signal }) => documentApi.list(signal),
  });
  const documents = data?.documents ?? [];
  const select = (id: string) => setParams({ id }, { replace: true });
  const selected = documents.find((d) => d.id === params.get('id')) ?? documents[0];

  const { uploads, add, dismiss } = useDocumentUpload((doc) => {
    select(doc.id);
    setToast(doc.already_uploaded
      ? { type: 'info', message: `This file was uploaded before, as ${doc.name}` }
      : { type: 'success', message: `${doc.name} was read: ${plural(doc.total_indicators, 'finding')}` });
  }, data?.limits.file_bytes);

  const deleteMut = useMutation({
    mutationFn: (id: string) => documentApi.delete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['documents'] });
      setParams({}, { replace: true });
      setToast({ type: 'success', message: 'Document deleted' });
    },
    onError: (err) => setToast({ type: 'error', message: getErrorMessage(err, 'Failed to delete the document') }),
    onSettled: () => setDeleting(null),
  });

  // By name or by anything found in the document
  const q = search.trim().toLowerCase();
  const visible = q
    ? documents.filter((d) => d.name.toLowerCase().includes(q)
      || Object.values(d.indicators).some((values) => values.some((v) => v.toLowerCase().includes(q))))
    : documents;

  return (
    <div className="space-y-6">
      <PageHeader title="Documents" subtitle="Upload a file, see what can be investigated in it, and start a scan from it" />

      {may('scan:create') && (
        <div>
          <DocumentDrop uploads={uploads} onFiles={add} onDismiss={dismiss} />
          <p className="text-xs text-dark-500 mt-2">
            Files are read on this server, and uploading sends nothing to other services. The text and what was found in it
            are kept until you delete them; the file itself is not.
          </p>
        </div>
      )}

      <InfoNote title="New feature: its design is inferred">
        <p>This page is new, but it is based on document code that was already in SpiderFoot and never worked. That code does
          not say which documents it was meant for, so the file types it reads, what it looks for and how a scan uses the
          results were worked out from the code. Check what it finds against the document.</p>
      </InfoNote>

      {isLoading ? (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <Skeleton className="h-48" /><Skeleton className="h-48 lg:col-span-2" />
        </div>
      ) : error ? (
        <EmptyState icon={AlertTriangle} title="The documents could not be loaded" description={getErrorMessage(error, 'Try again in a moment.')} />
      ) : documents.length === 0 ? (
        <EmptyState
          icon={FileSearch}
          title="No documents yet"
          description="Reports, contracts, emails and spreadsheets often name servers, people and accounts. Upload one to see what it gives away."
        />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
          <div className="space-y-3">
            {documents.length > 5 && (
              <SearchInput value={search} onChange={setSearch} placeholder="Search names and findings..." />
            )}
            <ul className="space-y-2 lg:max-h-[70vh] lg:overflow-y-auto" aria-label="Uploaded documents">
              {visible.map((doc) => (
                <li key={doc.id}>
                  <DocumentCard doc={doc} active={doc.id === selected?.id} onSelect={() => select(doc.id)} />
                </li>
              ))}
            </ul>
            {visible.length === 0 && <p className="text-sm text-dark-500 px-1">No document matches.</p>}
          </div>
          {selected && (
            <div className="lg:col-span-2">
              <DocumentDetail
                key={selected.id}
                doc={selected}
                types={data?.indicator_types ?? {}}
                mayScan={may('scan:create')}
                mayAskAi={may('report:create')}
                onDelete={may('scan:delete') ? () => setDeleting(selected) : undefined}
              />
            </div>
          )}
        </div>
      )}

      <ConfirmDialog
        open={!!deleting}
        title="Delete document"
        message={`This deletes the text and findings of ${deleting?.name ?? 'this document'}. Results that scans took from it stay in those scans.`}
        confirmLabel="Delete"
        danger
        onConfirm={() => deleting && deleteMut.mutate(deleting.id)}
        onCancel={() => setDeleting(null)}
      />
      {toast && <Toast key={toast.message} type={toast.type} message={toast.message} onClose={() => setToast(null)} />}
    </div>
  );
}

/* ── One document in the list ─────────────────────────────── */
function DocumentCard({ doc, active, onSelect }: { doc: SpiderDocument; active: boolean; onSelect: () => void }) {
  const Icon = KIND_ICONS[doc.kind] ?? FileText;
  return (
    <button
      type="button"
      onClick={onSelect}
      aria-current={active}
      className={clsx(
        'w-full flex items-center gap-3 p-3 rounded-xl border text-left transition-colors',
        active ? 'border-spider-500/60 bg-spider-600/10' : 'border-dark-700 hover:border-dark-600 hover:bg-dark-700/30',
      )}
    >
      <Icon className={clsx('h-5 w-5 flex-shrink-0', active ? 'text-spider-400' : 'text-dark-400')} aria-hidden="true" />
      <span className="min-w-0 flex-1">
        <span className="block truncate text-sm font-medium text-foreground">{doc.name}</span>
        <span className="block text-xs text-dark-400">{formatEpoch(doc.created)}</span>
      </span>
      <span className="badge badge-info flex-shrink-0" title={plural(doc.total_indicators, 'finding')}>{doc.total_indicators}</span>
    </button>
  );
}

/* ── The selected document ────────────────────────────────── */
type DetailTab = 'found' | 'details' | 'text';

function DocumentDetail({ doc, types, mayScan, mayAskAi, onDelete }: {
  doc: SpiderDocument;
  types: Record<string, string>;
  mayScan: boolean;
  mayAskAi: boolean;
  onDelete?: () => void;
}) {
  const [tab, setTab] = useState<DetailTab>('found');
  const { data: full, isLoading } = useQuery({
    queryKey: ['document', doc.id],
    queryFn: ({ signal }) => documentApi.get(doc.id, signal),
    enabled: tab === 'text',
  });
  const facts = [
    doc.kind_label, fileSize(doc.size), doc.pages > 0 && plural(doc.pages, doc.kind === 'xlsx' ? 'sheet' : doc.kind === 'pptx' ? 'slide' : 'page'),
    doc.created_by && `uploaded by ${doc.created_by}`,
  ].filter(Boolean);
  const kinds = Object.entries(types).filter(([kind]) => doc.indicators[kind]?.length);

  return (
    <section className="card animate-fade-in space-y-5" aria-label={doc.name}>
      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
        <div className="min-w-0">
          <h2 className="text-lg font-semibold text-foreground break-words">{doc.name}</h2>
          <p className="text-xs text-dark-400 mt-1">{facts.join(' · ')}</p>
        </div>
        <div className="flex items-center gap-2 flex-shrink-0">
          {mayScan && (
            <Link to={`/scans/new?document=${doc.id}`} className="btn-primary">
              <Radar className="h-4 w-4" /> Use in a scan
            </Link>
          )}
          {onDelete && (
            <button type="button" className="btn-icon text-red-400 hover:text-red-300" onClick={onDelete} aria-label={`Delete ${doc.name}`}>
              <Trash2 className="h-4 w-4" />
            </button>
          )}
        </div>
      </div>

      {doc.warnings.map((w) => (
        <p key={w} className="flex gap-2.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-dark-200">
          <Info className="h-4 w-4 flex-shrink-0 text-amber-400" aria-hidden="true" /> {w}
        </p>
      ))}

      <Tabs<DetailTab>
        tabs={[
          { key: 'found', label: 'Found', count: doc.total_indicators },
          { key: 'details', label: 'File details', count: Object.keys(doc.metadata).length },
          { key: 'text', label: 'Text' },
        ]}
        active={tab}
        onChange={setTab}
      />

      {tab === 'found' && (
        kinds.length === 0 ? (
          <p className="text-sm text-dark-400 py-4">Nothing to investigate was found: no host names, addresses, emails, links or hashes.</p>
        ) : (
          <div className="space-y-5">
            {kinds.map(([kind, label]) => (
              <Findings key={kind} kind={kind} label={label} values={doc.indicators[kind]} docId={doc.id} mayScan={mayScan} />
            ))}
          </div>
        )
      )}

      {tab === 'details' && (
        <dl className="grid grid-cols-1 sm:grid-cols-[minmax(8rem,auto)_1fr] gap-x-6 gap-y-2 text-sm">
          {[...Object.entries(doc.metadata), ['SHA-256', doc.sha256]].map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-dark-400">{k}</dt>
              <dd className="text-dark-100 break-words min-w-0 mb-2 sm:mb-0">{v}</dd>
            </div>
          ))}
        </dl>
      )}

      {tab === 'text' && (
        isLoading ? <Skeleton className="h-40" /> : !full?.text ? (
          <p className="text-sm text-dark-400 py-4">No text was found in this file.</p>
        ) : (
          <div className="space-y-4">
            {mayAskAi && <AiSummary doc={full} />}
            <pre className="max-h-[28rem] overflow-auto rounded-lg bg-dark-900/80 border border-dark-700/60 p-4 text-xs text-dark-200 whitespace-pre-wrap break-words">
              {full.text}
            </pre>
            {doc.characters > full.text.length && (
              <p className="text-xs text-dark-500">
                The first {full.text.length.toLocaleString()} of {doc.characters.toLocaleString()} characters are shown. The findings come from all of them.
              </p>
            )}
          </div>
        )
      )}
    </section>
  );
}

/* ── Findings of one kind ─────────────────────────────────── */
function Findings({ kind, label, values, docId, mayScan }: {
  kind: string; label: string; values: string[]; docId: string; mayScan: boolean;
}) {
  const [all, setAll] = useState(false);
  const shown = all ? values : values.slice(0, SHOWN);
  return (
    <div>
      <div className="flex items-center justify-between mb-1.5">
        <h3 className="text-sm font-medium text-dark-200">
          {label} <span className="text-dark-500 font-normal">{values.length}</span>
        </h3>
        <CopyButton text={values.join('\n')} />
      </div>
      <ul className="divide-y divide-dark-700/40 rounded-lg border border-dark-700/60">
        {shown.map((value) => (
          <li key={value} className="flex items-center gap-3 px-3 py-1.5 text-sm">
            {/* Plain text on purpose: a link in an untrusted document must not be one click away */}
            <span className="font-mono text-xs text-dark-100 break-all flex-1">{value}</span>
            {mayScan && SCANNABLE.has(kind) && detectSearchType(value) && (
              <Link
                to={`/scans/new?${new URLSearchParams({ target: value, document: docId })}`}
                className="text-xs text-spider-400 hover:text-spider-300 flex-shrink-0"
                aria-label={`Scan ${value}`}
              >
                Scan
              </Link>
            )}
          </li>
        ))}
      </ul>
      {values.length > SHOWN && (
        <button type="button" className="text-xs text-spider-400 hover:text-spider-300 mt-2" onClick={() => setAll(!all)}>
          {all ? 'Show fewer' : `Show all ${values.length}`}
        </button>
      )}
    </div>
  );
}

/* ── AI summary, only when asked for ──────────────────────── */
function AiSummary({ doc }: { doc: SpiderDocument & { text: string } }) {
  const ask = useMutation({
    mutationFn: async () => {
      const answer = await agentApi.analyzeDocument({ filename: doc.name, content: doc.text }) as { data?: Record<string, unknown> };
      const summary = answer.data?.summary;
      if (typeof summary !== 'string' || !summary || summary === 'No analysis results') {
        throw new Error('The AI provider gave no answer. Check it on the AI Connections page.');
      }
      return summary;
    },
  });
  if (ask.data) {
    return (
      <div className="rounded-lg border border-dark-700/60 bg-dark-700/30 px-4 py-3">
        <p className="text-xs font-medium text-dark-400 mb-1 flex items-center gap-1.5"><Sparkles className="h-3.5 w-3.5 text-spider-400" aria-hidden="true" /> AI summary</p>
        <p className="text-sm text-dark-100 whitespace-pre-wrap">{ask.data}</p>
      </div>
    );
  }
  return (
    <div>
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" className="btn-secondary" disabled={ask.isPending} onClick={() => ask.mutate()}>
          {ask.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Sparkles className="h-4 w-4" />}
          {ask.isPending ? 'Summarising…' : 'Summarise with AI'}
        </button>
        <span className="text-xs text-dark-500">Sends the text below to the provider set on AI Connections.</span>
      </div>
      {ask.error && <p role="alert" className="text-xs text-red-400 mt-2">{getErrorMessage(ask.error, 'The summary failed.')}</p>}
    </div>
  );
}
