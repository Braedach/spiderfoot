import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, CheckCircle2, Database, XCircle } from 'lucide-react';
import type { ReactNode } from 'react';
import { ragApi } from '../lib/api';
import { getErrorMessage } from '../lib/errors';
import { Skeleton } from './ui';

const STATE = {
  ok: { icon: CheckCircle2, className: 'text-green-400' },
  warning: { icon: AlertTriangle, className: 'text-yellow-400' },
  error: { icon: XCircle, className: 'text-red-400' },
};

function Line({ state, children }: { state: keyof typeof STATE; children: ReactNode }) {
  const { icon: Icon, className } = STATE[state];
  return (
    <p className="flex items-start gap-2 text-sm text-dark-300">
      <Icon className={`h-4 w-4 mt-0.5 shrink-0 ${className}`} role="img" aria-label={state} />
      <span className="min-w-0 break-words">{children}</span>
    </p>
  );
}

/** AI Connections: which embedding model and vector store the search index uses, and whether they work. Nothing to edit. */
export function SearchIndexStatus() {
  const { data, error, isLoading } = useQuery({ queryKey: ['search-status'], queryFn: ({ signal }) => ragApi.status(signal) });
  const { search, indexing, vector_store: store } = data ?? {};

  return (
    <section className="card animate-fade-in" aria-label="Search index">
      <h3 className="text-sm font-semibold text-foreground mb-2 flex items-center gap-2">
        <Database className="h-4 w-4 text-spider-400" /> Search index
      </h3>
      {isLoading && <Skeleton className="h-10 w-full" />}
      {error && <Line state="error">{getErrorMessage(error, 'Could not read what the search index uses.')}</Line>}
      {search && store && (
        <div className="space-y-1.5">
          <Line state={!search.ok || indexing?.ok === false ? 'error' : indexing ? 'ok' : 'warning'}>
            <strong>Embeddings:</strong>{' '}
            {search.provider ? `${search.provider}, ${search.model}. ${search.sends_to ? `Finding text is sent to ${search.sends_to}.` : 'Finding text stays in the stack.'} ` : ''}
            {indexing?.message ?? search.message}
            {!indexing && ' The AI service (sf-agents) did not answer, so indexing could not be checked.'}
          </Line>
          {data?.same_model === false && (
            <Line state="error">
              Findings are indexed with {indexing?.provider}, {indexing?.model}, but searched with {search.provider}, {search.model}. Searches
              return unrelated findings until both services use the same model.
            </Line>
          )}
          <Line state={!store.reachable || (store.message && store.findings) ? 'error' : 'ok'}>
            <strong>Qdrant:</strong>{' '}
            {store.url && <><code className="text-xs">{store.url}</code>{'. '}</>}
            {store.message ?? `${(store.findings ?? 0).toLocaleString()} findings indexed.`}
          </Line>
        </div>
      )}
      <p className="mt-2 text-xs text-dark-500">
        Finds findings with a similar meaning, for searching a scan and for the AI report. It works the same whichever provider is active
        above. It is set in the stack file; the Settings guide explains the choices.
      </p>
    </section>
  );
}
