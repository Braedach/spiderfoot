import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, CheckCircle2, XCircle } from 'lucide-react';
import type { ReactNode } from 'react';
import { ragApi, type EmbeddingInUse } from '../lib/api';
import { getErrorMessage } from '../lib/errors';
import { InfoNote, Skeleton } from './ui';

/**
 * Settings > AI & Search: what the search index really uses, whether it works, and what each other choice would mean.
 * Read only on purpose. The services read these values from the stack file when they start, and indexing and searching must
 * use the same model, so a value saved here could never take effect on its own.
 */

type State = 'ok' | 'warning' | 'error';

const STATE = {
  ok: { icon: CheckCircle2, className: 'text-green-400' },
  warning: { icon: AlertTriangle, className: 'text-yellow-400' },
  error: { icon: XCircle, className: 'text-red-400' },
};

function Line({ state, children }: { state: State; children: ReactNode }) {
  const { icon: Icon, className } = STATE[state];
  return (
    <p className="flex items-start gap-2 text-sm text-foreground">
      <Icon className={`h-4 w-4 mt-0.5 shrink-0 ${className}`} aria-label={state} />
      <span>{children}</span>
    </p>
  );
}

function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-1 sm:grid-cols-[11rem_1fr] gap-x-4 gap-y-2 text-sm">
      {rows.map(([name, value]) => (
        <div key={name} className="contents">
          <dt className="text-dark-400">{name}</dt>
          <dd className="text-foreground break-words">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

interface Choice { name: string; ids: string[]; means: string }

function Choices({ inUse, choices }: { inUse: string | null; choices: Choice[] }) {
  return (
    <div>
      <h4 className="text-sm font-medium text-foreground mb-2">What each choice means</h4>
      <ul className="divide-y divide-dark-700/50 border-y border-dark-700/50">
        {choices.map((c) => (
          <li key={c.name} className="py-2.5 grid grid-cols-1 sm:grid-cols-[11rem_1fr] gap-x-4 gap-y-1 text-sm">
            <span className="text-foreground font-mono text-xs pt-0.5">
              {c.name}
              {inUse !== null && c.ids.includes(inUse) && <span className="ml-2 font-sans text-green-400">In use</span>}
            </span>
            <span className="text-dark-300">{c.means}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Card({ title, does, children }: { title: string; does: string; children: ReactNode }) {
  return (
    <section className="card space-y-4 animate-fade-in" aria-label={title}>
      <div>
        <h3 className="text-sm font-semibold text-foreground">{title}</h3>
        <p className="text-xs text-dark-400 mt-1">{does}</p>
      </div>
      {children}
    </section>
  );
}

const EMBEDDING_CHOICES: Choice[] = [
  { name: 'fastembed', ids: ['fastembed'], means: 'The default. Runs on your own CPU, needs no key and costs nothing. Finding text stays in the stack; only the model file is downloaded, once.' },
  { name: 'openai', ids: ['openai'], means: 'Needs a key and is paid by use. The text of every finding of every scan is sent to OpenAI to be indexed, and so is each search.' },
  { name: 'ollama', ids: ['ollama'], means: 'Uses a model on your own Ollama server, so text stays on your network. Indexing then depends on that server being up.' },
  { name: 'litellm', ids: ['litellm'], means: 'Goes through your own LiteLLM gateway. Text goes wherever the gateway sends it.' },
];

const RERANKER_CHOICES: Choice[] = [
  { name: 'llm', ids: ['llm'], means: 'The default. Asks the provider that is active on AI Connections, so the matches being ranked are sent to it and use some of its quota. With no provider active, the order is left as it is.' },
  { name: 'cohere, jina', ids: ['cohere', 'jina'], means: 'A ranking service with its own key. The matches being ranked are sent to that company.' },
  { name: 'ollama, litellm', ids: ['ollama', 'litellm'], means: 'Asks your own server once for every match, so it is slower.' },
];

const usable = (e: EmbeddingInUse | null) => (e?.ok ? 'ok' : 'error');

export function SearchEngineSettings() {
  const { data, error, isLoading } = useQuery({ queryKey: ['rag-settings'], queryFn: ({ signal }) => ragApi.settings(signal) });

  if (isLoading) return <Skeleton className="h-64 w-full mt-4" />;
  if (error || !data) {
    return <div className="card mt-4"><Line state="error">{getErrorMessage(error, 'Could not read what the search index uses.')}</Line></div>;
  }

  const { search, indexing, vector_store: store, reranker } = data;
  const where = (sendsTo: string | null) => (sendsTo ? `Sent to ${sendsTo}` : 'Stays in the stack');

  return (
    <div className="space-y-6 mt-4">
      <InfoNote>
        <p>
          What the search index is really using now. These values are set in the stack file, not here, because the services read them when
          they start. The defaults suit most installs. The AI that writes reports is chosen on AI Connections.
        </p>
      </InfoNote>

      <Card title="Embeddings" does="Turns each finding into numbers, so that findings with a similar meaning can be found. Searching and the AI report's ranked matches need it.">
        <div className="space-y-1.5">
          {indexing
            ? <Line state={usable(indexing)}>{indexing.message ?? 'Working: the AI service just made a test embedding.'}</Line>
            : <Line state="warning">The AI service (sf-agents) did not answer, so indexing could not be checked.</Line>}
          {(!search.ok || (search.message && search.message !== indexing?.message)) && <Line state={usable(search)}>Searching (sf-api): {search.message}</Line>}
          {data.same_model === false && (
            <Line state="error">
              Findings are indexed with {indexing?.provider} {indexing?.model} but searched with {search.provider} {search.model}. Searches
              return unrelated findings until both services use the same model.
            </Line>
          )}
        </div>
        <Facts rows={[
          ['Provider', search.provider ?? 'Not valid'],
          ['Model', search.model ? `${search.model} (${search.dimensions} numbers per finding)` : 'Unknown'],
          ['Finding text', where(search.sends_to)],
          ['New scans', data.auto_index === null ? 'Unknown'
            : data.auto_index ? `Indexed after they finish (scans from the last ${data.recent_days} days)` : 'Indexed only when first searched'],
          ['Set by', <code key="v" className="text-xs">SF_EMBEDDING_PROVIDER, _MODEL, _DIMENSIONS, _API_KEY, _API_BASE</code>],
        ]} />
        <Choices inUse={search.provider} choices={EMBEDDING_CHOICES} />
        <Line state="warning">
          Changing the provider or model makes the existing index useless: every scan must be indexed again. The steps are in the
          Settings guide, under AI &amp; Search.
        </Line>
      </Card>

      <Card title="Vector search" does="The Qdrant database (sf-qdrant) that stores those numbers and finds the closest ones. It is part of the stack; everything in it can be rebuilt from Postgres.">
        <Line state={!store.reachable ? 'error' : store.message && store.findings ? 'error' : 'ok'}>
          {store.message ?? 'Working: Qdrant answers.'}
        </Line>
        <Facts rows={[
          ['Address', store.url ? <code key="u" className="text-xs">{store.url}</code> : 'Not set'],
          ['Findings indexed', store.findings === null ? 'Unknown' : store.findings.toLocaleString()],
          ['Correlation', data.correlation_enabled
            ? `On. Counts as similar from ${data.similarity_threshold} in one scan, ${data.cross_scan_threshold} between scans (1 is identical)` : 'Off'],
          ['Set by', <code key="v" className="text-xs">SF_QDRANT_*, SF_VECTOR_*</code>],
        ]} />
        <p className="text-xs text-dark-400">
          The address is the container&apos;s name on the stack&apos;s own network, so it does not open in a browser. Without Qdrant, searching a scan
          stops working and reports lose their ranked matches; scans and the rest of the report are not affected.
        </p>
      </Card>

      <Card title="Reranker" does="Sorts the closest matches again before they are returned. Only the API's correlation call (POST /api/v1/rag/correlate) uses it: searching a scan and the AI report do not.">
        <Line state={reranker.ok ? 'ok' : 'error'}>{reranker.message ?? 'Ready.'}</Line>
        <Facts rows={[
          ['Provider', reranker.provider ?? 'Not valid'],
          ['Model', reranker.model ?? 'None'],
          ['Matches', reranker.sends_to ? `Sent to ${reranker.sends_to}` : 'Not sent anywhere'],
          ['Keeps', reranker.top_k === null ? 'Unknown' : `The best ${reranker.top_k}`],
          ['Set by', <code key="v" className="text-xs">SF_RERANKER_PROVIDER, _MODEL, _API_KEY, _TOP_K</code>],
        ]} />
        <Choices inUse={reranker.provider} choices={RERANKER_CHOICES} />
      </Card>
    </div>
  );
}
