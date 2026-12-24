import { render, screen, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const settings = vi.hoisted(() => vi.fn());
vi.mock('../../lib/api', async () => ({ ...(await vi.importActual<object>('../../lib/api')), ragApi: { settings } }));

import { SearchEngineSettings } from '../../components/SearchEngineSettings';
import type { SearchSettings } from '../../lib/api';

const local = { provider: 'fastembed', model: 'all-MiniLM-L6-v2', dimensions: 384, sends_to: null, ok: true, message: null };
const healthy: SearchSettings = {
  search: local, indexing: local, same_model: true, auto_index: true, recent_days: 14,
  vector_store: { url: 'http://qdrant:6333', reachable: true, findings: 43210, dimensions: 384, message: null },
  reranker: { provider: 'llm', model: 'deepseek-flash', sends_to: 'api.deepseek.com', top_k: 10, ok: true, message: null },
  correlation_enabled: true, similarity_threshold: 0.7, cross_scan_threshold: 0.8,
};

async function show(change: Partial<SearchSettings> = {}) {
  settings.mockResolvedValue({ ...healthy, ...change });
  render(<QueryClientProvider client={new QueryClient()}><SearchEngineSettings /></QueryClientProvider>);
  const card = async (name: string) => within(await screen.findByRole('region', { name }));
  return { embeddings: await card('Embeddings'), store: await card('Vector search'), reranker: await card('Reranker') };
}

describe('Settings > AI & Search', () => {
  beforeEach(() => settings.mockReset());

  it('shows what is running, where text goes, and nothing to edit', async () => {
    const { embeddings, store, reranker } = await show();
    expect(embeddings.getByText('all-MiniLM-L6-v2 (384 numbers per finding)')).toBeInTheDocument();
    expect(embeddings.getByText('Stays in the stack')).toBeInTheDocument();
    expect(embeddings.getByText('In use').parentElement).toHaveTextContent(/^fastembed/);
    expect(store.getByText('http://qdrant:6333')).toBeInTheDocument();
    expect(store.getByText((43210).toLocaleString())).toBeInTheDocument();
    expect(reranker.getByText('Sent to api.deepseek.com')).toBeInTheDocument();
    expect(screen.queryByRole('textbox')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('error')).not.toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(/sentence_transformer|huggingface|cross-encoder/i);
  });

  it('says so when findings are indexed with one model and searched with another', async () => {
    const { embeddings } = await show({ search: { ...local, provider: 'openai', model: 'text-embedding-3-small', sends_to: 'api.openai.com' }, same_model: false });
    expect(embeddings.getByText(/indexed with fastembed all-MiniLM-L6-v2 but searched with openai/)).toBeInTheDocument();
    expect(embeddings.getByText('Sent to api.openai.com')).toBeInTheDocument();
  });

  it('shows why a part does not work', async () => {
    const { embeddings, store } = await show({
      indexing: { ...local, ok: false, message: 'The model could not be loaded.' },
      vector_store: { url: 'http://qdrant:6333', reachable: false, findings: null, dimensions: null, message: 'Qdrant did not answer at this address.' },
    });
    expect(embeddings.getByText('The model could not be loaded.')).toBeInTheDocument();
    expect(store.getByText('Qdrant did not answer at this address.')).toBeInTheDocument();
    expect(screen.getAllByLabelText('error')).toHaveLength(2);
  });

  it('does not claim indexing works when the AI service did not answer', async () => {
    const { embeddings } = await show({ indexing: null, same_model: null, auto_index: null, recent_days: null });
    expect(embeddings.getByText(/did not answer, so indexing could not be checked/)).toBeInTheDocument();
    expect(embeddings.queryByText(/Working/)).not.toBeInTheDocument();
  });
});
