import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { describe, expect, it, vi } from 'vitest';

const status = vi.hoisted(() => vi.fn());
vi.mock('../../lib/api', async () => ({ ...(await vi.importActual<object>('../../lib/api')), ragApi: { status } }));

import { SearchIndexStatus } from '../../components/SearchIndexStatus';
import type { SearchStatus } from '../../lib/api';

const local = { provider: 'fastembed', model: 'all-MiniLM-L6-v2', dimensions: 384, sends_to: null, ok: true, message: null };
const healthy: SearchStatus = {
  search: local, indexing: local, same_model: true,
  vector_store: { url: 'http://qdrant:6333', reachable: true, findings: 7, dimensions: 384, message: null },
};

async function show(change: Partial<SearchStatus> = {}) {
  status.mockResolvedValue({ ...healthy, ...change });
  render(<QueryClientProvider client={new QueryClient()}><SearchIndexStatus /></QueryClientProvider>);
  await screen.findByText('Embeddings:');
}

describe('search index status on AI Connections', () => {
  it('shows the model, where text goes and the Qdrant address, with nothing to edit', async () => {
    await show();
    const card = screen.getByRole('region', { name: 'Search index' });
    expect(card).toHaveTextContent('fastembed, all-MiniLM-L6-v2. Finding text stays in the stack.');
    expect(card).toHaveTextContent('http://qdrant:6333. 7 findings indexed.');
    expect(screen.getAllByLabelText('ok')).toHaveLength(2);
    expect(screen.queryByRole('textbox')).not.toBeInTheDocument();
  });

  it('shows why a part does not work', async () => {
    await show({
      indexing: { ...local, ok: false, message: 'The model could not be loaded.' },
      vector_store: { url: 'http://qdrant:6333', reachable: false, findings: null, dimensions: null, message: 'Qdrant did not answer at this address.' },
    });
    expect(screen.getAllByLabelText('error')).toHaveLength(2);
    expect(screen.getByText(/The model could not be loaded/)).toBeInTheDocument();
    expect(screen.getByText(/Qdrant did not answer/)).toBeInTheDocument();
  });

  it('says so when indexing and searching use different models', async () => {
    await show({ search: { ...local, provider: 'ollama', model: 'nomic-embed-text', sends_to: '192.0.2.5' }, same_model: false });
    expect(screen.getByText(/indexed with fastembed, all-MiniLM-L6-v2, but searched with ollama, nomic-embed-text/)).toBeInTheDocument();
    expect(screen.getByText(/sent to 192.0.2.5/)).toBeInTheDocument();
  });

  it('warns, and does not claim it works, when the AI service did not answer', async () => {
    await show({ indexing: null, same_model: null });
    expect(screen.getByLabelText('warning')).toBeInTheDocument();
    expect(screen.getByText(/could not be checked/)).toBeInTheDocument();
  });
});
