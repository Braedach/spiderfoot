/**
 * Access tokens: all of them for administrators (Settings), a user's own on the Account page.
 */
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const calls = vi.hoisted(() => ({ authApiKeys: vi.fn(), authApiKeysMine: vi.fn(), revokeAuthApiKey: vi.fn() }));
vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<{ authApi: object }>('../../lib/api');
  return { ...actual, authApi: { ...actual.authApi, ...calls } };
});

import ApiKeys from '../../pages/ApiKeys';

const token = (name: string) => ({
  id: name, user_id: 'u', name, key_prefix: 'sf_abc', role: 'analyst', status: 'active', expires_at: 0,
  allowed_modules: '', allowed_endpoints: '', rate_limit: 0, last_used: 0, created_at: 1, updated_at: 1,
});

function show(own?: boolean) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={qc}><ApiKeys own={own} /></QueryClientProvider>);
}

describe('ApiKeys', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    calls.authApiKeys.mockResolvedValue({ items: [token('everyone')] });
    calls.authApiKeysMine.mockResolvedValue({ items: [token('mine')] });
    calls.revokeAuthApiKey.mockResolvedValue({});
  });

  it('lists every token and makes new ones', async () => {
    show();
    expect(await screen.findByText('everyone')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Generate Token' })).toBeInTheDocument();
    expect(calls.authApiKeysMine).not.toHaveBeenCalled();
  });

  it('own: lists only your tokens, which you can revoke, and makes none', async () => {
    show(true);
    expect(await screen.findByText('mine')).toBeInTheDocument();
    expect(calls.authApiKeys).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: 'Generate Token' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByTitle('Revoke key'));
    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }));
    await waitFor(() => expect(calls.revokeAuthApiKey).toHaveBeenCalledWith('mine'));
  });
});
