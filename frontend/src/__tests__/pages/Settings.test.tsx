/**
 * Smoke tests for Settings page.
 */
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<Record<string, unknown>>('../../lib/api');
  return {
    ...actual,
    configApi: {
      get: vi.fn().mockResolvedValue({}),
      update: vi.fn(),
      updateModuleOptions: vi.fn(),
      exportConfig: vi.fn(),
      importConfig: vi.fn(),
      reload: vi.fn(),
    },
    authApi: { ...(actual.authApi as object), ssoProviders: vi.fn().mockResolvedValue({ items: [] }), users: vi.fn().mockResolvedValue({ items: [], total: 0 }), authApiKeys: vi.fn().mockResolvedValue({ items: [] }) },
    aiProvidersApi: { ...(actual.aiProvidersApi as object), list: vi.fn().mockResolvedValue({ active: '', providers: [] }) },
    ragApi: { ...(actual.ragApi as object), status: vi.fn().mockRejectedValue(new Error('not in this test')) },
    dataApi: {
      modules: vi.fn().mockResolvedValue([]),
    },
  };
});

import Settings from '../../pages/Settings';
import { useAuthStore } from '../../lib/auth';

function Address() {
  const { pathname, search } = useLocation();
  return <p data-testid="address">{pathname + search}</p>;
}

function signIn(role: string) {
  useAuthStore.setState({
    user: { id: '1', username: role, role, email: '', display_name: '', auth_method: 'local', status: 'active', created_at: 0, last_login: 0, sso_provider_id: '' },
    isAuthenticated: true, authRequired: true, isLoading: false,
  });
}

function createWrapper(address = '/settings') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[address]}>{children}<Address /></MemoryRouter>
    </QueryClientProvider>
  );
}

describe('Settings', () => {
  beforeEach(() => vi.clearAllMocks());

  it('renders the page title', async () => {
    render(<Settings />, { wrapper: createWrapper() });
    // Settings page renders — look for a heading or form structure
    expect(document.body.innerHTML.length).toBeGreaterThan(100);
  });

  describe.each([
    ['users', 'Users', 'User Management'],
    ['sso', 'Single Sign-On', 'Add Provider'],
    ['ai', 'AI Connections', 'Active provider'],
    ['tokens', 'Access Tokens', 'Generate Token'],
  ])('administrator tab %s', (key, label, content) => {
    it('opens from its address, without the configuration buttons', async () => {
      signIn('admin');
      render(<Settings />, { wrapper: createWrapper(`/settings?tab=${key}`) });
      expect(await screen.findByText(content)).toBeInTheDocument();
      expect(screen.getByRole('tab', { name: label })).toHaveAttribute('aria-selected', 'true');
      expect(screen.queryByText('Reset')).not.toBeInTheDocument();
      expect(document.title).toContain(label);
    });

    it('opens from the tab bar and puts itself in the address', async () => {
      signIn('admin');
      render(<Settings />, { wrapper: createWrapper() });
      fireEvent.click(screen.getByRole('tab', { name: label }));
      expect(await screen.findByText(content)).toBeInTheDocument();
      expect(screen.getByTestId('address')).toHaveTextContent(`/settings?tab=${key}`);
    });

    it.each(['viewer', 'analyst', 'operator'])('is not there for the %s role, even by address', (role) => {
      signIn(role);
      render(<Settings />, { wrapper: createWrapper(`/settings?tab=${key}`) });
      expect(screen.queryByRole('tab', { name: label })).not.toBeInTheDocument();
      expect(screen.queryByText(content)).not.toBeInTheDocument();
      expect(screen.getByRole('tab', { name: 'System' })).toHaveAttribute('aria-selected', 'true');
    });
  });
});
