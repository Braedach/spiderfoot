/**
 * Smoke tests for SSOSettings page.
 */
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<Record<string, unknown>>('../../lib/api');
  return {
    ...actual,
    default: {
      get: vi.fn().mockResolvedValue({ data: { providers: [] } }),
      patch: vi.fn().mockResolvedValue({ data: {} }),
    },
  };
});

import { authApi } from '../../lib/api';
import SSOSettingsPage from '../../pages/SSOSettings';

function createWrapper() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={qc}>
      <MemoryRouter>{children}</MemoryRouter>
    </QueryClientProvider>
  );
}

describe('SSOSettingsPage', () => {
  beforeEach(() => vi.clearAllMocks());

  it('renders page heading', async () => {
    render(<SSOSettingsPage />, { wrapper: createWrapper() });
    expect(screen.getByText('SSO Settings')).toBeTruthy();
  });

  it('sets document title', async () => {
    render(<SSOSettingsPage />, { wrapper: createWrapper() });
    expect(document.title).toContain('SSO Settings');
  });

  describe('SAML', () => {
    const saved = {
      id: 'p1', name: 'Company', protocol: 'saml', enabled: false, default_role: 'viewer', allowed_domains: '',
      auto_create_users: true, attribute_mapping: '{"email":"x-mail","group_role_map":{"ops":"operator"}}', group_attribute: 'groups',
      admin_group: '', created_at: 0, updated_at: 0, idp_entity_id: 'https://idp/e', idp_sso_url: 'https://idp/sso', idp_certificate: 'PEM',
      sp_entity_id: 'https://sf.example/api/v1/auth/sso/saml/metadata/p1', sp_acs_url: 'https://sf.example/api/v1/auth/sso/saml/acs/p1',
    };

    it('is labelled under development, starts off and cannot make everyone an administrator', async () => {
      const create = vi.spyOn(authApi, 'createSsoProvider').mockResolvedValue({});
      vi.spyOn(authApi, 'ssoProviders').mockResolvedValue({ items: [] });
      render(<SSOSettingsPage />, { wrapper: createWrapper() });
      fireEvent.click(screen.getByText('Add Provider'));
      expect(screen.queryByText('Under development')).toBeNull();
      fireEvent.change(screen.getByLabelText('Protocol'), { target: { value: 'saml' } });
      expect(screen.getByText('Under development')).toBeTruthy();
      expect(screen.queryByRole('option', { name: 'Admin' })).toBeNull();
      fireEvent.change(screen.getByPlaceholderText('e.g. Keycloak'), { target: { value: 'Company' } });
      fireEvent.change(screen.getByLabelText('Provider entity ID'), { target: { value: 'https://idp/e' } });
      fireEvent.change(screen.getByLabelText('Provider sign-in URL'), { target: { value: 'https://idp/sso' } });
      fireEvent.change(screen.getByLabelText('Provider signing certificate'), { target: { value: 'PEM' } });
      fireEvent.click(screen.getByText('Create Provider'));
      await waitFor(() => expect(create).toHaveBeenCalled());
      expect(create.mock.calls[0][0]).toMatchObject({
        protocol: 'saml', enabled: false, default_role: 'viewer', public_url: window.location.origin, idp_entity_id: 'https://idp/e',
      });
    });

    it('shows the addresses to enter at the provider, and keeps mappings the form does not show', async () => {
      const update = vi.spyOn(authApi, 'updateSsoProvider').mockResolvedValue({});
      vi.spyOn(authApi, 'ssoProviders').mockResolvedValue({ items: [saved] });
      render(<SSOSettingsPage />, { wrapper: createWrapper() });
      expect(await screen.findByText(saved.sp_acs_url)).toBeTruthy();
      expect(screen.getByText(saved.sp_entity_id)).toBeTruthy();
      expect(screen.getByText('Under development')).toBeTruthy();
      fireEvent.click(screen.getByTitle('Edit provider'));
      fireEvent.click(screen.getByText('Save Changes'));
      await waitFor(() => expect(update).toHaveBeenCalled());
      const body = update.mock.calls[0][1] as Record<string, string>;
      expect(JSON.parse(body.attribute_mapping)).toEqual({ email: 'x-mail', group_role_map: { ops: 'operator' } });
      expect(body.public_url).toBe('https://sf.example');
    });
  });
});
