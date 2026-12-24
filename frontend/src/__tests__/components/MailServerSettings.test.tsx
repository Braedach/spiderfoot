/**
 * Settings > Mail Server: saving keeps the password, the port follows the security, and only administrators change it.
 */
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<Record<string, unknown>>('../../lib/api');
  return { ...actual, mailServerApi: { get: vi.fn(), save: vi.fn(), remove: vi.fn(), test: vi.fn() } };
});

import { MailServerSettings } from '../../components/MailServerSettings';
import { mailServerApi, type MailServer } from '../../lib/api';
import { useAuthStore } from '../../lib/auth';

const api = vi.mocked(mailServerApi);
const SERVER: MailServer = {
  set: true, unreadable: false, secrets_set: ['password'], values: { host: 'smtp.example.com', port: 587, security: 'starttls' },
  fields: [
    { key: 'host', label: 'Mail server', type: 'text', required: true },
    { key: 'security', label: 'Security', type: 'select', options: [{ value: 'starttls', label: 'STARTTLS' }, { value: 'none', label: 'None' }] },
    { key: 'port', label: 'Port', type: 'number', required: true, default: 587 },
    { key: 'password', label: 'Password', type: 'password', secret: true },
  ],
};

function show() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter><MailServerSettings notify={vi.fn()} /></MemoryRouter></QueryClientProvider>);
}

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({ authRequired: false });
  api.get.mockResolvedValue(SERVER);
  api.save.mockResolvedValue(SERVER);
});

describe('MailServerSettings', () => {
  it('moves the port with the security and leaves the password alone', async () => {
    show();
    fireEvent.change(await screen.findByLabelText('Security'), { target: { value: 'none' } });
    expect(screen.getByLabelText('Port')).toHaveValue(25);
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ host: 'smtp.example.com', port: '25', security: 'none' }));
  });

  it('shows why a test message did not go out', async () => {
    api.test.mockResolvedValue({ ok: false, error: 'The mail server does not offer STARTTLS on port 25' });
    show();
    fireEvent.change(await screen.findByLabelText('Send a test message'), { target: { value: 'a@example.com' } });
    fireEvent.click(screen.getByRole('button', { name: 'Send' }));
    expect(await screen.findByText('The mail server does not offer STARTTLS on port 25')).toBeInTheDocument();
  });

  it('is read-only for anyone but an administrator', async () => {
    useAuthStore.setState({ authRequired: true, user: { role: 'analyst' } as never });
    show();
    expect(await screen.findByLabelText('Mail server')).toBeDisabled();
    expect(screen.queryByRole('button')).toBeNull();
  });
});
