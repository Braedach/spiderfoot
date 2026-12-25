/** Launching scans from a workspace: one per ticked target, and active testing needs a confirmation. */
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const { multiScan, row } = vi.hoisted(() => ({
  multiScan: vi.fn(),
  row: (target_id: string, value: string, profile: string | null, active = false) => ({
    target_id, value, type: 'X', search: profile, profile, module_count: 3, invasive_modules: [], requires_authorisation: active,
  }),
}));

vi.mock('../../lib/api', async (orig) => {
  const actual = await orig<typeof import('../../lib/api')>();
  return {
    ...actual,
    workspaceApi: {
      ...actual.workspaceApi,
      launchPlan: vi.fn().mockResolvedValue({ max_targets: 20, targets: [
        row('name', 'Pat Example', 'person-name'), row('mail', 'pat@example.com', 'email-address'),
        row('dom', 'example.com', 'full-footprint', true), row('coin', '1Boat', null),
      ] }),
      multiScan: (...a: unknown[]) => multiScan(...a),
    },
  };
});

import WorkspaceLaunchDialog from '../../components/workspace/WorkspaceLaunchDialog';

const onStarted = vi.fn();
const show = () => render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <WorkspaceLaunchDialog workspaceId="ws1" onClose={() => {}} onStarted={onStarted} />
  </QueryClientProvider>,
);
const start = () => screen.getByRole('button', { name: /^Start \d+ scan/ }) as HTMLButtonElement;
const box = (value: string) => screen.getByText(value).closest('label')!.querySelector('input') as HTMLInputElement;

beforeEach(() => {
  onStarted.mockClear();
  multiScan.mockReset().mockResolvedValue({ started: [{ target_id: 'name', value: 'Pat Example', scan_id: 'A' }], failed: [], message: 'ok' });
});

describe('WorkspaceLaunchDialog', () => {
  it('ticks every target that has a search, and will not start active testing unconfirmed', async () => {
    show();
    await screen.findByText('Pat Example');
    expect(start().textContent).toContain('Start 3 scans');
    expect(box('1Boat').disabled).toBe(true);
    expect(start().disabled).toBe(true);
    fireEvent.click(screen.getByText(/I am authorised to test these targets/));
    expect(start().disabled).toBe(false);
    fireEvent.click(start());
    await waitFor(() => expect(multiScan).toHaveBeenCalledWith('ws1',
      { target_ids: ['name', 'mail', 'dom'], scope: 'external', authorised_to_test: true }));
    await waitFor(() => expect(onStarted).toHaveBeenCalled());
  });

  it('says for Internal scans only that private, possibly shared addresses are tested too', async () => {
    show();
    await screen.findByText('Pat Example');
    expect(screen.queryByText(/other sites may share/)).toBeNull();
    fireEvent.click(screen.getByRole('radio', { name: /Internal/ }));
    expect(await screen.findByText(/probes\)\. Internal scans also test the private addresses .* other sites may share/)).toBeInTheDocument();
  });

  it('needs no confirmation once the active target is unticked', async () => {
    show();
    await screen.findByText('Pat Example');
    fireEvent.click(box('example.com'));
    fireEvent.click(start());
    await waitFor(() => expect(multiScan).toHaveBeenCalledWith('ws1', { target_ids: ['name', 'mail'], scope: 'external' }));
  });

  it('stays open and says why when nothing could start', async () => {
    multiScan.mockResolvedValue({ started: [], failed: [{ target_id: 'name', value: 'Pat Example', error: 'database is down' }], message: '' });
    show();
    await screen.findByText('Pat Example');
    fireEvent.click(box('example.com'));
    fireEvent.click(start());
    expect(await screen.findByText(/database is down/)).toBeInTheDocument();
    expect(onStarted).not.toHaveBeenCalled();
  });
});
