import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const { reportStart, reportStatus, reportResult, listByWorkspace } = vi.hoisted(() => ({
  reportStart: vi.fn(), reportStatus: vi.fn(), reportResult: vi.fn(), listByWorkspace: vi.fn(),
}));
vi.mock('../../lib/api', () => ({
  agentsApi: { reportStart, reportStatus, reportResult },
  reportsApi: { listByWorkspace, get: vi.fn(), delete: vi.fn() },
}));

import WorkspaceReportCard from '../../components/workspace/WorkspaceReportCard';

function renderCard(scanIds: string[]) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <WorkspaceReportCard workspaceId="ws_1" workspace={{ workspace_id: 'ws_1', name: 'Pat' } as never} scanIds={scanIds} />
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  localStorage.clear();
  [reportStart, reportStatus, reportResult, listByWorkspace].forEach((f) => f.mockReset());
  listByWorkspace.mockResolvedValue([]);
});

describe('WorkspaceReportCard', () => {
  it('says what the report covers', () => {
    renderCard(['S1']);
    expect(screen.getByText(/newest finished scan of each target/)).toBeTruthy();
  });

  it('starts a background report job over all the workspace scans and shows its steps', async () => {
    reportStart.mockResolvedValue({ job_id: 'J1', status: 'running', phase: 'digest', elapsed_s: 1, phase_elapsed_s: 1,
      steps: [{ key: 'digest', label: 'Reading the events', state: 'running' }] });
    renderCard(['S1', 'S2']);
    fireEvent.click(screen.getByRole('button', { name: /AI Report/ }));
    await waitFor(() => expect(reportStart).toHaveBeenCalled());
    expect(reportStart.mock.calls[0][0]).toMatchObject({ scan_ids: ['S1', 'S2'], target: 'Pat', workspace_id: 'ws_1' });
    expect(await screen.findByText(/Writing the workspace report/)).toBeTruthy();
    expect(screen.getByText(/Reading the events/)).toBeTruthy();
  });

  it('cannot start a report without scans', () => {
    renderCard([]);
    expect((screen.getByRole('button', { name: /AI Report/ }) as HTMLButtonElement).disabled).toBe(true);
  });
});
