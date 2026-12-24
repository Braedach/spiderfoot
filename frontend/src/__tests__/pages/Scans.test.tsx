/**
 * Smoke tests for Scans page.
 */
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { AxiosError } from 'axios';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<Record<string, unknown>>('../../lib/api');
  return {
    ...actual,
    scanApi: {
      list: vi.fn().mockResolvedValue({ scans: [], total: 0 }),
      search: vi.fn().mockResolvedValue({ results: [] }),
      stop: vi.fn(),
      delete: vi.fn(),
      rerun: vi.fn(),
      clone: vi.fn(),
      bulkStop: vi.fn(),
      bulkDelete: vi.fn(),
      exportEvents: vi.fn(),
    },
    SCAN_STATUSES: ['RUNNING', 'FINISHED', 'ABORTED', 'ERROR-FAILED'],
  };
});

import Scans from '../../pages/Scans';
import { scanApi } from '../../lib/api';

function createWrapper() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return ({ children }: { children: React.ReactNode }) => (
    <QueryClientProvider client={qc}>
      <MemoryRouter>{children}</MemoryRouter>
    </QueryClientProvider>
  );
}

describe('Scans', () => {
  beforeEach(() => vi.clearAllMocks());

  it('renders the page header', async () => {
    render(<Scans />, { wrapper: createWrapper() });
    expect(screen.getByText('Scans')).toBeTruthy();
  });

  it('shows empty state when no scans exist', async () => {
    render(<Scans />, { wrapper: createWrapper() });
    await waitFor(() => {
      expect(screen.getByText(/No scans found/i)).toBeTruthy();
    });
  });

  const twoScans = ['S1', 'S2'].map((scan_id) => ({
    scan_id, name: `Scan ${scan_id}`, target: 'example.com', status: 'FINISHED', created: 1, started: 1, ended: 2, result_count: 1,
  }));

  it('says that the AI report goes too, and drops the copy in this browser', async () => {
    vi.mocked(scanApi.list).mockResolvedValue({ items: twoScans, total: 2, pages: 1 } as never);
    vi.mocked(scanApi.delete).mockResolvedValue({});
    ['sf_report_S1', 'sf_report_job_S1', 'sf_report_S2'].forEach((k) => localStorage.setItem(k, 'x'));
    render(<Scans />, { wrapper: createWrapper() });
    fireEvent.click((await screen.findAllByTitle('Delete scan'))[0]);
    const dialog = screen.getByText(/AI report go too/).closest('div')!.parentElement!;
    expect(localStorage.getItem('sf_report_S1')).toBe('x');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(localStorage.getItem('sf_report_S1')).toBeNull());
    expect(vi.mocked(scanApi.delete).mock.calls[0][0]).toBe('S1');
    expect(localStorage.getItem('sf_report_job_S1')).toBeNull();
    expect(localStorage.getItem('sf_report_S2')).toBe('x');
  });

  it('deleting several drops only the copies of the scans that were deleted', async () => {
    vi.mocked(scanApi.list).mockResolvedValue({ items: twoScans, total: 2, pages: 1 } as never);
    vi.mocked(scanApi.bulkDelete).mockResolvedValue({ deleted: ['S1'], errors: [{ scan_id: 'S2', error: 'Still finishing' }] });
    ['sf_report_S1', 'sf_report_S2'].forEach((k) => localStorage.setItem(k, 'x'));
    render(<Scans />, { wrapper: createWrapper() });
    await screen.findAllByText('Scan S1');
    screen.getAllByRole('checkbox').slice(-2).forEach((box) => fireEvent.click(box));
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    const dialog = screen.getByText(/delete 2 scan/).closest('div')!.parentElement!;
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(localStorage.getItem('sf_report_S1')).toBeNull());
    expect(localStorage.getItem('sf_report_S2')).toBe('x');
    expect(await screen.findByText(/1 deleted, 1 not deleted. Still finishing/)).toBeTruthy();
  });

  it.each([['RUNNING', true], ['STARTING', true], ['ABORT-REQUESTED', true], ['FINISHED', false]])(
    'the prompt for a scan that is %s says it is stopped first: %s', async (status, said) => {
      vi.mocked(scanApi.list).mockResolvedValue({ items: [{ ...twoScans[0], status }], total: 1, pages: 1 } as never);
      render(<Scans />, { wrapper: createWrapper() });
      fireEvent.click(await screen.findByTitle('Delete scan'));
      expect(!!screen.queryByText(/still running. It is stopped first/)).toBe(said);
    });

  it('says why a scan was not deleted', async () => {
    vi.mocked(scanApi.list).mockResolvedValue({ items: twoScans, total: 2, pages: 1 } as never);
    vi.mocked(scanApi.delete).mockRejectedValue(
      new AxiosError('Request failed', '409', undefined, undefined, { status: 409, data: { detail: 'Delete it again in a few minutes.' } } as never));
    render(<Scans />, { wrapper: createWrapper() });
    fireEvent.click((await screen.findAllByTitle('Delete scan'))[0]);
    fireEvent.click(within(screen.getByText(/AI report go too/).closest('div')!.parentElement!).getByRole('button', { name: 'Delete' }));
    expect(await screen.findByText(/Delete it again in a few minutes/)).toBeTruthy();
  });
});
