/** Browse asks the server for one page and searches there; an opened correlation lists its results. */
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import BrowseTab from '../../../components/scan/BrowseTab';
import CorrelationsTab from '../../../components/scan/CorrelationsTab';
import { scanApi } from '../../../lib/api';

const event = (i: number) => ({
  generated: 1, data: `user${i}@example.com`, module: 'sfp_test', hash: `h${i}`, type: 'EMAILADDR', risk: 0,
});

const lastQuery = (events: { mock: { calls: unknown[][] } }) => events.mock.calls[events.mock.calls.length - 1][1];

function show(ui: React.ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}><MemoryRouter>{ui}</MemoryRouter></QueryClientProvider>);
}

describe('paged results', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(scanApi, 'summary').mockResolvedValue({
      summary: {}, total_types: 1, details: [{ key: 'EMAILADDR', description: 'Email', total: 450 }],
    } as never);
    vi.spyOn(scanApi, 'correlations').mockResolvedValue({
      total: 1, correlations: [{ id: 'c1', title: 'Breached: user1@example.com', rule_name: 'Breached', rule_risk: 'HIGH' }],
    } as never);
  });

  it('Browse loads page by page and searches on the server', async () => {
    const events = vi.spyOn(scanApi, 'events').mockResolvedValue({ events: [event(1)], total: 450 } as never);
    show(<BrowseTab scanId="s1" />);
    fireEvent.click(await screen.findByText('Email'));
    expect(await screen.findByText('Page 1 of 3 (450 total)')).toBeTruthy();
    expect(events.mock.calls[0][1]).toMatchObject({ event_type: 'EMAILADDR', limit: 200, offset: 0 });
    fireEvent.click(screen.getByText(/Next/));
    await waitFor(() => expect(lastQuery(events)).toMatchObject({ offset: 200 }));
    fireEvent.change(screen.getByPlaceholderText('Filter events...'), { target: { value: 'bob' } });
    await waitFor(() => expect(lastQuery(events)).toMatchObject({ q: 'bob', offset: 0 }));
  });

  it('a correlation shows its title and, once opened, its results', async () => {
    const events = vi.spyOn(scanApi, 'events').mockResolvedValue({ events: [event(7)], total: 1 } as never);
    show(<CorrelationsTab scanId="s1" />);
    fireEvent.click(await screen.findByText('Breached: user1@example.com'));
    expect(await screen.findByText('user7@example.com')).toBeTruthy();
    expect(events.mock.calls[0][1]).toMatchObject({ correlation_id: 'c1' });
  });
});
