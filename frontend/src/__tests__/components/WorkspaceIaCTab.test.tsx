/** The workspace IaC generator: scans without results, and scans removed after a bundle was made. */
import { render, screen, fireEvent } from '@testing-library/react';
import { describe, it, expect, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { workspaceScans } from '../../lib/workspaceScans';
import type { Scan, WorkspaceTarget } from '../../lib/api';

vi.mock('mermaid', () => ({ default: { initialize: vi.fn(), render: vi.fn().mockResolvedValue({ svg: '<svg></svg>' }) } }));
vi.mock('../../lib/api', async (orig) => {
  const actual = await orig<typeof import('../../lib/api')>();
  return {
    ...actual,
    iacApi: {
      ...actual.iacApi,
      generate: vi.fn().mockImplementation((id: string) => Promise.resolve(id === 'empty'
        // what the server answers for a scan with no results: no profile_summary
        ? { scan_id: id, message: 'No events found', bundle: {}, validation: [] }
        : { scan_id: id, bundle: { terraform: { 'main.tf': id } }, files: { terraform: ['main.tf'] }, validation: [],
          profile_summary: { ip_count: 1, port_count: 1, service_count: 0 } })),
    },
  };
});

import WorkspaceIaCTab from '../../components/workspace/WorkspaceIaCTab';

const scan = (scan_id: string, target = 'example.com') => ({ scan_id, name: scan_id, target, status: 'FINISHED' }) as Scan;
const client = new QueryClient();
const tab = (scans: Scan[]) => (
  <QueryClientProvider client={client}><WorkspaceIaCTab workspaceId="ws1" targets={[]} scans={scans} /></QueryClientProvider>
);
const generate = () => fireEvent.click(screen.getByRole('button', { name: /Generate Workspace IaC/ }));

describe('WorkspaceIaCTab', () => {
  it('finishes when a scan has no results, and keeps both bundles of one target', async () => {
    render(tab([scan('one'), scan('two'), scan('empty')]));
    generate();
    expect(await screen.findByText(/2 files across 1 categories/)).toBeInTheDocument();
    expect(screen.getByText(/No results to build from/)).toBeInTheDocument();
    expect(screen.queryByText(/Generating…/)).not.toBeInTheDocument();
  });

  it('clears the bundle when one of its scans is removed, and includes a scan added later', async () => {
    const view = render(tab([scan('one'), scan('two')]));
    generate();
    await screen.findByText(/2 files across 1 categories/);
    view.rerender(tab([scan('one'), scan('three')]));
    expect(await screen.findByText(/the bundle was cleared/)).toBeInTheDocument();
    expect(screen.queryByText(/files across/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Generate Workspace IaC \(2 scans\)/ })).toBeInTheDocument();
  });
});

describe('workspaceScans', () => {
  it('matches a name scan to its target although the scan stores it in quote marks', () => {
    const targets = [{ target_id: 't', value: 'Pat Example', type: 'HUMAN_NAME', added_time: 0 }] as WorkspaceTarget[];
    const all = [scan('byName', '"pat example"'), scan('linked', 'other.example'), scan('unrelated', 'x.example')];
    expect(workspaceScans(all, new Set(['linked']), targets).map((s) => s.scan_id)).toEqual(['linked', 'byName']);
  });
});
