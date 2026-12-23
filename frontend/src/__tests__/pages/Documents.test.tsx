/** Documents page, and attaching documents on New Scan. */
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

vi.mock('../../lib/api', async () => ({
  ...(await vi.importActual<Record<string, unknown>>('../../lib/api')),
  documentApi: { list: vi.fn(), get: vi.fn(), upload: vi.fn(), delete: vi.fn() },
  agentApi: { analyzeDocument: vi.fn() },
}));

import Documents from '../../pages/Documents';
import { AttachDocuments } from '../../components/documents/AttachDocuments';
import { agentApi, documentApi } from '../../lib/api';

const doc = {
  id: 'doc-1', name: 'review.docx', kind: 'docx', kind_label: 'Word document', size: 2048, pages: 0, sha256: 'ab'.repeat(32),
  characters: 40, metadata: { Author: 'Robin' }, warnings: [], created: 1_790_000_000, created_by: 'admin', total_indicators: 2,
  indicators: { domain: ['vpn.example.com'], url: ['https://bad.example.net/x'] },
};
const list = (documents: unknown[]) => ({
  documents, limits: { file_bytes: 1000, documents: 500, per_scan: 2 }, indicator_types: { domain: 'Host names', url: 'Web links' },
});

function show(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}><MemoryRouter>{ui}</MemoryRouter></QueryClientProvider>);
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(documentApi.list).mockResolvedValue(list([doc]) as never);
  vi.mocked(documentApi.get).mockResolvedValue({ ...doc, text: 'Remote access: vpn.example.com' } as never);
});

describe('Documents', () => {
  it('says that the feature is new and its design inferred', async () => {
    show(<Documents />);
    expect(await screen.findByText('New feature: its design is inferred')).toBeTruthy();
  });

  it('starts a scan from a finding, and never makes a link in the document clickable', async () => {
    show(<Documents />);
    const scan = await screen.findByRole('link', { name: 'Scan vpn.example.com' });
    expect(scan.getAttribute('href')).toBe('/scans/new?target=vpn.example.com&document=doc-1');
    expect(screen.getByText('https://bad.example.net/x').closest('a')).toBeNull();
  });

  it('sends the text to the AI provider only when asked', async () => {
    vi.mocked(agentApi.analyzeDocument).mockResolvedValue({ data: { summary: 'A remote access review.' } } as never);
    show(<Documents />);
    fireEvent.click(await screen.findByRole('tab', { name: 'Text' }));
    const ask = await screen.findByRole('button', { name: 'Summarise with AI' });
    expect(agentApi.analyzeDocument).not.toHaveBeenCalled();
    fireEvent.click(ask);
    expect(await screen.findByText('A remote access review.')).toBeTruthy();
  });

  it('shows why a file was refused, and does not send one that is too large', async () => {
    vi.mocked(documentApi.upload).mockRejectedValue({ isAxiosError: true, response: { status: 415, data: { detail: 'This kind of file cannot be read.' } } });
    const { container } = show(<Documents />);
    await screen.findByRole('link', { name: 'Scan vpn.example.com' });
    const input = container.querySelector('input[type=file]')!;
    fireEvent.change(input, { target: { files: [new File(['x'.repeat(2000)], 'large.txt')] } });
    expect(await screen.findByText(/The file is larger than/)).toBeTruthy();
    expect(documentApi.upload).not.toHaveBeenCalled();
    fireEvent.change(input, { target: { files: [new File(['x'], 'tool.txt')] } });
    expect(await screen.findByText(/This kind of file cannot be read/)).toBeTruthy();
  });

  it('asks before it deletes', async () => {
    vi.mocked(documentApi.delete).mockResolvedValue({} as never);
    show(<Documents />);
    fireEvent.click(await screen.findByRole('button', { name: 'Delete review.docx' }));
    expect(documentApi.delete).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(documentApi.delete).toHaveBeenCalledWith('doc-1'));
  });
});

describe('AttachDocuments', () => {
  it('attaches a stored document and stops at the most a scan can take', async () => {
    const onChange = vi.fn();
    const { unmount } = show(<AttachDocuments attached={[]} onChange={onChange} />);
    fireEvent.change(await screen.findByLabelText('Attach an uploaded document'), { target: { value: 'doc-1' } });
    expect(onChange.mock.calls[0][0]([])).toEqual(['doc-1']);
    expect(onChange.mock.calls[0][0](['a', 'b'])).toEqual(['a', 'b']);
    unmount();
    show(<AttachDocuments attached={['doc-1', 'gone']} onChange={onChange} />);
    expect(await screen.findByText('A scan can take 2 documents.')).toBeTruthy();
    expect(screen.getByText('Deleted document')).toBeTruthy();
  });
});
