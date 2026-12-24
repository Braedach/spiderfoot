/** Every tab and section has an address: a link opens it, choosing it changes the address, and Back returns. */
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';
import { MemoryRouter, useLocation, useNavigate, type NavigateFunction } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import App from '../App';
import api from '../lib/api';
import { useAuthStore } from '../lib/auth';
import { saveReturnPath } from '../lib/returnPath';

const MODULES = ['sfp_dnsresolve', 'sfp_shodan'].map((name) => ({ name, descr: `About ${name}`, provides: [], consumes: [], opts: {} }));
const REPLIES: [RegExp, unknown][] = [
  [/\/scans\/s1\/summary/, { summary: {}, total_types: 2, details: [{ key: 'EMAILADDR', description: 'Email', total: 1 }, { key: 'IP_ADDRESS', description: 'Address', total: 1 }] }],
  [/\/scans\/s1\/(events|results)/, { events: [], total: 0 }],
  [/\/scans\/s1$/, { scan_id: 's1', name: 'Test scan', target: 'example.com', status: 'FINISHED' }],
  [/\/workspaces$/, { items: [{ workspace_id: 'w1', name: 'Family' }, { workspace_id: 'w2', name: 'Work' }] }],
  [/\/data\/modules$/, { items: MODULES }],
  [/\/notifications\/kinds/, { kinds: [], events: [] }],
  [/\/notifications\/(rules|destinations|deliveries)/, { rules: [], destinations: [], deliveries: [], total: 0 }],
  [/\/config$/, { config: { _maxthreads: 3, _dnsserver: '' } }],
  [/\/auth\/status/, { auth_required: false, sso_providers: [] }],
];

let address = '';
let navigate: NavigateFunction;
function Probe() {
  const { pathname, search } = useLocation();
  address = pathname + search;
  navigate = useNavigate();
  return null;
}

function open(at: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[at]}><App /><Probe /></MemoryRouter></QueryClientProvider>);
}
const tab = (name: string | RegExp) => screen.findByRole('tab', { name }, { timeout: 5000 });
const back = () => act(async () => { await navigate(-1); });

beforeEach(() => {
  sessionStorage.clear();
  window.location.hash = '';
  useAuthStore.setState({ user: null, isAuthenticated: false, authRequired: false, isLoading: false, accessToken: null });
  api.defaults.adapter = async (config) => {
    const reply = REPLIES.find(([path]) => path.test(config.url ?? ''));
    return { data: reply ? reply[1] : {}, status: 200, statusText: 'OK', headers: {}, config };
  };
});

describe('tabs', () => {
  it.each([
    ['/scans/s1', 'Summary', 'Log', 'log'],
    ['/workspaces/w1', 'Overview', 'Scans', 'scans'],
    ['/notifications', /Rules/, 'History', 'history'],
    ['/scans/new', 'By Search Type', 'By Profile', 'profile'],
    ['/settings', 'System', 'Data & Storage', 'data'],
  ])('%s: a tab is in the address, and Back returns to the last one', async (page, first, other, key) => {
    open(page);
    expect(await tab(first)).toHaveAttribute('aria-selected', 'true');
    fireEvent.click(await tab(other));
    expect(await tab(other)).toHaveAttribute('aria-selected', 'true');
    expect(address).toBe(`${page}?tab=${key}`);
    await back();
    expect(address).toBe(page);
    expect(await tab(first)).toHaveAttribute('aria-selected', 'true');
  });

  it.each([
    ['/scans/s1?tab=log', 'Log'],
    ['/workspaces/w1?tab=scans', 'Scans'],
    ['/notifications?tab=history', 'History'],
    ['/scans/new?tab=profile', 'By Profile'],
    ['/scans/s1?tab=nonsense', 'Summary'],
  ])('%s opens %s', async (page, name) => {
    open(page);
    expect(await tab(name)).toHaveAttribute('aria-selected', 'true');
  });
});

describe('sections', () => {
  it('the type of finding in Browse', async () => {
    open('/scans/s1?tab=browse&type=IP_ADDRESS');
    expect(await screen.findByRole('heading', { name: 'IP_ADDRESS' })).toBeInTheDocument();
    fireEvent.click(await screen.findByText('Email'));
    expect(address).toBe('/scans/s1?tab=browse&type=EMAILADDR');
    fireEvent.click(await tab('Log'));
    expect(address).toBe('/scans/s1?tab=log');
  });

  it('a workspace, and its tab stays when another is opened', async () => {
    open('/workspaces');
    fireEvent.click(await screen.findByText('Family'));
    expect(address).toBe('/workspaces/w1');
    fireEvent.click(await tab('Targets'));
    fireEvent.click(screen.getByText('Work'));
    expect(address).toBe('/workspaces/w2?tab=targets');
  });

  it('a settings section', async () => {
    open('/settings?section=network');
    expect(await screen.findByRole('heading', { name: 'Network & Proxy' })).toBeInTheDocument();
  });

  it('a module, on the Modules page and in Documentation', async () => {
    const page = open('/modules?module=sfp_shodan');
    expect(await screen.findByText('Kind and reach')).toBeInTheDocument();
    page.unmount();
    open('/documentation?module=sfp_shodan');
    fireEvent.click(await screen.findByText(/Back to modules/));
    expect(address).toBe('/documentation');
    fireEvent.click(await screen.findByText('sfp_dnsresolve'));
    expect(address).toBe('/documentation?module=sfp_dnsresolve');
  });

  it('a section of a guide', async () => {
    open('/documentation?tab=guides&guide=running-a-scan&section=the-ai-report');
    expect(await screen.findByText(/It is written from the scan's stored findings/)).toBeInTheDocument();
  });

  it('the page and status of the list of scans, but never the search text', async () => {
    open('/scans?status=FINISHED&page=2');
    const status = await screen.findByLabelText('Filter by scan status');
    expect(status).toHaveValue('FINISHED');
    fireEvent.change(screen.getByPlaceholderText(/Search by name/), { target: { value: 'example.com' } });
    await waitFor(() => expect(address).toBe('/scans?status=FINISHED'));
  });
});

describe('signing in', () => {
  it('through an identity provider opens the page that was asked for', async () => {
    saveReturnPath('/scans/s1?tab=log');
    window.location.hash = '#access_token=abc';
    open('/');
    await waitFor(() => expect(address).toBe('/scans/s1?tab=log'));
  });
});
