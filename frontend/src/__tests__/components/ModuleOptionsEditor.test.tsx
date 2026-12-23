import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import ModuleOptionsEditor from '../../components/ModuleOptionsEditor';
import { configApi, dataApi, type Module } from '../../lib/api';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../../lib/api')>('../../lib/api');
  return {
    ...actual,
    configApi: { ...actual.configApi, updateModuleOptions: vi.fn().mockResolvedValue({}) },
    dataApi: { ...actual.dataApi, testModuleKey: vi.fn().mockResolvedValue({ status: 'refused', message: 'The service refused the key (HTTP 401).' }) },
  };
});

const mod = {
  name: 'sfp_example',
  opts: { api_key: 'secret-value', max_results: 25, verify: true, note: 'hello' },
  type: { key: { need: 'required', options: ['api_key'] } },
  optdescs: { api_key: 'Your API key', max_results: 'How many results' },
} as unknown as Module;

function renderEditor(onResult = vi.fn()) {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ModuleOptionsEditor module={mod} onResult={onResult} />
    </QueryClientProvider>,
  );
  return onResult;
}

describe('ModuleOptionsEditor', () => {
  beforeEach(() => vi.clearAllMocks());

  it('keeps the browser from filling a saved sign-in into the key box', () => {
    // Chrome ignores autocomplete="off" on a password box: it filled the sign-in password here and the username into
    // the page's search box, which then showed "No modules found".
    renderEditor();
    expect(screen.getByLabelText('api_key').getAttribute('autocomplete')).toBe('new-password');
  });

  it('masks API keys until revealed and lists them first', () => {
    renderEditor();
    const key = screen.getByLabelText('api_key') as HTMLInputElement;
    expect(key.type).toBe('password');
    fireEvent.click(screen.getByLabelText('Show api_key'));
    expect(key.type).toBe('text');
    const labels = screen.getAllByText(/^(api_key|max_results|note|verify)$/).map((e) => e.textContent);
    expect(labels[0]).toBe('api_key');
  });

  it('saves only the edited options, including an API key', async () => {
    const onResult = renderEditor();
    const save = screen.getByText('Save changes').closest('button') as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('api_key'), { target: { value: 'new-key' } });
    fireEvent.change(screen.getByLabelText('max_results'), { target: { value: '50' } });
    expect(save.disabled).toBe(false);
    fireEvent.click(save);
    await waitFor(() => expect(configApi.updateModuleOptions).toHaveBeenCalledWith('sfp_example', { api_key: 'new-key', max_results: '50' }));
    await waitFor(() => expect(onResult).toHaveBeenCalledWith('success', 'sfp_example saved'));
  });

  it('can toggle a boolean option', async () => {
    renderEditor();
    fireEvent.click(screen.getByRole('switch', { name: 'verify' }));
    fireEvent.click(screen.getByText('Save changes').closest('button') as HTMLButtonElement);
    await waitFor(() => expect(configApi.updateModuleOptions).toHaveBeenCalledWith('sfp_example', { verify: 'false' }));
  });

  it('tests the key as typed and shows the answer', async () => {
    renderEditor();
    fireEvent.change(screen.getByLabelText('api_key'), { target: { value: 'typed-key' } });
    fireEvent.click(screen.getByText('Test key').closest('button') as HTMLButtonElement);
    await waitFor(() => expect(dataApi.testModuleKey).toHaveBeenCalledWith('sfp_example', { api_key: 'typed-key' }));
    const result = await screen.findByTestId('key-test-result');
    expect(result.textContent).toBe('The service refused the key (HTTP 401).');
    expect(result.className).toContain('text-red-400');
  });

  it('shows how to get the key: numbered steps, links and sub-items, open while the key is missing', () => {
    const withSteps = (key: string) => ({
      ...mod,
      opts: { api_key: key },
      meta: { dataSource: { apiKeyInstructions: [
        'Open [API Tokens](https://example.com/tokens) there',
        'Visit https://example.com/keys.',
        'Add these:\nAccount > Radar\nAccount > Intel',
      ] } },
    }) as unknown as Module;
    const editor = (m: Module) => (
      <QueryClientProvider client={new QueryClient()}>
        <ModuleOptionsEditor module={m} onResult={vi.fn()} />
      </QueryClientProvider>
    );
    const { rerender } = render(editor(withSteps('')));
    const details = screen.getByText('How to get a key').closest('details') as HTMLDetailsElement;
    expect(details.open).toBe(true);
    expect(screen.getByRole('link', { name: 'API Tokens' }).getAttribute('href')).toBe('https://example.com/tokens');
    expect(screen.getByRole('link', { name: 'https://example.com/keys' }).getAttribute('href')).toBe('https://example.com/keys');
    expect([...details.querySelectorAll('ol > li > ul > li')].map((e) => e.textContent)).toEqual(['Account > Radar', 'Account > Intel']);
    rerender(editor(withSteps('********')));
    expect((screen.getByText('How to get a key').closest('details') as HTMLDetailsElement).open).toBe(false);
  });

  it('has no Test key button for a module without a key', () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <ModuleOptionsEditor module={{ name: 'sfp_plain', opts: { max_results: 5 }, optdescs: {} } as unknown as Module} onResult={vi.fn()} />
      </QueryClientProvider>,
    );
    expect(screen.queryByText('Test key')).toBeNull();
  });
});
