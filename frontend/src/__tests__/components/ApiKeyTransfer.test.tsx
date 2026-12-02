import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import ApiKeyTransfer from '../../components/ApiKeyTransfer';

const exportFn = vi.fn();
const importFn = vi.fn();
vi.mock('../../lib/api', () => ({ keyTransferApi: { export: (...a: unknown[]) => exportFn(...a), import: (...a: unknown[]) => importFn(...a) } }));

function setup() {
  const onResult = vi.fn();
  render(<QueryClientProvider client={new QueryClient()}><ApiKeyTransfer onResult={onResult} /></QueryClientProvider>);
  return onResult;
}

beforeEach(() => { exportFn.mockReset(); importFn.mockReset(); });

describe('ApiKeyTransfer', () => {
  it('export needs a matching passphrase of 12 or more characters', () => {
    setup();
    fireEvent.click(screen.getByText('Export keys'));
    const exportBtn = screen.getByRole('button', { name: 'Export' });
    expect(exportBtn).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Passphrase'), { target: { value: 'short' } });
    fireEvent.change(screen.getByLabelText('Repeat passphrase'), { target: { value: 'short' } });
    expect(exportBtn).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Passphrase'), { target: { value: 'a long enough phrase' } });
    expect(screen.getByText('The passphrases do not match.')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Repeat passphrase'), { target: { value: 'a long enough phrase' } });
    expect(exportBtn).toBeEnabled();
  });

  it('import previews first, shows no values, and applies only after the preview', async () => {
    importFn.mockResolvedValueOnce({
      applied: 0, dry_run: true, counts: { add: 1, keep: 1 },
      items: [{ module: 'sfp_abusech', option: 'api_key', action: 'add' }, { module: 'sfp_hunter', option: 'api_key', action: 'keep' }],
    });
    const onResult = setup();
    fireEvent.click(screen.getByText('Import keys'));
    const file = new File([JSON.stringify({ format: 'spiderfoot-api-keys' })], 'keys.json', { type: 'application/json' });
    fireEvent.change(screen.getByLabelText('API key file'), { target: { files: [file] } });
    await waitFor(() => expect(screen.getByText('keys.json')).toBeInTheDocument());
    fireEvent.change(screen.getByLabelText('Passphrase'), { target: { value: 'a long enough phrase' } });
    expect(screen.getByRole('button', { name: 'Apply' })).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
    await waitFor(() => expect(screen.getByTestId('import-preview')).toBeInTheDocument());
    expect(screen.getByText('1 key would be set.')).toBeInTheDocument();
    expect(importFn).toHaveBeenCalledWith(expect.anything(), 'a long enough phrase', false, false);
    importFn.mockResolvedValueOnce({ applied: 1, dry_run: false, counts: { add: 1 }, items: [] });
    fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
    await waitFor(() => expect(onResult).toHaveBeenCalledWith('success', 'Imported 1 API key'));
    expect(importFn).toHaveBeenLastCalledWith(expect.anything(), 'a long enough phrase', true, false);
  });

  it('a wrong passphrase shows the server message and changes nothing', async () => {
    importFn.mockRejectedValueOnce({ response: { data: { detail: 'Wrong passphrase, or the file was changed.' } } });
    setup();
    fireEvent.click(screen.getByText('Import keys'));
    fireEvent.change(screen.getByLabelText('API key file'), { target: { files: [new File(['{}'], 'k.json')] } });
    await waitFor(() => expect(screen.getByText('k.json')).toBeInTheDocument());
    fireEvent.change(screen.getByLabelText('Passphrase'), { target: { value: 'whatever phrase here' } });
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Wrong passphrase'));
    expect(screen.queryByTestId('import-preview')).toBeNull();
  });
});
