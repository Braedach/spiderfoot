import { describe, it, expect, vi, afterEach } from 'vitest';
import { downloadMarkdown, escapeHTML, printReport, reportFileName } from '../../lib/reportExport';

describe('reportExport', () => {
  afterEach(() => vi.restoreAllMocks());

  it('escapes HTML', () => {
    expect(escapeHTML(`<a href="x">&'`)).toBe('&lt;a href=&quot;x&quot;&gt;&amp;&#39;');
  });

  it('makes a safe file name', () => {
    expect(reportFileName('Leon / Scott: "test"')).toBe('Leon Scott test-report.md');
    expect(reportFileName('///')).toBe('report-report.md');
  });

  it('downloads Markdown under the given name, and nothing when empty', () => {
    URL.createObjectURL = vi.fn(() => 'blob:x');
    URL.revokeObjectURL = vi.fn();
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    downloadMarkdown('', 'a.md');
    expect(click).not.toHaveBeenCalled();
    downloadMarkdown('# Report', 'Leon-report.md');
    expect(click).toHaveBeenCalledTimes(1);
    expect(URL.createObjectURL).toHaveBeenCalledTimes(1);
  });

  it('prints through a new window, with the title and meta escaped', () => {
    const doc = { write: vi.fn(), close: vi.fn() };
    const win = { document: doc, print: vi.fn() };
    vi.spyOn(window, 'open').mockReturnValue(win as unknown as Window);
    printReport('# Hi', '<b>Leon</b>', 'Workspace: <i>x</i>');
    const html = doc.write.mock.calls[0][0] as string;
    expect(html).toContain('&lt;b&gt;Leon&lt;/b&gt; - Report');
    expect(html).toContain('Workspace: &lt;i&gt;x&lt;/i&gt;');
    expect(doc.close).toHaveBeenCalled();
  });
});
