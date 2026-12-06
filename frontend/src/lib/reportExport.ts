import { sanitizeHTML } from './sanitize';
import { renderMarkdownToHTML } from '../components/MarkdownRenderer';

/** Escape a string for safe interpolation into an HTML template literal. */
export function escapeHTML(s: string): string {
  return s.replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!),
  );
}

/** A file name that is safe on every system, from a scan or workspace name. */
export function reportFileName(name: string, suffix = 'report.md'): string {
  const base = Array.from(name, (c) => (c.charCodeAt(0) < 32 || '\\/:*?"<>|'.includes(c) ? ' ' : c)).join('').replace(/\s+/g, ' ').trim() || 'report';
  return `${base}-${suffix}`;
}

/** Download a report as a Markdown file. */
export function downloadMarkdown(content: string, fileName: string): void {
  if (!content) return;
  const blob = new Blob([content], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

/** Open a report in a print window (the browser's "Save as PDF"). `meta` is the line shown above the report. */
export function printReport(content: string, title: string, meta: string): void {
  if (!content) return;
  const html = sanitizeHTML(renderMarkdownToHTML(content) ?? '');
  const printWindow = window.open('', '_blank');
  if (!printWindow) return;
  printWindow.document.write(`<!DOCTYPE html>
<html><head><title>${escapeHTML(title)} - Report</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; max-width: 800px; margin: 40px auto; padding: 0 20px; color: #1a1a2e; }
  h1 { font-size: 24px; border-bottom: 2px solid #6366f1; padding-bottom: 8px; }
  h2 { font-size: 20px; margin-top: 24px; color: #312e81; }
  h3 { font-size: 16px; margin-top: 16px; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0; }
  th, td { padding: 8px 12px; border: 1px solid #ddd; text-align: left; font-size: 13px; }
  th { background: #f0f0f5; font-weight: 600; }
  code { background: #f5f5f5; padding: 2px 6px; border-radius: 3px; font-size: 13px; }
  pre { background: #f5f5f5; padding: 12px; border-radius: 6px; overflow-x: auto; }
  blockquote { border-left: 3px solid #6366f1; padding-left: 12px; margin: 12px 0; color: #555; }
  ul, ol { padding-left: 24px; }
  li { margin: 4px 0; }
  hr { border: none; border-top: 1px solid #ddd; margin: 24px 0; }
  strong { font-weight: 600; }
  .meta { color: #666; font-size: 12px; margin-bottom: 24px; }
  @media print { body { margin: 20px; } }
</style></head><body>
<div class="meta">${escapeHTML(meta)}</div>
${html}
</body></html>`);
  printWindow.document.close();
  setTimeout(() => { printWindow.print(); }, 500);
}
