import { describe, expect, it } from 'vitest';
import { safePath } from '../../lib/returnPath';

describe('safePath', () => {
  it.each(['/', '/scans/s1?tab=log', '/login-help'])('keeps a page of this interface: %s', (path) => {
    expect(safePath(path)).toBe(path);
  });

  it.each([null, '', '//example.com', '/\\example.com', 'https://example.com', '/login', '/login?error=x'])(
    'opens the dashboard instead of %s', (path) => {
      expect(safePath(path)).toBe('/');
    });
});
