import { useCallback } from 'react';
import { useSearchParams } from 'react-router-dom';

type Changes = Record<string, string | number | null>;

/**
 * What the page shows, kept in its address (`?tab=log`), so that it can be linked to, survives a reload and works with
 * the browser's Back button. `go` changes the named values and leaves the rest; null takes one out. Use
 * `{ replace: true }` for opening and closing a row, which should not add a step to Back.
 *
 * Addresses end up in the browser history, bookmarks and proxy logs. Never put a scan target, a search text or a key in one.
 */
export function useAddress() {
  const [params, setParams] = useSearchParams();
  const go = useCallback((changes: Changes, options?: { replace?: boolean }) => {
    const next = new URLSearchParams(params);
    for (const [name, value] of Object.entries(changes)) {
      if (value === null) next.delete(name);
      else next.set(name, String(value));
    }
    if (next.toString() !== params.toString()) setParams(next, options);
  }, [params, setParams]);
  return [params, go] as const;
}

/**
 * The open tab, kept in the address as `?tab=`. The first of `tabs` is the default: it is left out of the address, and
 * an unknown name falls back to it. Opening another tab drops what the address said about the last one.
 */
export function useTabAddress<T extends string>(tabs: readonly T[]) {
  const [params, setParams] = useSearchParams();
  const tab = tabs.find((t) => t === params.get('tab')) ?? tabs[0];
  const setTab = (next: T) => {
    const query = next === tabs[0] ? '' : `tab=${next}`;
    if (query !== params.toString()) setParams(query);
  };
  return [tab, setTab] as const;
}
