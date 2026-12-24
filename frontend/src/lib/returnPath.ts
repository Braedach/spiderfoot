/**
 * The page to open after signing in. RequireAuth hands it to the login page; it is saved here for the ways to sign in
 * that leave the interface (an identity provider) or reload it (an ended session). It lasts as long as the browser tab.
 */
const KEY = 'sf_return_path';

/** A page of this interface, or the dashboard: never another site ("//example.com"), and not the login page itself. */
export function safePath(path: string | null | undefined): string {
  return path && /^\/(?![/\\])/.test(path) && !/^\/login(?![\w-])/.test(path) ? path : '/';
}

export function saveReturnPath(path: string): void {
  try { sessionStorage.setItem(KEY, safePath(path)); } catch { /* storage is off: sign-in then opens the dashboard */ }
}

export function readReturnPath(): string {
  try { return safePath(sessionStorage.getItem(KEY)); } catch { return '/'; }
}

export function clearReturnPath(): void {
  try { sessionStorage.removeItem(KEY); } catch { /* nothing was saved */ }
}
