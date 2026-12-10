/**
 * Which scans a workspace shows: the ones linked to it, then the ones not linked whose target is one of its targets.
 */
import type { Scan, WorkspaceTarget } from './api';

/** The form two target values are compared in, as the server does: no surrounding space or quote marks, case ignored.
 * A name scan stores its target with quote marks ("Pat Example"); the workspace target has none. */
export function targetKey(value: string | null | undefined): string {
  return String(value ?? '').trim().replace(/^"(.*)"$/, '$1').trim().toLowerCase();
}

export function workspaceScans(allScans: Scan[], linkedIds: Set<string>, targets: WorkspaceTarget[]): Scan[] {
  const wanted = new Set(targets.map((t) => targetKey(t.value)));
  const linked = allScans.filter((s) => linkedIds.has(s.scan_id));
  const matching = allScans.filter((s) => !linkedIds.has(s.scan_id) && wanted.has(targetKey(s.target)));
  return [...linked, ...matching];
}
