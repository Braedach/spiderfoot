/**
 * useScanProgress — SSE hook for real-time scan progress.
 *
 * Connects to /api/v1/scans/{id}/progress/stream and yields
 * per-module progress snapshots including overall percentage
 * and module-level breakdowns.
 *
 * Uses fetch() + ReadableStream instead of native EventSource so
 * auth credentials are sent via headers (not leaked in the URL).
 */
import { useState, useEffect, useRef, useCallback } from 'react';
import { getAuthHeaders } from '../lib/api';

export interface ModuleProgress {
  name: string;
  status: string;
  events_produced: number;
  started_at?: number;
  finished_at?: number;
}

export interface RunningModule {
  name: string;
  /** A line the module offers about its own progress, e.g. "55 of 118 servers tested so far" (may be empty). */
  progress: string;
  /** Seconds this module has been working (0 when unknown). */
  running_for_s: number;
  /** Results this module has stored so far. */
  results: number;
  /** Events it still has to handle. */
  waiting?: number;
  /** Roughly how many seconds that takes at its current pace (null when unknown). */
  left_s?: number | null;
}

export interface ScanProgressSnapshot {
  scan_id: string;
  status: string;
  overall_percent: number;
  modules_total: number;
  modules_finished: number;
  modules_running: number;
  modules: ModuleProgress[];
  timestamp: number;
  /** Which modules are working right now. */
  running: RunningModule[];
  /** Events waiting for a module to take them. */
  queued_events: number;
  /** Results stored per minute over the last few minutes. */
  events_per_min: number;
  /** Seconds since the last result was stored. */
  quiet_for_s: number;
  /** How long the profile usually takes, in minutes (0 when it does not say). */
  expected_minutes?: number;
  /** Seconds the scan has been running. */
  elapsed_s?: number;
}

interface UseScanProgressOpts {
  /** Only connect when scan is running */
  enabled?: boolean;
  /** SSE polling interval in seconds (default 2) */
  interval?: number;
  /** Called when scan completes */
  onComplete?: () => void;
}

/* ------------------------------------------------------------------ */
/* SSE line parser — processes `event:` / `data:` / blank-line frames */
/* ------------------------------------------------------------------ */

export interface SSEFrame {
  event: string;
  data: string;
}

/** Hands over every complete frame in the buffer and returns the rest, which the next chunk continues. */
export function parseSSEChunk(
  buffer: string,
  onFrame: (frame: SSEFrame) => void,
): string {
  // A chunk can end between the \r and the \n of a line end: leave the \r for the next one
  const frames = buffer.replace(/\r\n/g, '\n').split('\n\n');
  const rest = frames.pop() ?? '';
  for (const text of frames) {
    let event = 'message';
    const data: string[] = [];
    for (const line of text.split('\n')) {
      if (line.startsWith('event:')) event = line.slice(6).trim();
      else if (line.startsWith('data:')) data.push(line.slice(5).trimStart());
      // Ignore `id:`, `retry:`, comments (`:`)
    }
    if (data.length) onFrame({ event, data: data.join('\n') });
  }
  return rest;
}

/** Wait before connecting again after the stream was cut (a proxy timeout, a restart of the API). */
const RECONNECT_MS = 3000;

export function useScanProgress(
  scanId: string | undefined,
  opts: UseScanProgressOpts = {},
) {
  const { enabled = true, interval = 2, onComplete } = opts;
  const [progress, setProgress] = useState<ScanProgressSnapshot | null>(null);
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const onCompleteRef = useRef(onComplete);
  onCompleteRef.current = onComplete;

  const disconnect = useCallback(() => {
    if (abortRef.current) {
      abortRef.current.abort();
      abortRef.current = null;
    }
    setConnected(false);
  }, []);

  useEffect(() => {
    if (!scanId || !enabled) {
      disconnect();
      return;
    }

    const controller = new AbortController();
    abortRef.current = controller;

    const url = `/api/v1/scans/${encodeURIComponent(scanId)}/progress/stream?interval=${interval}`;

    let complete = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const handleFrame = (frame: SSEFrame) => {
      if (frame.event === 'progress') {
        try {
          const data = JSON.parse(frame.data);
          const snapshot: ScanProgressSnapshot = {
            scan_id: data.scan_id ?? scanId,
            status: data.status ?? 'RUNNING',
            overall_percent: data.overall_percent ?? data.percent ?? 0,
            modules_total: data.modules_total ?? 0,
            modules_finished: data.modules_finished ?? 0,
            modules_running: data.modules_running ?? 0,
            modules: (data.modules ?? []).map((m: Record<string, unknown>) => ({
              name: m.name ?? m.module ?? '',
              status: m.status ?? 'unknown',
              events_produced: m.events_produced ?? m.event_count ?? 0,
              started_at: m.started_at,
              finished_at: m.finished_at,
            })),
            timestamp: data.timestamp ?? Date.now() / 1000,
            running: Array.isArray(data.running)
              ? data.running.map((m: Record<string, unknown>) => ({
                name: String(m.name ?? ''), progress: String(m.progress ?? ''),
                running_for_s: Number(m.running_for_s ?? 0), results: Number(m.results ?? 0),
                waiting: Number(m.waiting ?? 0), left_s: m.left_s == null ? null : Number(m.left_s),
              }))
              : [],
            queued_events: Number(data.queued_events ?? 0),
            events_per_min: Number(data.events_per_min ?? 0),
            quiet_for_s: Number(data.quiet_for_s ?? 0),
            expected_minutes: Number(data.expected_minutes ?? 0),
            elapsed_s: Number(data.elapsed_s ?? 0),
          };
          setProgress(snapshot);
        } catch {
          // Ignore malformed progress events
        }
      } else if (frame.event === 'complete') {
        complete = true;
        let status = 'FINISHED';
        try {
          status = JSON.parse(frame.data).status || status;
        } catch {
          // An old server sends no status
        }
        setProgress((prev) =>
          prev ? { ...prev, status, overall_percent: status === 'FINISHED' ? 100 : prev.overall_percent } : null,
        );
        onCompleteRef.current?.();
        disconnect();
      }
      // heartbeat events — no action needed
    };

    const connect = async () => {
      try {
        const res = await fetch(url, {
          headers: {
            Accept: 'text/event-stream',
            ...getAuthHeaders(),
          },
          signal: controller.signal,
        });

        if (!res.ok || !res.body) {
          setError(`Stream error: ${res.status}`);
          setConnected(false);
          return;
        }

        setConnected(true);
        setError(null);

        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let sseBuffer = '';

        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          sseBuffer = parseSSEChunk(
            sseBuffer + decoder.decode(value, { stream: true }),
            handleFrame,
          );
        }
        setConnected(false);
      } catch (err: unknown) {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        setError('Connection lost');
        setConnected(false);
      }
      if (!complete && !controller.signal.aborted) timer = setTimeout(connect, RECONNECT_MS);
    };
    connect();

    return () => {
      clearTimeout(timer);
      disconnect();
    };
  }, [scanId, enabled, interval, disconnect]);

  return { progress, connected, error, disconnect };
}
