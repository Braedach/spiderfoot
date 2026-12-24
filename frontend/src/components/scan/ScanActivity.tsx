import { Loader2 } from 'lucide-react';
import type { ScanProgressSnapshot } from '../../hooks/useScanProgress';

/** "sfp_tool_nikto" -> "nikto", "sfp_hudsonrock" -> "hudsonrock": what a person would call the module. */
export function friendlyModuleName(name: string): string {
  return name.replace(/^sfp_/, '').replace(/^tool_/, '');
}

export function formatQuiet(seconds: number): string {
  if (seconds < 90) return `${Math.round(seconds)} seconds`;
  const minutes = Math.round(seconds / 60);
  return minutes < 90 ? `${minutes} minutes` : `${(minutes / 60).toFixed(1)} hours`;
}

const QUIET_WARNING_S = 600;   // ten minutes without a new result is worth saying
const MAX_LISTED = 8;          // modules named in the list; early in a scan dozens work at once
const TAIL_MAX_MODULES = 5;    // this few modules left, with most of the scan done, is a slow tail
const TAIL_MIN_DONE = 0.8;     // share of modules that have produced results before it counts as a tail

/** "45 seconds", "12 minutes", "1h 12m": how long a module has been working. */
export function formatElapsed(seconds: number): string {
  if (seconds < 90) return `${Math.round(seconds)}s`;
  const minutes = Math.round(seconds / 60);
  return minutes < 60 ? `${minutes}m` : `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

/**
 * What a running scan is doing right now. The percentage bar only counts modules that have produced a result, so it sits near
 * its top for hours while slow tools and lookups finish; this says which ones, how far they are, and whether results are still
 * arriving.
 */
export function ScanActivity({ progress }: { progress: ScanProgressSnapshot }) {
  // the storage module is always busy and is not something a person is waiting for
  const running = (progress.running ?? []).filter((m) => !m.name.startsWith('sfp__stor_'));
  // the ones that matter first: those with a progress line of their own, then the longest running
  const listed = [...running]
    .sort((a, b) => Number(!!b.progress) - Number(!!a.progress) || b.running_for_s - a.running_for_s)
    .slice(0, MAX_LISTED);
  const hidden = running.length - listed.length;
  const quiet = progress.quiet_for_s ?? 0;
  const stalled = quiet >= QUIET_WARNING_S && running.length > 0;
  const done = progress.modules_total > 0 ? progress.modules_finished / progress.modules_total : 0;
  const expected = progress.expected_minutes ?? 0;
  const elapsed = progress.elapsed_s ?? 0;
  const tail = running.length > 0 && running.length <= TAIL_MAX_MODULES && done >= TAIL_MIN_DONE;

  return (
    <div role="status" aria-live="polite" className="w-full max-w-xl rounded-lg border border-white/10 bg-white/5 px-4 py-3 text-sm space-y-2">
      <div className="text-xs opacity-70">
        The bar shows how many modules have produced results so far. It is not time remaining: slow tools and lookups keep
        working after it fills.
      </div>
      {running.length > 0 ? (
        <>
          <div className="font-medium">Working now ({running.length})</div>
          <ul className="space-y-1">
            {listed.map((m) => (
              <li key={m.name} className="flex items-center gap-2">
                <Loader2 className="h-3.5 w-3.5 animate-spin shrink-0" />
                <span className="font-mono">{friendlyModuleName(m.name)}</span>
                {m.progress && <span className="opacity-70">: {m.progress}</span>}
                {!!m.waiting && (
                  <span className="opacity-70">
                    {m.waiting.toLocaleString()} to go{m.left_s ? `, about ${formatElapsed(m.left_s)} left` : ''}
                  </span>
                )}
                <span className="opacity-60 text-xs ml-auto whitespace-nowrap">
                  {m.running_for_s > 0 ? `${formatElapsed(m.running_for_s)} · ` : ''}{m.results.toLocaleString()} results
                </span>
              </li>
            ))}
          </ul>
          {hidden > 0 && <div className="text-xs opacity-70">and {hidden} more working</div>}
        </>
      ) : (
        <div className="font-medium">No module is working: the scan is finishing up.</div>
      )}
      <div className="flex flex-wrap gap-x-6 gap-y-1 text-xs opacity-80">
        <span>{progress.queued_events.toLocaleString()} events waiting</span>
        <span>{progress.events_per_min > 0 ? `${progress.events_per_min.toLocaleString()} results a minute` : 'no new results in the last few minutes'}</span>
        <span>last result {formatQuiet(quiet)} ago</span>
      </div>
      {expected > 0 && (
        <div className="text-xs opacity-80">
          Running for {formatElapsed(elapsed)}. This profile usually takes about {formatElapsed(expected * 60)}.
          {elapsed > expected * 60 && ' It is past that, and goes on until every module is done so that no results are lost. You can stop it if you do not want to wait.'}
        </div>
      )}
      {tail && (
        <div className="text-xs opacity-80">
          Slow tail: only {running.length === 1 ? 'this module is' : `these ${running.length} modules are`} still working. Everything
          else has finished its work, and the scan ends when {running.length === 1 ? 'it does' : 'they do'}.
        </div>
      )}
      {stalled && (
        <div className="text-xs text-amber-300">
          No new results for {formatQuiet(quiet)}. The modules above are still working; a long tail of account checks or slow
          tools is normal. The scan log says every few minutes what is left.
        </div>
      )}
    </div>
  );
}
