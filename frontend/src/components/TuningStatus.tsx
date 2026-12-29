import { useQuery } from '@tanstack/react-query';
import { tuningApi } from '../lib/api';

const gb = (bytes: number) => `${(bytes / 1024 ** 3).toFixed(1)} GB`;
const when = (seconds: number) => new Date(seconds * 1000).toLocaleString();

/** Settings > Network Tuning: what the scan worker found about its machine, and how scans slowed down lately. */
export function TuningStatus() {
  const { data, isError } = useQuery({
    queryKey: ['tuning-status'],
    queryFn: ({ signal }) => tuningApi.status(signal),
    refetchInterval: 10_000,
  });

  if (!data && !isError) return null;
  const worker = data?.worker;

  return (
    <div className="card animate-fade-in space-y-3 text-sm" data-testid="tuning-status">
      <h3 className="text-sm font-semibold text-foreground">What the scan worker has found</h3>
      {!data?.available && <p className="text-dark-400">These figures cannot be read at the moment.</p>}
      {data?.available && !worker && (
        <p className="text-dark-400">Nothing yet: the figures appear once a scan has run a scanning tool.</p>
      )}
      {worker && (
        <dl className="grid grid-cols-2 gap-x-4 gap-y-1 sm:grid-cols-4">
          <div><dt className="text-xs text-dark-400">CPU cores</dt><dd className="text-foreground">{worker.cores}</dd></div>
          <div><dt className="text-xs text-dark-400">Memory limit</dt><dd className="text-foreground">{gb(worker.memory_limit)}</dd></div>
          <div><dt className="text-xs text-dark-400">Tools at once</dt><dd className="text-foreground">{worker.tools_at_once} ({worker.automatic ? 'automatic' : 'set by you'})</dd></div>
          <div><dt className="text-xs text-dark-400">Running now</dt><dd className="text-foreground">{data.tools_running}</dd></div>
        </dl>
      )}
      {!!data?.lowered.length && (
        <p className="text-foreground">
          Lowered ceilings: {data.lowered.map((l) => `${l.address} (${l.ceiling} a second)`).join(', ')}
        </p>
      )}
      {!!data?.recent.length && (
        <div>
          <h4 className="text-xs text-dark-400">Recent slowdowns</h4>
          <ul className="mt-1 space-y-1">
            {data.recent.map((r) => (
              <li key={`${r.at}-${r.text}`} className="text-foreground">
                <span className="text-dark-400">{when(r.at)}</span> {r.text}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
