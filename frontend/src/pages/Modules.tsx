import { useState, useMemo, useCallback, useRef } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { dataApi, type Module } from '../lib/api';
import { useAddress } from '../hooks/useAddress';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import {
  Cpu, Lock, Unlock, KeyRound,
  ChevronDown, ChevronRight, Shield,
} from 'lucide-react';
import {
  PageHeader, SearchInput, StatCard, EmptyState, TableSkeleton, Toast, InfoNote, type ToastType,
} from '../components/ui';
import ModuleOptionsEditor from '../components/ModuleOptionsEditor';
import ApiKeyTransfer from '../components/ApiKeyTransfer';
import { useAuthStore } from '../lib/auth';
import { moduleNeedsKey, moduleCredentialStatus } from '../lib/settingsMeta';
import { BASIS_TEXT, KIND_TEXT, REACH_TEXT, moduleKind, moduleRecommendation, moduleRequirements, moduleSource } from '../lib/moduleKind';

const FILTERS = ['all', 'recommended', 'needs_credential', 'credential_missing', 'key_exists', 'disabled'] as const;
type FilterKey = typeof FILTERS[number];

export default function ModulesPage() {
  useDocumentTitle('Modules');
  const [search, setSearch] = useState('');
  const [params, go] = useAddress();
  const filter = FILTERS.find((f) => f === params.get('show')) ?? 'all';
  const expanded = params.get('module');
  const setExpanded = (name: string | null) => go({ module: name }, { replace: true });
  const [linkedModule] = useState(expanded);
  /* A link to a module opens the page at that module, once: not again when a filter brings its row back. */
  const shown = useRef(false);
  const showOnce = useCallback((row: HTMLDivElement | null) => {
    if (!row || shown.current) return;
    shown.current = true;
    row.scrollIntoView?.({ block: 'center' });
  }, []);
  const [toast, setToast] = useState<{ type: ToastType; message: string } | null>(null);
  const { authRequired, hasPermission } = useAuthStore();
  const maySwitch = !authRequired || hasPermission('config:write');
  const queryClient = useQueryClient();
  const switchModule = useMutation({
    mutationFn: ({ name, on }: { name: string; on: boolean }) => (on ? dataApi.enableModule(name) : dataApi.disableModule(name)),
    onSuccess: (_, { name, on }) => {
      setToast({ type: 'success', message: `${name.replace('sfp_', '')} switched ${on ? 'on' : 'off'}` });
      queryClient.invalidateQueries({ queryKey: ['modules'] });
    },
    onError: () => setToast({ type: 'error', message: 'The module was not changed' }),
  });

  const { data: modulesData, isLoading } = useQuery({
    queryKey: ['modules', { page: 1, page_size: 500 }],
    queryFn: ({ signal }) => dataApi.modules({ page: 1, page_size: 500 }, signal),
  });

  const modules: Module[] = modulesData?.items ?? [];
  // sfp__stor_* save a scan's results; they are listed for their options but collect nothing.
  const storageCount = modules.filter((m) => m.name.startsWith('sfp__stor')).length;

  // Derived from the modules themselves, not GET /api/v1/data/module-categories —
  // that endpoint reliably returns an empty list live (confirmed 2026-10-25)
  // despite every module carrying real category data.
  const moduleCategory = (m: Module) =>
    m.type?.category || m.category || 'Other';
  const categories = useMemo(
    () => [...new Set(modules.map(moduleCategory))],
    [modules],
  );

  /* Filter & search */
  const filteredModules = useMemo(() => {
    let list = modules;
    if (search) {
      const q = search.toLowerCase();
      list = list.filter(
        (m) =>
          m.name?.toLowerCase().includes(q) ||
          (m.descr || m.description || '').toLowerCase().includes(q) ||
          (m.type?.category ?? m.category ?? '').toLowerCase().includes(q),
      );
    }
    if (filter === 'recommended') list = list.filter((m) => moduleRecommendation(m));
    // a key the module can run without is not needed, so it is not missing either
    if (filter === 'needs_credential') list = list.filter((m) => moduleNeedsKey(m));
    if (filter === 'credential_missing') list = list.filter((m) => moduleNeedsKey(m) && moduleCredentialStatus(m) === 'missing');
    if (filter === 'key_exists') list = list.filter((m) => moduleCredentialStatus(m) === 'configured');
    if (filter === 'disabled') list = list.filter((m) => m.enabled === false);
    return list;
  }, [modules, search, filter]);

  /* Group by category */
  const grouped = useMemo(() => {
    const map = new Map<string, Module[]>();
    filteredModules.forEach((m) => {
      const cat = moduleCategory(m);
      if (!map.has(cat)) map.set(cat, []);
      map.get(cat)!.push(m);
    });
    return [...map.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  }, [filteredModules]);

  const needsCredentialCount = useMemo(
    () => modules.filter((m) => moduleNeedsKey(m)).length,
    [modules],
  );
  const keyExistsCount = useMemo(
    () => modules.filter((m) => moduleCredentialStatus(m) === 'configured').length,
    [modules],
  );

  return (
    <div className="space-y-6">
      <PageHeader title="Modules" subtitle={`${modules.length - storageCount} data collection modules and ${storageCount} storage modules. Open one to edit its options and API key`}>
        <ApiKeyTransfer onResult={(type, message) => setToast({ type, message })} />
      </PageHeader>

      <InfoNote title="What modules are" className="mb-4">
        <p>Each module collects one kind of information (DNS, certificates, breach data, web content, port scans and so on). A scan runs the modules you pick, and each one reacts to what the others find.</p>
        <p>
          <strong className="text-dark-100">Options</strong> tune how a module behaves.{' '}
          <strong className="text-dark-100">API keys</strong> unlock modules that query a third-party service; a module marked &quot;needs a key&quot; skips that service until one is saved here. A saved key is never shown again, but it is stored in the database as plain text: treat database backups as secrets.
        </p>
      </InfoNote>

      {/* Stats */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <StatCard label="Total" value={modules.length} icon={Cpu} color="text-spider-400" loading={isLoading} delay={0} />
        <StatCard label="Categories" value={categories.length} icon={Shield} color="text-blue-400" loading={isLoading} delay={60} />
        <StatCard label="Need an API Key" value={needsCredentialCount} icon={KeyRound} color="text-yellow-400" loading={isLoading} delay={120} />
        <StatCard label="API Key Exists" value={keyExistsCount} icon={Unlock} color="text-green-400" loading={isLoading} delay={180} />
      </div>

      {/* Toolbar */}
      <div className="flex flex-col sm:flex-row gap-3 items-start sm:items-center">
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Search modules..."
          className="flex-1 max-w-md"
        />
        <div className="flex flex-wrap gap-2">
          {([
            ['all', 'All'],
            ['recommended', 'Recommended'],
            ['needs_credential', 'Needs API Key'],
            ['key_exists', 'API Key Exists'],
            ['disabled', 'Disabled'],
            ['credential_missing', 'Key Missing'],
          ] as [FilterKey, string][]).map(([f, label]) => (
            <button
              key={f}
              onClick={() => go({ show: f === 'all' ? null : f })}
              className={filter === f ? 'tab-button-active text-xs' : 'tab-button text-xs'}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {filter === 'recommended' && (
        <p className="text-sm text-dark-400">
          Modules worth getting an API key for, with the reason and what the key costs. This only filters the list: it
          turns nothing on or off. Free plans change, so check the provider&apos;s site before you rely on one.
        </p>
      )}

      {/* Module list */}
      {isLoading ? (
        <div className="card"><TableSkeleton rows={10} cols={5} /></div>
      ) : grouped.length > 0 ? (
        <div className="space-y-4">
          {grouped.map(([cat, mods]) => (
            <div key={cat} className="animate-fade-in">
              <h3 className="section-label mb-3 flex items-center gap-2">
                {cat}
                <span className="text-dark-600 text-[10px] tabular-nums">{mods.length}</span>
              </h3>
              <div className="space-y-1">
                {mods.map((m) => {
                  const credStatus = moduleCredentialStatus(m);
                  const isExpanded = expanded === m.name;
                  const advice = moduleRecommendation(m);

                  return (
                    <div key={m.name} ref={m.name === linkedModule ? showOnce : undefined} className="card-hover p-0 overflow-hidden">
                      <div className="flex items-center gap-3 px-4 py-3">
                        {/* Info */}
                        <div className="flex-1 min-w-0" onClick={() => setExpanded(isExpanded ? null : m.name)}>
                          <div className="flex items-center gap-2 cursor-pointer">
                            <span className="text-sm font-medium text-foreground">{m.name.replace('sfp_', '')}</span>
                            {credStatus === 'missing' && (
                              <span className="text-yellow-500" title="Needs an API key — set it on the Modules page">
                                <Lock className="h-3 w-3" />
                              </span>
                            )}
                            {credStatus === 'configured' && (
                              <>
                                <span className="text-green-400" title="API key configured">
                                  <Unlock className="h-3 w-3" />
                                </span>
                                <span className="badge bg-green-900/30 text-green-400 text-[9px] px-1 py-0" data-testid="key-exists-badge">API Key Exists</span>
                              </>
                            )}
                            {m.enabled === false && (
                              <span className="badge bg-dark-700 text-dark-300 text-[9px] px-1 py-0" data-testid="off-badge">Disabled</span>
                            )}
                            {advice && (
                              <span className="badge bg-blue-900/30 text-blue-400 text-[9px] px-1 py-0" data-testid="recommended-badge">Recommended</span>
                            )}
                            {m.type?.speed === 'slow' && (
                              <span className="badge bg-yellow-900/30 text-yellow-400 text-[9px] px-1 py-0">Slow</span>
                            )}
                            {m.type?.invasive && (
                              <span className="badge bg-red-900/30 text-red-400 text-[9px] px-1 py-0">Invasive</span>
                            )}
                          </div>
                          <p className="text-xs text-dark-500 truncate">{m.descr || m.description}</p>
                          {advice && filter === 'recommended' && (
                            <div className="mt-1 text-xs text-dark-300">
                              <p>{advice.reason}</p>
                              <p className="text-dark-400">{advice.plan} <span className="text-dark-500">{BASIS_TEXT[advice.basis]}.</span></p>
                            </div>
                          )}
                        </div>

                        {/* Expand */}
                        <button
                          onClick={() => setExpanded(isExpanded ? null : m.name)}
                          className="btn-icon"
                        >
                          {isExpanded
                            ? <ChevronDown className="h-4 w-4 text-dark-400" />
                            : <ChevronRight className="h-4 w-4 text-dark-400" />}
                        </button>
                      </div>

                      {/* Expanded details */}
                      {isExpanded && (
                        <div className="px-4 pb-4 pt-1 border-t border-dark-700/30 animate-fade-in">
                          {moduleRequirements(m) && (
                            <p className="text-xs text-yellow-400 mb-3" data-testid="requirements">{moduleRequirements(m)}</p>
                          )}
                          {!m.name.startsWith('sfp__') && (
                            <div className="flex items-center gap-3 mb-3">
                              <p className="text-xs text-dark-400">
                                {m.enabled === false ? 'Disabled: scans leave this module out.' : 'Enabled: scans can use this module.'}
                              </p>
                              {maySwitch && (
                                <button
                                  className="btn-secondary text-xs"
                                  disabled={switchModule.isPending}
                                  onClick={() => switchModule.mutate({ name: m.name, on: m.enabled === false })}
                                >
                                  {m.enabled === false ? 'Enable' : 'Disable'}
                                </button>
                              )}
                            </div>
                          )}
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                            <div>
                              <p className="text-xs text-dark-500 mb-1">Category</p>
                              <p className="text-sm text-dark-300">{moduleCategory(m)}</p>
                            </div>
                            <div>
                              <p className="text-xs text-dark-500 mb-1">Kind and reach</p>
                              <p className="text-sm text-dark-300">
                                {KIND_TEXT[moduleKind(m)].label}
                                {m.type ? `, ${REACH_TEXT[m.type.reach].label.toLowerCase()}` : ''}
                              </p>
                            </div>
                            {moduleSource(m).service && (
                              <div>
                                <p className="text-xs text-dark-500 mb-1">Service and cost</p>
                                <p className="text-sm text-dark-300">
                                  {moduleSource(m).service}: {moduleSource(m).cost}
                                  {moduleSource(m).manySites ? ' (asks many sites)' : ''}
                                </p>
                              </div>
                            )}
                            {advice && filter !== 'recommended' && (
                              <div className="sm:col-span-2">
                                <p className="text-xs text-dark-500 mb-1">Why get a key</p>
                                <p className="text-sm text-dark-300">{advice.reason} {advice.plan}</p>
                                <p className="text-xs text-dark-500">{BASIS_TEXT[advice.basis]}.</p>
                              </div>
                            )}
                            {m.provides && m.provides.length > 0 && (
                              <div>
                                <p className="text-xs text-dark-500 mb-1">Produces</p>
                                <div className="flex flex-wrap gap-1">
                                  {m.provides.map((p) => (
                                    <span key={p} className="badge badge-info text-[10px]">{p}</span>
                                  ))}
                                </div>
                              </div>
                            )}
                            {m.consumes && m.consumes.length > 0 && (
                              <div>
                                <p className="text-xs text-dark-500 mb-1">Consumes</p>
                                <div className="flex flex-wrap gap-1">
                                  {m.consumes.map((c) => (
                                    <span key={c} className="badge badge-low text-[10px]">{c}</span>
                                  ))}
                                </div>
                              </div>
                            )}
                            <ModuleOptionsEditor module={m} onResult={(type, message) => setToast({ type, message })} />
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div className="card">
          <EmptyState
            icon={Cpu}
            title="No modules found"
            description={search ? 'Try adjusting your search query.' : 'No modules available.'}
          />
        </div>
      )}

      {toast && <Toast type={toast.type} message={toast.message} onClose={() => setToast(null)} />}
    </div>
  );
}
