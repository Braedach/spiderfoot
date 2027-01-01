import { useState, useMemo, useEffect } from 'react';
import { useQuery, useMutation } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { useTabAddress } from '../hooks/useAddress';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import {
  dataApi, scanApi, type Module, type ScanCreateRequest, type ScanProfile, type SearchType,
} from '../lib/api';
import { detectSearchType, countryFromTarget, SEARCH_LABELS, type SearchKey } from '../lib/searchTypes';
import type { StealthLevelName } from '../lib/api';
import {
  Radar, Lock, Unlock, Zap, Globe, Server, Mail, Phone, User, Network, AlertTriangle,
  ShieldCheck, FileText, Loader2, Layers, Shield, Info,
} from 'lucide-react';
import { moduleRecommendation } from '../lib/moduleKind';
import { PageHeader, Tabs, SearchInput, Toast, InfoNote, useDebounce, type ToastType } from '../components/ui';
import { targetApi } from '../lib/api';
import { moduleCredentialStatus } from '../lib/settingsMeta';
import { getErrorMessage } from '../lib/errors';
import { detectTargetType } from '../lib/targetType';
import { TargetExamples } from '../components/scan/TargetExamples';

const TABS = ['usecase', 'profile', 'data', 'module'] as const;
type TabKey = typeof TABS[number];

/* By Search Type (was "By Use Case"): what you are searching for. Each search runs the profile built for that kind of target (the server
 * decides which, see GET /api/v1/search-types); "All Modules" is every reliable module. The old Quick Scan, Footprint,
 * Investigate and Passive use cases are profiles now (quick-recon, full-footprint, investigate, passive-only) and live
 * on the By Profile tab: they ignored what was being searched for. */
const ALL_MODULES_DESC =
  'Every module except the unreliable ones, including active tools and dark-web searches';

const SEARCH_ICONS: Record<SearchKey, typeof Globe> = {
  domain: Globe, ip: Server, email: Mail, phone: Phone, name: User, asn: Network,
};

/** First sentence of a profile description, for the card. */
function firstSentence(text: string): string {
  const m = text.match(/^.*?[.!?](\s|$)/);
  return (m ? m[0] : text).trim();
}

export default function NewScanPage() {
  useDocumentTitle('New Scan');
  const navigate = useNavigate();
  const [tab, setTab] = useTabAddress(TABS);
  const [target, setTarget] = useState('');
  const [scanName, setScanName] = useState('');
  const [useCase, setUseCase] = useState('all');
  const [userPickedUseCase, setUserPickedUseCase] = useState(false);
  const [subjectCountry, setSubjectCountry] = useState('');
  const [subjectRegion, setSubjectRegion] = useState('');
  const [authorisedToTest, setAuthorisedToTest] = useState(false);
  /* Where the target is: the person decides. Most searches are of the internet, so External is chosen already. */
  const [scope, setScope] = useState<'external' | 'internal'>('external');
  const [requestHeaders, setRequestHeaders] = useState('');
  const [subjectLabel, setSubjectLabel] = useState('');
  const [userEditedCountry, setUserEditedCountry] = useState(false);
  const [selectedProfile, setSelectedProfile] = useState<string | null>(null);
  const [selectedModules, setSelectedModules] = useState<Set<string>>(new Set());
  const [selectedTypes, setSelectedTypes] = useState<Set<string>>(new Set());
  const [moduleSearch, setModuleSearch] = useState('');
  const [onlyRecommended, setOnlyRecommended] = useState(false);
  const [toast, setToast] = useState<{ type: ToastType; message: string } | null>(null);
  const [stealthLevel, setStealthLevel] = useState<StealthLevelName>('none');

  /* Data queries */
  const { data: modulesData } = useQuery({
    queryKey: ['modules', { page: 1, page_size: 500 }],
    queryFn: ({ signal }) => dataApi.modules({ page: 1, page_size: 500 }, signal),
  });
  const { data: entityData } = useQuery({
    queryKey: ['entity-types'],
    queryFn: ({ signal }) => dataApi.entityTypes(signal),
  });
  const { data: profilesData } = useQuery({
    queryKey: ['scan-profiles'],
    queryFn: ({ signal }) => scanApi.profiles(signal),
  });

  const profiles: ScanProfile[] = profilesData?.profiles ?? [];
  const { data: searchTypesData } = useQuery({
    queryKey: ['search-types'],
    queryFn: ({ signal }) => scanApi.searchTypes(signal),
  });
  const searchTypes: SearchType[] = searchTypesData?.search_types ?? [];
  const selectedSearch = searchTypes.find((st) => st.key === useCase) ?? null;

  /* What the typed target looks like. Until the user picks a search themselves, follow it. */
  const detected = useMemo(() => detectSearchType(target), [target]);
  useEffect(() => {
    if (!userPickedUseCase && detected) setUseCase(detected);
  }, [detected, userPickedUseCase]);

  /* Where the subject is based (optional, person searches only). Pre-filled only from what the target says: a phone
   * number's calling code or an email address's country domain. Never a guess from a name. */
  const isPersonSearch = useCase === 'email' || useCase === 'phone' || useCase === 'name';
  const targetCountry = useMemo(() => countryFromTarget(target), [target]);
  useEffect(() => {
    if (!userEditedCountry) setSubjectCountry(targetCountry ?? '');
  }, [targetCountry, userEditedCountry]);

  /* Which modules can ever fire for this target, per its detected type —
   * computed server-side from the same watches/produces graph the scan
   * engine itself runs on (not the quick client-side regex above, which is
   * just a display hint). Debounced so it doesn't fire on every keystroke;
   * null while unknown/undetected means "don't grey anything out". */
  const debouncedTarget = useDebounce(target.trim(), 400);
  const { data: reachabilityData } = useQuery({
    queryKey: ['reachable-modules', debouncedTarget, scope],
    queryFn: ({ signal }) => dataApi.reachableModules(debouncedTarget, scope, signal),
    enabled: debouncedTarget.length > 0,
  });
  const reachableModules = reachabilityData?.reachable
    ? new Set(reachabilityData.reachable)
    : null;

  /* A quick online / offline hint for a typed domain or IP address. Advice only: it never blocks the Start button,
   * because a host can be up and still filter the check. Not asked for ranges, names, emails, phones or ASNs. */
  const hintTarget = useDebounce(target.trim(), 700);
  const hintKind = detectSearchType(hintTarget);
  const wantsOnlineHint = (hintKind === 'domain' || hintKind === 'ip') && !/^[0-9a-f.:]+\/\d+$/i.test(hintTarget);
  /* Only a scan that tests the target actively makes contact with it, so only then does the hint. */
  const activeScan = tab === 'usecase'
    ? !!selectedSearch?.profile_info?.requires_authorisation
    : !!profiles.find((pr) => pr.name === selectedProfile)?.requires_authorisation;
  const { data: onlineHint, isFetching: onlineChecking } = useQuery({
    queryKey: ['target-online', hintTarget, activeScan, scope],
    queryFn: ({ signal }) => targetApi.online(hintTarget, activeScan, scope, signal),
    enabled: wantsOnlineHint,
    staleTime: 60_000,
    retry: false,
  });
  const typingAhead = target.trim() !== hintTarget;

  const modules: Module[] = modulesData?.items ?? [];
  const entityTypes: string[] = entityData?.entity_types ?? [];

  /* Target type detection (display only) */
  const detectedType = useMemo(() => detectTargetType(target), [target]);

  /* Filtered modules for the Module tab */
  const filteredModules = useMemo(() => {
    const list = onlyRecommended ? modules.filter((m) => moduleRecommendation(m)) : modules;
    if (!moduleSearch) return list;
    const q = moduleSearch.toLowerCase();
    return list.filter(
      (m) =>
        m.name?.toLowerCase().includes(q) ||
        (m.descr || m.description || '').toLowerCase().includes(q) ||
        (m.type?.category ?? m.category ?? '').toLowerCase().includes(q),
    );
  }, [modules, moduleSearch, onlyRecommended]);

  /* Group modules by category */
  const grouped = useMemo(() => {
    const map = new Map<string, Module[]>();
    filteredModules.forEach((m) => {
      const cat = m.type?.category || m.category || 'Other';
      if (!map.has(cat)) map.set(cat, []);
      map.get(cat)!.push(m);
    });
    return [...map.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  }, [filteredModules]);

  /* Determine which modules to use */
  const effectiveModules = useMemo(() => {
    if (tab === 'module') return [...selectedModules];
    if (tab === 'profile' && selectedProfile) {
      const p = profiles.find((pr) => pr.name === selectedProfile);
      return p?.modules ?? [];
    }
    if (tab === 'data') {
      // Find modules that produce any of the selected entity types
      return modules
        .filter((m) => m.provides?.some((p) => selectedTypes.has(p)))
        .map((m) => m.name);
    }
    if (tab === 'usecase') {
      if (useCase === 'all') return [];
      return selectedSearch?.profile_info?.modules ?? [];
    }
    return [];
  }, [tab, selectedModules, selectedProfile, profiles, selectedTypes, useCase, modules, selectedSearch]);

  /* Rule 2 (docs/modules/classification.md): an automatic selection follows the target. The server leaves out the
   * modules that cannot work on it (public-only modules on an internal target, internal-only ones on a public target);
   * a module list picked by hand on the Modules tab is used as it is. */
  const leftOut = reachabilityData?.left_out ?? null;
  const leftOutHere = useMemo(() => {
    if (!leftOut?.modules?.length || tab === 'module') return [];
    if (tab === 'usecase' && useCase === 'all') return leftOut.modules;
    const chosen = new Set(effectiveModules);
    return leftOut.modules.filter((m) => chosen.has(m));
  }, [leftOut, tab, useCase, effectiveModules]);
  const runCount = effectiveModules.length - (tab === 'usecase' && useCase === 'all' ? 0 : leftOutHere.length);

  /* Create scan */
  const createMut = useMutation({
    mutationFn: (data: ScanCreateRequest) => scanApi.create(data),
    onSuccess: (r) => {
      setToast({ type: 'success', message: 'Scan started!' });
      setTimeout(() => navigate(`/scans/${r.id}`), 800);
    },
    onError: (err) => {
      setToast({ type: 'error', message: getErrorMessage(err, 'Failed to create scan') });
    },
  });

  /* Any scan that would run an invasive module (one that probes the target the way an attacker would) needs the
   * person's confirmation that they are authorised to test the target, whichever tab chose the modules. The server
   * checks the same thing from the module types. */
  const invasiveInScan = useMemo(() => {
    const isInvasive = (m?: Module) => !!m?.type?.invasive;
    if (tab === 'usecase' && useCase === 'all') {
      const out = new Set(leftOut?.modules ?? []);
      return modules.filter((m) => isInvasive(m) && m.type?.reliability !== 'unreliable' && !out.has(m.name))
        .map((m) => m.name).sort();
    }
    const byName = new Map(modules.map((m) => [m.name, m]));
    const out = new Set(leftOutHere);
    return effectiveModules.filter((n) => !out.has(n) && isInvasive(byName.get(n))).sort();
  }, [tab, useCase, modules, effectiveModules, leftOut, leftOutHere]);
  const profileNeedsAuthorisation = (tab === 'profile'
    && !!profiles.find((pr) => pr.name === selectedProfile)?.requires_authorisation) || invasiveInScan.length > 0;

  /* A confirmation is about one target: typing another one clears it. */
  useEffect(() => { setAuthorisedToTest(false); }, [target]);

  /* The server reads a scan without any choice as "all modules", so a tab with nothing chosen can't start one. */
  const nothingChosen = (tab === 'module' && selectedModules.size === 0)
    || (tab === 'data' && selectedTypes.size === 0)
    || (tab === 'profile' && !selectedProfile);
  const nothingChosenMessage = tab === 'module' ? 'Tick at least one module'
    : tab === 'data' ? 'Tick at least one data type' : 'Choose a profile';

  const handleSubmit = () => {
    if (!target.trim()) {
      setToast({ type: 'error', message: 'Please enter a target' });
      return;
    }
    if (nothingChosen) {
      setToast({ type: 'error', message: nothingChosenMessage });
      return;
    }
    if (profileNeedsAuthorisation && !authorisedToTest) {
      setToast({ type: 'error', message: 'Confirm that you are authorised to test this target' });
      return;
    }
    const payload: ScanCreateRequest = {
      name: scanName || `Scan of ${target}`,
      target: target.trim(),
      scope,
    };
    if (tab === 'module' && selectedModules.size > 0) {
      payload.modules = [...selectedModules];
    } else if (tab === 'profile' && selectedProfile) {
      payload.profile = selectedProfile;
      if (selectedProfile === 'web-app-test') {
        const headers = requestHeaders.split('\n').map((h) => h.trim()).filter(Boolean);
        if (headers.length > 0) payload.request_headers = headers;
      }
    } else if (tab === 'data' && selectedTypes.size > 0) {
      payload.type_filter = [...selectedTypes];
    } else if (tab === 'usecase' && selectedSearch) {
      // The server runs the profile built for this kind of search, with its settings (for an IP address or an ASN:
      // no expansion to neighbouring netblocks).
      payload.profile = selectedSearch.profile;
    }
    if (tab === 'usecase' && isPersonSearch) {
      if (subjectCountry.trim()) payload.subject_country = subjectCountry.trim();
      if (subjectRegion.trim()) payload.subject_region = subjectRegion.trim();
      if (subjectLabel.trim()) payload.subject_label = subjectLabel.trim();
    }
    if (profileNeedsAuthorisation) payload.authorised_to_test = true;
    // When useCase === 'all', send no modules/type_filter → server uses all modules
    if (stealthLevel !== 'none') {
      payload.stealth_level = stealthLevel;
    }
    createMut.mutate(payload);
  };

  const toggleModule = (name: string) => {
    const next = new Set(selectedModules);
    if (next.has(name)) { next.delete(name); } else { next.add(name); }
    setSelectedModules(next);
  };

  const toggleType = (type: string) => {
    const next = new Set(selectedTypes);
    if (next.has(type)) { next.delete(type); } else { next.add(type); }
    setSelectedTypes(next);
  };


  return (
    <div className="space-y-6">
      <PageHeader title="New Scan" subtitle="Configure and launch an OSINT reconnaissance scan" />

      <div className="grid grid-cols-1 xl:grid-cols-5 gap-6">
        {/* Left Column: Target & Config */}
        <div className="xl:col-span-2 space-y-6">
      {/* Target Input */}
      <div className="card animate-fade-in-up" style={{ animationDelay: '50ms' }}>
        <label className="section-label mb-3 block">Target</label>
        <div className="relative">
          <input
            type="text"
            className="input-field text-lg"
            placeholder="Enter domain, IP, email, phone, name, or ASN..."
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            autoFocus
          />
          {detectedType && (
            <span
              className={`absolute right-3 top-1/2 -translate-y-1/2 badge text-xs animate-fade-in ${detectedType === 'Not recognised' ? 'badge-medium' : 'badge-info'}`}
              data-testid="target-type-badge"
            >
              {detectedType}
            </span>
          )}
        </div>
        <div className="mt-3 flex items-center gap-2 text-sm" role="radiogroup" aria-label="Where the target is" data-testid="scan-scope">
          {(['external', 'internal'] as const).map((s) => (
            <button
              key={s}
              type="button"
              role="radio"
              aria-checked={scope === s}
              onClick={() => setScope(s)}
              className={`px-3 py-1 rounded-lg border transition-all ${scope === s
                ? 'border-spider-500/60 bg-spider-600/15 text-foreground'
                : 'border-dark-600 text-dark-400 hover:bg-dark-700/30'}`}
            >
              {s === 'external' ? 'External' : 'Internal'}
            </button>
          ))}
          <span className="text-xs text-dark-500">
            {scope === 'external'
              ? 'A target on the internet.'
              : "A target on this network: uses this network's own DNS and leaves out modules that only work on public targets."}
          </span>
        </div>
        {wantsOnlineHint && !typingAhead && (
          <p className="mt-2 text-xs" data-testid="online-hint" role="status">
            {onlineChecking ? (
              <span className="text-dark-400">Checking whether it answers…</span>
            ) : onlineHint?.status === 'online' ? (
              <span className="text-green-400">Online: it answered on a web port.</span>
            ) : onlineHint?.status === 'offline' ? (
              <span className="text-amber-400">Did not answer on web ports (443, 80). It may be down or filtering; a scan may find little.</span>
            ) : onlineHint?.status === 'resolves' ? (
              <span className="text-dark-400">
                {hintKind === 'ip' ? 'This is a valid IP address.' : 'The name resolves.'} This search makes no contact with the target, so no online check was made.
              </span>
            ) : onlineHint?.status === 'private' ? (
              <span className="text-amber-400">This points to a private address on this network. An external scan will not contact it: choose Internal to scan it.</span>
            ) : onlineHint?.status === 'unresolved' ? (
              <span className="text-amber-400">That name does not resolve. Check the spelling; a scan may find little.</span>
            ) : null}
          </p>
        )}

        <TargetExamples detectedType={detectedType} />

        <div className="mt-4">
          <label className="section-label mb-2 block">Scan Name (optional)</label>
          <input
            type="text"
            className="input-field"
            placeholder={target ? `Scan of ${target}` : 'Give your scan a name...'}
            value={scanName}
            onChange={(e) => setScanName(e.target.value)}
          />
        </div>
      </div>

      {/* Stealth Level */}
      <div className="card animate-fade-in-up" style={{ animationDelay: '120ms' }}>
        <label className="section-label mb-3 block flex items-center gap-2">
          <Shield className="h-4 w-4 text-spider-400" /> Stealth Level
        </label>
        <div className="grid grid-cols-5 gap-1">
          {(['none', 'low', 'medium', 'high', 'maximum'] as const).map((lvl) => (
            <button
              key={lvl}
              onClick={() => setStealthLevel(lvl)}
              className={`px-2 py-2 rounded-md text-xs font-medium transition-all text-center ${
                stealthLevel === lvl
                  ? lvl === 'none' ? 'bg-dark-700 text-dark-300 ring-1 ring-dark-500'
                  : lvl === 'low' ? 'bg-blue-900/30 text-blue-400 ring-1 ring-blue-700'
                  : lvl === 'medium' ? 'bg-yellow-900/30 text-yellow-400 ring-1 ring-yellow-700'
                  : lvl === 'high' ? 'bg-orange-900/30 text-orange-400 ring-1 ring-orange-700'
                  : 'bg-red-900/30 text-red-400 ring-1 ring-red-700'
                  : 'bg-dark-700/50 text-dark-500 hover:text-dark-300'
              }`}
            >
              {lvl.toUpperCase()}
            </button>
          ))}
        </div>
        {stealthLevel !== 'none' && (
          <p className="text-xs text-dark-400 mt-2">
            {stealthLevel === 'low' && 'Basic evasion: UA rotation, minimal delay'}
            {stealthLevel === 'medium' && 'Balanced: TLS fingerprinting, WAF detection, adaptive feedback'}
            {stealthLevel === 'high' && 'Aggressive: Proxy rotation, session simulation, domain throttling'}
            {stealthLevel === 'maximum' && 'Maximum stealth: All evasion features active, slowest scan speed'}
          </p>
        )}
        {stealthLevel !== 'none' && (
          <p className="text-xs text-dark-500 mt-1" data-testid="stealth-scope-note">
            Applies to the web requests SpiderFoot&apos;s own modules make. External tools (nikto, nmap, gobuster, naabu and
            similar) are separate programs: they do not use this setting and are not slowed or disguised by it.
          </p>
        )}
      </div>

      {/* Authorisation: shown on every tab when the scan would probe the target for weaknesses */}
      {profileNeedsAuthorisation && (
        <label className="card flex items-start gap-3 p-3 rounded-lg border border-amber-500/40 bg-amber-500/10 text-sm cursor-pointer" data-testid="authorised-to-test">
          <input
            type="checkbox"
            className="mt-1"
            checked={authorisedToTest}
            onChange={(e) => setAuthorisedToTest(e.target.checked)}
          />
          <span className="text-foreground">
            <strong>I am authorised to test this target.</strong> This scan probes the target for weaknesses (port scans,
            vulnerability, injection and fuzzing tests). Run it only against systems you own or have written permission
            to test.
            {scope === 'internal' && ' This Internal scan also tests the private addresses that the target\'s names lead to, and other sites may share those addresses, for example behind a reverse proxy.'}
            {invasiveInScan.length > 0 && (
              <span className="block text-xs text-dark-400 mt-1">
                Invasive modules in this scan ({invasiveInScan.length}): {invasiveInScan.map((n) => n.replace('sfp_', '')).join(', ')}
              </span>
            )}
          </span>
        </label>
      )}

      {/* Launch Button (also in left column) */}
      <div className="card animate-fade-in-up flex items-center justify-between" style={{ animationDelay: '150ms' }}>
        <div className="text-sm text-dark-400">
          {tab === 'usecase' && useCase === 'all' ? (
            <span>All available modules will be used</span>
          ) : tab === 'usecase' && selectedSearch ? (
            <span>{selectedSearch.label} search: {selectedSearch.profile_info?.display_name ?? selectedSearch.profile} ({runCount} modules)</span>
          ) : tab === 'profile' && selectedProfile ? (
            <span>Profile: {profiles.find((p) => p.name === selectedProfile)?.display_name ?? selectedProfile} ({runCount} modules)</span>
          ) : (
            <span>{runCount} module(s) selected</span>
          )}
          {leftOutHere.length > 0 && (
            <p className="text-xs text-dark-500 mt-1" title={leftOutHere.join(', ')}>
              {leftOutHere.length} module(s) left out: {leftOut?.reason}.
            </p>
          )}
        </div>
        <button
          className="btn-primary text-base px-8 py-3"
          title={nothingChosen ? nothingChosenMessage : undefined}
          disabled={!target.trim() || nothingChosen || createMut.isPending || (profileNeedsAuthorisation && !authorisedToTest)}
          onClick={handleSubmit}
        >
          {createMut.isPending ? (
            <><Loader2 className="h-5 w-5 animate-spin" /> Starting...</>
          ) : (
            <><Radar className="h-5 w-5" /> Launch Scan</>
          )}
        </button>
      </div>
        </div>

        {/* Right Column: Module Selection */}
        <div className="xl:col-span-3">
      {/* Module Selection */}
      <div className="card animate-fade-in-up" style={{ animationDelay: '100ms' }}>
        <label className="section-label mb-4 block">Module Selection</label>

        <InfoNote className="mb-4" title="Scope guard: active modules stay on the target">
          <p>Discovery modules report whatever they find, including third-party hosts. Active modules (port scans, web and TLS probes, fuzzers) are meant to act only on the target itself, and addresses that belong to someone else, such as shared CDN infrastructure, are not meant to be probed. The scope guard enforces this and the scan log lists what it blocked. A scan of a public target never contacts a private address, or a name that resolves to one on this network (split-horizon DNS): to test your internal network, choose Internal under the target: the scan then uses this network's own DNS.</p>
          <p>Modules that need an API key are skipped for that service until a key is saved on the Modules page.</p>
        </InfoNote>

        <InfoNote className="mb-4" title="Network filtering changes results">
          <p>An IDS/IPS, firewall, ad blocker or DNS filter on the network this server uses can block the lookups and
            requests a scan makes. A blocked service looks the same as one that found nothing, so results go missing
            without an error. For example, a DNS filter that blocks <code>googletagmanager.com</code> or{' '}
            <code>api.ipstack.com</code> silently stops the Google Tag Manager and ipstack modules.</p>
          <p>An IDS/IPS can also block or slow the active modules (port scans, web probes) part way through a scan. Allow
            the services you rely on, or scan from a network without filtering.</p>
        </InfoNote>

        <Tabs<TabKey>
          tabs={[
            { key: 'usecase', label: 'By Search Type', icon: Zap },
            { key: 'profile', label: 'By Profile', icon: Layers },
            { key: 'data', label: 'By Required Data', icon: FileText },
            { key: 'module', label: 'By Module', icon: ShieldCheck, count: tab === 'module' ? selectedModules.size : undefined },
          ]}
          active={tab}
          onChange={setTab}
        />

        <div className="mt-5">
          {/* By Profile */}
          {tab === 'profile' && (
            <div className="space-y-3 animate-fade-in">
              <p className="text-sm text-dark-400 mb-3">
                Select a pre-configured scan profile. Each profile includes a curated set of modules for a specific purpose. Keyed modules a profile can use join the scan automatically once their API key is saved on the Modules page.
              </p>
              {profiles.length === 0 ? (
                <p className="text-sm text-dark-500 italic">No scan profiles available</p>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  {profiles.map((p) => (
                    <button
                      key={p.name}
                      onClick={() => { setSelectedProfile(p.name); setAuthorisedToTest(false); }}
                      className={`p-4 rounded-xl border text-left transition-all ${
                        selectedProfile === p.name
                          ? 'border-spider-500 bg-spider-600/10 ring-1 ring-spider-500/30'
                          : 'border-dark-700 hover:border-dark-600 hover:bg-dark-700/30'
                      }`}
                    >
                      <div className="flex items-center gap-3">
                        <div className={`w-3 h-3 rounded-full border-2 flex items-center justify-center ${
                          selectedProfile === p.name ? 'border-spider-500' : 'border-dark-500'
                        }`}>
                          {selectedProfile === p.name && <div className="w-1.5 h-1.5 rounded-full bg-spider-500" />}
                        </div>
                        <div className="flex-1 min-w-0">
                          <p className="text-sm font-medium text-foreground">{p.display_name}</p>
                          <p className="text-xs text-dark-400 mt-0.5">{p.description}</p>
                          <div className="flex items-center gap-2 mt-1.5">
                            <span className="badge bg-dark-700 text-dark-300 text-[10px] px-1.5 py-0">{p.module_count} modules</span>
                            {(p.optional_total ?? 0) > 0 && (
                              <span
                                className="badge bg-dark-700/50 text-dark-400 text-[10px] px-1.5 py-0"
                                title={p.optional_inactive?.length
                                  ? `Join automatically when their API key is saved on the Modules page: ${p.optional_inactive.join(', ')}`
                                  : 'All keyed modules for this profile are configured'}
                              >
                                {(p.optional_active?.length ?? 0)} of {p.optional_total} keyed modules active
                              </span>
                            )}
                            {p.category && (
                              <span className="badge bg-spider-900/30 text-spider-400 text-[10px] px-1.5 py-0">{p.category}</span>
                            )}
                            {p.tags?.slice(0, 2).map((t) => (
                              <span key={t} className="badge bg-dark-700/50 text-dark-400 text-[10px] px-1.5 py-0">{t}</span>
                            ))}
                          </div>
                        </div>
                      </div>
                    </button>
                  ))}
                </div>
              )}
              {tab === 'profile' && selectedProfile === 'web-app-test' && (
                <div className="space-y-1" data-testid="request-headers">
                  <label htmlFor="request-headers-input" className="text-sm font-medium text-foreground">
                    Request headers for a logged-in test (optional)
                  </label>
                  <textarea
                    id="request-headers-input"
                    className="input w-full font-mono text-xs"
                    rows={3}
                    autoComplete="off"
                    spellCheck={false}
                    placeholder={'Cookie: session=...\nAuthorization: Bearer ...'}
                    value={requestHeaders}
                    onChange={(e) => setRequestHeaders(e.target.value)}
                  />
                  <p className="text-xs text-dark-400">
                    One per line, up to 5. These are credentials: they are sent only to the target, held for this scan alone, not stored with it and not logged. Use a test account, and expect the tools to act as that user.
                  </p>
                </div>
              )}
            </div>
          )}

          {/* By Search Type (was "By Use Case"): what you are searching for */}
          {tab === 'usecase' && (
            <div className="animate-fade-in">
              <p className="text-sm text-dark-400 mb-3">
                Choose what you are searching for. Each search runs the modules built for that kind of target, and the page picks the matching one as you type.
              </p>
              {selectedSearch && detected && detected !== selectedSearch.key && (
                <div className="flex items-start gap-2 p-3 mb-3 rounded-lg border border-amber-500/40 bg-amber-500/10 text-sm" role="alert" data-testid="usecase-mismatch">
                  <AlertTriangle className="h-4 w-4 mt-0.5 text-amber-400 shrink-0" />
                  <div className="flex-1">
                    <p className="text-foreground">
                      The target looks like {/^[aeiou]/i.test(SEARCH_LABELS[detected]) ? 'an' : 'a'} <strong>{SEARCH_LABELS[detected]}</strong>, but <strong>{selectedSearch.label}</strong> is selected. The modules for {selectedSearch.label.toLowerCase()} will not fit this target.
                    </p>
                    <button
                      type="button"
                      className="mt-1 text-spider-400 hover:underline"
                      onClick={() => { setUseCase(detected); setUserPickedUseCase(false); }}
                    >
                      Use {SEARCH_LABELS[detected]} instead
                    </button>
                  </div>
                </div>
              )}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {searchTypes.map((st) => {
                  const Icon = SEARCH_ICONS[st.key] ?? Zap;
                  const info = st.profile_info;
                  const inactive = info?.optional_inactive?.length ?? 0;
                  return (
                    <button
                      key={st.key}
                      data-testid={`usecase-${st.key}`}
                      onClick={() => { setUseCase(st.key); setUserPickedUseCase(true); }}
                      className={`p-4 rounded-xl border text-left transition-all ${
                        useCase === st.key
                          ? 'border-spider-500 bg-spider-600/10 ring-1 ring-spider-500/30'
                          : 'border-dark-700 hover:border-dark-600 hover:bg-dark-700/30'
                      }`}
                    >
                      <div className="flex items-center gap-3">
                        <div className={`w-3 h-3 shrink-0 rounded-full border-2 flex items-center justify-center ${
                          useCase === st.key ? 'border-spider-500' : 'border-dark-500'
                        }`}>
                          {useCase === st.key && <div className="w-1.5 h-1.5 rounded-full bg-spider-500" />}
                        </div>
                        <div>
                          <p className="text-sm font-medium text-foreground flex items-center gap-2">
                            <Icon className="h-4 w-4 text-dark-400" /> {st.label}
                            {detected === st.key && target.trim() && (
                              <span className="text-xs font-normal text-spider-400">matches your target</span>
                            )}
                          </p>
                          {info && <p className="text-xs text-dark-400 mt-0.5">{firstSentence(info.description)}</p>}
                          <p className="text-xs text-dark-500 mt-1">
                            {info ? `${info.module_count} modules` : 'Profile unavailable'}
                            {inactive > 0 && ` · ${inactive} more need an API key`}
                            {' · e.g. '}<span className="font-mono">{st.example}</span>
                          </p>
                        </div>
                      </div>
                    </button>
                  );
                })}
                <button
                  data-testid="usecase-all"
                  onClick={() => { setUseCase('all'); setUserPickedUseCase(true); }}
                  className={`p-4 rounded-xl border text-left transition-all ${
                    useCase === 'all'
                      ? 'border-spider-500 bg-spider-600/10 ring-1 ring-spider-500/30'
                      : 'border-dark-700 hover:border-dark-600 hover:bg-dark-700/30'
                  }`}
                >
                  <div className="flex items-center gap-3">
                    <div className={`w-3 h-3 shrink-0 rounded-full border-2 flex items-center justify-center ${
                      useCase === 'all' ? 'border-spider-500' : 'border-dark-500'
                    }`}>
                      {useCase === 'all' && <div className="w-1.5 h-1.5 rounded-full bg-spider-500" />}
                    </div>
                    <div>
                      <p className="text-sm font-medium text-foreground flex items-center gap-2">
                        <Zap className="h-4 w-4 text-dark-400" /> All Modules
                      </p>
                      <p className="text-xs text-dark-400 mt-0.5">{ALL_MODULES_DESC}</p>
                    </div>
                  </div>
                </button>
              </div>

              {isPersonSearch && (
                <div className="mt-4 p-4 rounded-xl border border-dark-700" data-testid="subject-context">
                  <p className="text-sm font-medium text-foreground">About the subject (optional)</p>
                  <p className="text-xs text-dark-400 mt-0.5 mb-3">
                    Where the subject is based. It is used only to weigh the accounts found in the report (a site for another country counts against a match) and is never sent to any service.
                    {targetCountry && !userEditedCountry && ' The country was filled in from the target.'}
                  </p>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <input
                      className="input-field"
                      aria-label="Subject country"
                      placeholder="Country, e.g. Australia"
                      value={subjectCountry}
                      onChange={(e) => { setSubjectCountry(e.target.value); setUserEditedCountry(true); }}
                    />
                    <input
                      className="input-field"
                      aria-label="Subject city or state"
                      placeholder="City or state, e.g. Perth"
                      value={subjectRegion}
                      onChange={(e) => setSubjectRegion(e.target.value)}
                    />
                  </div>
                  <p className="text-xs text-dark-400 mt-3 mb-2">
                    Searching the same person by name, email address and phone number? Give those scans the same subject label and each report also sees the others, and says what they confirm about each other. The label stays in this installation.
                  </p>
                  <input
                    className="input-field"
                    aria-label="Subject label"
                    placeholder="Subject label, e.g. pat"
                    maxLength={80}
                    value={subjectLabel}
                    onChange={(e) => setSubjectLabel(e.target.value)}
                  />
                </div>
              )}
            </div>
          )}

          {/* By Required Data */}
          {tab === 'data' && (
            <div className="animate-fade-in">
              <p className="text-sm text-dark-400 mb-3">
                Select the types of data you want to collect. The scan runs the modules that produce this data, plus the modules that feed them the input they need, so the final module count is larger than the number shown here.
              </p>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 max-h-[400px] overflow-y-auto pr-2">
                {entityTypes.map((et) => (
                  <label
                    key={et}
                    className={`flex items-center gap-2 p-2.5 rounded-lg border cursor-pointer transition-all text-sm ${
                      selectedTypes.has(et)
                        ? 'border-spider-500/50 bg-spider-600/10 text-foreground'
                        : 'border-dark-700/50 text-dark-300 hover:border-dark-600'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={selectedTypes.has(et)}
                      onChange={() => toggleType(et)}
                      className="rounded border-dark-600 bg-dark-700 text-spider-500 focus:ring-spider-500/30"
                    />
                    <span className="truncate">{et.replace(/_/g, ' ')}</span>
                  </label>
                ))}
              </div>
              {selectedTypes.size > 0 && (
                <p className="text-xs text-dark-500 mt-3">
                  {effectiveModules.length} module(s) match your selection
                </p>
              )}
            </div>
          )}

          {/* By Module */}
          {tab === 'module' && (
            <div className="animate-fade-in">
              <div className="flex gap-3 mb-4">
                <SearchInput
                  value={moduleSearch}
                  onChange={setModuleSearch}
                  placeholder="Search modules..."
                  className="flex-1"
                />
                <button
                  className={onlyRecommended ? 'tab-button-active text-xs' : 'tab-button text-xs'}
                  aria-pressed={onlyRecommended}
                  title="Show only the modules worth getting an API key for"
                  onClick={() => setOnlyRecommended((v) => !v)}
                >
                  Recommended
                </button>
                <button
                  className="btn-ghost text-xs"
                  onClick={() => setSelectedModules(onlyRecommended
                    ? new Set([...selectedModules, ...filteredModules.map((m) => m.name)])
                    : new Set(modules.map((m) => m.name)))}
                >
                  {onlyRecommended ? 'Select Shown' : 'Select All'}
                </button>
                <button
                  className="btn-ghost text-xs"
                  onClick={() => setSelectedModules(new Set())}
                >
                  Clear
                </button>
              </div>

              {reachableModules && (
                <p className="flex items-center gap-1.5 text-xs text-dark-500 mb-3">
                  <Info className="h-3.5 w-3.5 flex-shrink-0" />
                  Dimmed modules won&apos;t do anything for this target ({reachabilityData?.target_type?.replace(/_/g, ' ').toLowerCase()}) — they&apos;re still selectable, just structurally unable to fire.
                </p>
              )}

              <div className="space-y-4 max-h-[500px] overflow-y-auto pr-2">
                {grouped.map(([cat, mods]) => (
                  <div key={cat}>
                    <h4 className="section-label mb-2 sticky top-0 bg-dark-800 py-1">{cat}</h4>
                    <div className="space-y-1">
                      {mods.map((m) => {
                        const credStatus = moduleCredentialStatus(m);
                        const isUnreachable = reachableModules !== null && !reachableModules.has(m.name);
                        return (
                          <label
                            key={m.name}
                            className={`flex items-center gap-3 p-2.5 rounded-lg border cursor-pointer transition-all ${
                              selectedModules.has(m.name)
                                ? 'border-spider-500/50 bg-spider-600/10'
                                : 'border-transparent hover:bg-dark-700/30'
                            } ${isUnreachable ? 'opacity-40' : ''}`}
                          >
                            <input
                              type="checkbox"
                              checked={selectedModules.has(m.name)}
                              onChange={() => toggleModule(m.name)}
                              className="rounded border-dark-600 bg-dark-700 text-spider-500 focus:ring-spider-500/30"
                            />
                            <div className="flex-1 min-w-0">
                              <div className="flex items-center gap-2">
                                <span className="text-sm text-foreground font-medium">{m.name.replace('sfp_', '')}</span>
                                {isUnreachable && (
                                  <span className="text-dark-500" title={`Won't run for this target type (${reachabilityData?.target_type}) — nothing in the pipeline would ever hand it a relevant event`}>
                                    <Info className="h-3 w-3" />
                                  </span>
                                )}
                                {credStatus === 'missing' && (
                                  <span className="text-yellow-500" title="Needs an API key — set it on the Modules page">
                                    <Lock className="h-3 w-3" />
                                  </span>
                                )}
                                {credStatus === 'configured' && (
                                  <span className="text-green-400" title="API key configured">
                                    <Unlock className="h-3 w-3" />
                                  </span>
                                )}
                                {m.type?.speed === 'slow' && (
                                  <span className="badge bg-yellow-900/30 text-yellow-400 text-[9px] px-1 py-0">Slow</span>
                                )}
                                {m.enabled === false && (
                                  <span className="badge bg-dark-700 text-dark-300 text-[9px] px-1 py-0" title="Switched off on the Modules page: it will not run">Disabled</span>
                                )}
                                {m.type?.invasive && (
                                  <span className="badge bg-red-900/30 text-red-400 text-[9px] px-1 py-0">Invasive</span>
                                )}
                              </div>
                              <p className="text-xs text-dark-500 truncate">{m.descr || m.description}</p>
                            </div>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
        </div>
      </div>

      {toast && <Toast type={toast.type} message={toast.message} onClose={() => setToast(null)} />}
    </div>
  );
}
