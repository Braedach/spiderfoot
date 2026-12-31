import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { dataApi, Module } from '../lib/api';
import { useAddress, useTabAddress } from '../hooks/useAddress';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { KIND_TEXT, ModuleKind, REACH_TEXT, moduleKind, moduleSource, moduleTraits } from '../lib/moduleKind';
import { Search, Bell, Cpu, Tag, ChevronRight, ChevronDown, BookOpen, Layers, Shield, ExternalLink, KeyRound, Wrench, Globe, FolderOpen } from 'lucide-react';
import { clsx } from 'clsx';

const KIND_STYLE: Record<ModuleKind, string> = {
  passive: 'bg-green-900/30 text-green-400 border-green-800/40',
  active: 'bg-yellow-900/30 text-yellow-400 border-yellow-800/40',
  invasive: 'bg-red-900/30 text-red-400 border-red-800/40',
  storage: 'bg-dark-700 text-dark-300 border-dark-600',
};

type KindFilter = 'all' | ModuleKind | 'key' | 'tool';
const KIND_FILTERS: { key: KindFilter; label: string }[] = [
  { key: 'all', label: 'All' },
  { key: 'passive', label: 'Passive' },
  { key: 'active', label: 'Active' },
  { key: 'invasive', label: 'Invasive' },
  { key: 'key', label: 'Needs a key' },
  { key: 'tool', label: 'External tool' },
];

function KindBadge({ kind, large }: { kind: ModuleKind; large?: boolean }) {
  return (
    <span
      title={KIND_TEXT[kind].desc}
      className={clsx('rounded-full border flex-shrink-0', large ? 'px-3 py-1 text-xs' : 'px-2 py-0.5 text-[10px]', KIND_STYLE[kind])}
    >
      {KIND_TEXT[kind].label}
    </span>
  );
}


const TABS = ['modules', 'events', 'guides'] as const;

export default function DocumentationPage() {
  useDocumentTitle('Documentation');
  const [search, setSearch] = useState('');
  const [activeTab, setActiveTab] = useTabAddress(TABS);
  const [params, go] = useAddress();
  const kindFilter: KindFilter = KIND_FILTERS.find((f) => f.key === params.get('kind'))?.key ?? 'all';

  const { data: modulesData } = useQuery({
    queryKey: ['doc-modules'],
    queryFn: ({ signal }) => dataApi.modules({ page: 1, page_size: 500 }, signal),
  });
  const { data: entityData } = useQuery({
    queryKey: ['doc-entity-types'],
    queryFn: ({ signal }) => dataApi.entityTypes(signal),
  });
  const { data: catData } = useQuery({
    queryKey: ['doc-module-categories'],
    queryFn: ({ signal }) => dataApi.moduleCategories(signal),
  });

  const modules = modulesData?.items ?? [];
  const entityTypes = entityData?.entity_types ?? [];
  const categories = catData?.module_categories ?? [];
  const selectedModule = modules.find((m) => m.name === params.get('module'));

  const matchesKind = (m: Module): boolean => {
    if (kindFilter === 'all') return true;
    if (kindFilter === 'key' || kindFilter === 'tool') {
      return moduleTraits(m).some((t) => t.key === (kindFilter === 'key' ? 'apikey' : 'tool'));
    }
    return moduleKind(m) === kindFilter;
  };
  const q = search.toLowerCase();
  const filtered = modules.filter(
    (m) =>
      matchesKind(m) &&
      (m.name.toLowerCase().includes(q) ||
        (m.descr ?? m.description ?? '').toLowerCase().includes(q) ||
        (m.type?.category ?? m.category ?? '').toLowerCase().includes(q)),
  );

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
            <BookOpen className="h-6 w-6 text-spider-500" /> Documentation
          </h1>
          <p className="text-dark-400 text-sm mt-1">
            What each module does and how it touches the target, the event types, and short guides
          </p>
        </div>
        <a
          href="https://github.com/Braedach/spiderfoot/tree/main/docs"
          target="_blank"
          rel="noopener noreferrer"
          className="flex items-center gap-2 px-4 py-2 text-sm bg-dark-800 border border-dark-700 rounded-lg text-dark-300 hover:text-foreground hover:border-dark-500 transition-colors"
        >
          <ExternalLink className="h-4 w-4" /> Full documentation
        </a>
      </div>

      {/* Tabs */}
      <div className="flex gap-1 bg-dark-800 rounded-lg p-1 w-fit">
        {TABS.map((tab) => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            className={`px-4 py-2 text-sm font-medium rounded-md transition-colors ${
              activeTab === tab
                ? 'bg-spider-600 text-white'
                : 'text-dark-400 hover:text-foreground'
            }`}
          >
            {tab === 'modules' ? 'Modules' : tab === 'events' ? 'Event Types' : 'Guides'}
          </button>
        ))}
      </div>

      {activeTab === 'modules' && !selectedModule && (
        <>
          <div className="relative max-w-md">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-dark-500" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search modules..."
              className="w-full pl-10 pr-4 py-2.5 bg-dark-800 border border-dark-700 rounded-lg text-foreground text-sm focus:outline-none focus:ring-2 focus:ring-spider-500/50"
            />
          </div>

          {/* Category badges */}
          <div className="flex flex-wrap gap-2">
            {categories.map((cat) => (
              <button
                key={cat}
                onClick={() => setSearch(cat)}
                className="px-3 py-1 text-xs bg-dark-800 border border-dark-700 text-dark-300 rounded-full hover:border-spider-500/50 hover:text-spider-400 transition-colors"
              >
                {cat}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap gap-1 bg-dark-800 rounded-lg p-1 w-fit" role="group" aria-label="Filter modules by how they work">
            {KIND_FILTERS.map((f) => (
              <button
                key={f.key}
                onClick={() => go({ kind: f.key === 'all' ? null : f.key })}
                aria-pressed={kindFilter === f.key}
                className={clsx(
                  'px-3 py-1.5 text-xs font-medium rounded-md transition-colors',
                  kindFilter === f.key ? 'bg-spider-600 text-white' : 'text-dark-400 hover:text-foreground',
                )}
              >
                {f.label}
              </button>
            ))}
          </div>
          <p className="text-xs text-dark-500">
            {filtered.length} of {modules.length} modules. <strong className="text-dark-300">Passive</strong> modules never contact the target;{' '}
            <strong className="text-dark-300">active</strong> ones contact it as a visitor would; <strong className="text-dark-300">invasive</strong> ones
            probe it like an attacker and need authorisation.
          </p>

          <div className="grid gap-2">
            {filtered.map((mod) => (
              <button
                key={mod.name}
                onClick={() => go({ module: mod.name })}
                className="flex items-center gap-4 p-4 bg-dark-800/60 border border-dark-700 rounded-lg hover:border-dark-500 transition-colors text-left group"
              >
                <Cpu className="h-5 w-5 text-spider-500 flex-shrink-0" />
                <div className="flex-1 min-w-0">
                  <p className="text-sm font-medium text-foreground">{mod.name}</p>
                  <p className="text-xs text-dark-400 truncate">{mod.descr ?? mod.description}</p>
                </div>
                {moduleTraits(mod).some((t) => t.key === 'apikey') && (
                  <KeyRound className="h-3.5 w-3.5 text-dark-400 flex-shrink-0" aria-label="Needs a key" />
                )}
                {moduleTraits(mod).some((t) => t.key === 'tool') && (
                  <Wrench className="h-3.5 w-3.5 text-dark-400 flex-shrink-0" aria-label="External tool" />
                )}
                {(mod.type?.category ?? mod.category) ? (
                  <span className="px-2 py-0.5 text-[10px] bg-dark-700 text-dark-300 rounded-full flex-shrink-0">
                    {mod.type?.category ?? mod.category}
                  </span>
                ) : null}
                <KindBadge kind={moduleKind(mod)} />
                <ChevronRight className="h-4 w-4 text-dark-600 group-hover:text-dark-400 flex-shrink-0" />
              </button>
            ))}
            {filtered.length === 0 && (
              <p className="text-dark-500 text-sm py-8 text-center">No modules found.</p>
            )}
          </div>
        </>
      )}

      {activeTab === 'modules' && selectedModule && (
        <div className="space-y-6">
          <button
            onClick={() => go({ module: null })}
            className="text-sm text-spider-400 hover:text-spider-300 flex items-center gap-1"
          >
            ← Back to modules
          </button>

          <div className="bg-dark-800/60 border border-dark-700 rounded-xl p-6 space-y-4">
            <div className="flex items-start gap-4">
              <Cpu className="h-8 w-8 text-spider-500 mt-1" />
              <div>
                <h2 className="text-xl font-bold text-foreground">{selectedModule.name}</h2>
                <p className="text-dark-400 text-sm mt-1">
                  {selectedModule.descr ?? selectedModule.description}
                </p>
                <div className="flex flex-wrap items-center gap-2 mt-2">
                  <KindBadge kind={moduleKind(selectedModule)} large />
                  {(selectedModule.type?.category ?? selectedModule.category) ? (
                    <span className="px-3 py-1 text-xs bg-spider-600/20 text-spider-400 rounded-full">
                      {selectedModule.type?.category ?? selectedModule.category}
                    </span>
                  ) : null}
                </div>
              </div>
            </div>

            <div>
              <h3 className="text-sm font-semibold text-dark-300 mb-2">How it works</h3>
              <ul className="space-y-1.5 text-sm text-dark-300">
                <li>
                  <strong className="text-foreground">{KIND_TEXT[moduleKind(selectedModule)].label}.</strong>{' '}
                  {KIND_TEXT[moduleKind(selectedModule)].desc}
                </li>
                {selectedModule.type && (
                  <li>
                    <strong className="text-foreground">{REACH_TEXT[selectedModule.type.reach].label}.</strong>{' '}
                    {REACH_TEXT[selectedModule.type.reach].desc}
                  </li>
                )}
                {moduleTraits(selectedModule).map((t) => (
                  <li key={t.key}>
                    <strong className="text-foreground">{t.label}.</strong> {t.desc}
                  </li>
                ))}
                {moduleSource(selectedModule).tool && (
                  <li className="flex items-center gap-1.5">
                    <Wrench className="h-3.5 w-3.5 text-dark-500" /> Runs {moduleSource(selectedModule).tool}.
                  </li>
                )}
                {moduleSource(selectedModule).website && (
                  <li className="flex items-center gap-1.5">
                    <Globe className="h-3.5 w-3.5 text-dark-500" /> Source:{' '}
                    <a
                      href={moduleSource(selectedModule).website}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-spider-400 hover:text-spider-300"
                    >
                      {moduleSource(selectedModule).website}
                    </a>
                    {moduleSource(selectedModule).cost && (
                      <span className="text-dark-400">
                        {' '}({moduleSource(selectedModule).cost}
                        {moduleSource(selectedModule).manySites ? ', asks many sites' : ''})
                      </span>
                    )}
                  </li>
                )}
              </ul>
            </div>

            {selectedModule.provides && selectedModule.provides.length > 0 && (
              <div>
                <h3 className="text-sm font-semibold text-dark-300 mb-2">Produces</h3>
                <div className="flex flex-wrap gap-1.5">
                  {selectedModule.provides.map((e) => (
                    <span key={e} className="px-2 py-0.5 text-xs bg-green-900/30 text-green-400 rounded-full border border-green-800/40">
                      {e}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {selectedModule.consumes && selectedModule.consumes.length > 0 && (
              <div>
                <h3 className="text-sm font-semibold text-dark-300 mb-2">Consumes</h3>
                <div className="flex flex-wrap gap-1.5">
                  {selectedModule.consumes.map((e) => (
                    <span key={e} className="px-2 py-0.5 text-xs bg-blue-900/30 text-blue-400 rounded-full border border-blue-800/40">
                      {e}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {selectedModule.opts && Object.keys(selectedModule.opts).length > 0 && (
              <div>
                <h3 className="text-sm font-semibold text-dark-300 mb-2">Configuration Options</h3>
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b border-dark-700">
                        <th className="text-left py-2 px-3 text-dark-400 font-medium">Option</th>
                        <th className="text-left py-2 px-3 text-dark-400 font-medium">Default</th>
                        <th className="text-left py-2 px-3 text-dark-400 font-medium">Description</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(selectedModule.opts).map(([key, val]) => (
                        <tr key={key} className="border-b border-dark-700/50">
                          <td className="py-2 px-3 font-mono text-spider-400">{key}</td>
                          <td className="py-2 px-3 text-dark-400 font-mono">{val === '' || val === null ? '—' : String(val)}</td>
                          <td className="py-2 px-3 text-dark-300">{selectedModule.optdescs?.[key] || '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {activeTab === 'events' && (
        <div className="space-y-4">
          <p className="text-sm text-dark-400">
            SpiderFoot uses a type system for data elements discovered during scans. Each event type represents a category of intelligence.
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
            {entityTypes.map((t) => (
              <div
                key={t}
                className="flex items-center gap-3 p-3 bg-dark-800/60 border border-dark-700 rounded-lg"
              >
                <Tag className="h-4 w-4 text-spider-500 flex-shrink-0" />
                <span className="text-sm text-dark-200 font-mono truncate">{t}</span>
              </div>
            ))}
            {entityTypes.length === 0 && (
              <p className="text-dark-500 text-sm col-span-full text-center py-8">
                No event types loaded.
              </p>
            )}
          </div>
        </div>
      )}

      {activeTab === 'guides' && (
        <GuidesPanel />
      )}
    </div>
  );
}

/* ───────────────────────────────────────────────────────────── */
/* Guides Panel — fully navigable                                */
/* ───────────────────────────────────────────────────────────── */

interface GuideSection {
  title: string;
  content: string;
}

interface Guide {
  title: string;
  desc: string;
  icon: React.ComponentType<{ className?: string }>;
  sections: GuideSection[];
}

// Short guides. The full documentation is in the repository's docs/ folder (the "Full documentation" link above);
// keep these in step with it rather than adding detail here.
const GUIDES: Guide[] = [
  {
    title: 'Running a scan',
    desc: 'Search types, profiles, and reading the results.',
    icon: BookOpen,
    sections: [
      {
        title: 'Starting a scan',
        content: `Open **New Scan**. The quickest way is **By Search Type**: say what you are looking up (a domain, an IP address or a range you own, an email address, a phone number in international format, a person's name, or an ASN) and its profile runs.\n\nThe other tabs choose the modules differently: **By Profile** (a saved set of modules and options), **By Required Data** (the kinds of data you want, and the modules that feed them) and **By Module** (exactly the modules you tick).\n\nUnder the target, choose **External** (the default, a target on the internet) or **Internal** (a target on your own network, for example 10.20.30.0/24 or a host name only your network knows). An internal scan uses your network's own DNS and leaves out modules that only work on public targets; an external scan uses the encrypted DNS server from Settings and never contacts a private address. The choice is kept with the scan, shown in Scan Settings, and reused by a rerun.\n\nTo repeat a scan by itself, use **Schedules**. Scheduled scans leave out the modules that probe a target like an attacker, because each such scan has to be confirmed when it starts.`,
      },
      {
        title: 'How long a scan takes',
        content: `Phone, email and name searches usually finish in minutes. A domain can take hours. The time a profile shows is what it usually takes, not a limit: a scan goes on until every module is done.\n\nTwo scans run at a time, and others wait as **Queued**. A source that does not answer or says "too many requests" is asked again later in the scan, so a scan can stay busy for some minutes at its end. Port scans are slow on purpose (at most 40 probes a second to one host), because many firewalls drop what comes faster and an open port then looks closed.\n\nAfter five minutes without a new result, the scan page and the **Log** say which modules are busy and roughly how long each still needs.\n\n**Web searches and rate limits**: if a rate limit is set in front of your SearXNG server, for example on a reverse proxy, set it **above 300 requests a second** for each address, or intensive scans will have their web searches refused. SpiderFoot itself sends only a few searches a second, but a proxy may count all traffic from one address together, over every host it limits, so the scan's own requests use up the count. The web tools are held to 100 requests a second per target by default (Settings > Network Tuning), but not every tool is counted, so 300 does not rule out refusals. No limit is needed for SpiderFoot; this applies only if you set one.\n\nBefore an active scan, check that a reverse proxy in front of the target has free disk space and rotates its logs: the scan sends many requests, and the proxy may log each one.`,
      },
      {
        title: 'Authorised profiles',
        content: `A scan that would run any invasive module (one that probes the target like an attacker: port scans, vulnerability, injection and fuzzing tests) will not start until you tick **I am authorised to test this target** on New Scan. This applies whichever way the modules were chosen: a search type, a profile, all modules, required data or a hand-picked list. A rerun asks again. For an Internal scan the box also says that the private addresses the target's names lead to are tested too, and that other sites may share them, for example behind a reverse proxy.\n\nEvery active module is also checked against the target before it runs and on every request it makes: for a public target, a name that resolves to a private address is refused, and refusals are counted in the scan log.`,
      },
      {
        title: 'Reading the results',
        content: `A scan's page has **Summary**, **Browse** (every finding, with the module that found it), **Correlations** (linked findings, highest risk first), **Graph**, **GeoMap**, **AI Report**, **IaC** (drafts that rebuild what was found), **Scan Settings** and **Log**.\n\nRead **Sources not fully checked** on the **Summary** tab before trusting an empty result: "not checked" (a refused key, a used-up quota, a service that did not answer, a tool that did not run) and "nothing found" are different things. The list gives the reason for each source, and the **Log** has the details.\n\nA result marked **not confirmed from outside** was seen only from the scanner's own network, for example when you scan the address SpiderFoot itself sits behind. The internet may see something else.\n\n**Export** saves the findings as CSV, Excel, JSON, GEXF or a STIX 2.1 bundle.\n\n**Deleting a scan** deletes its results, log, AI report, notifications and search entries, and cannot be undone. A running scan is stopped first, which can take up to two minutes. A workspace report stays while any other scan it uses exists.`,
      },
      {
        title: 'The AI report',
        content: `Press **Generate AI Report** on a scan's AI Report tab. It is written from the scan's stored findings, runs as a background job with its steps shown, and works on any finished scan without rescanning.\n\nIts **Scan facts** section is written by SpiderFoot, not by the AI: the counts, the sources that were not fully checked, and which module reported each open port and vulnerability. Where the AI's text differs, that section is right. A CVE number that is not in the scan is marked, and so is one that is only listed for a product whose version is unknown.\n\nAn administrator chooses the AI provider under **Settings > AI Connections**.`,
      },
    ],
  },
  {
    title: 'Modules and API keys',
    desc: 'Passive, active and invasive modules; adding and testing keys.',
    icon: Cpu,
    sections: [
      {
        title: 'Passive, active and invasive',
        content: `Each module in the **Modules** tab above is marked with how it touches the target:\n\n**Passive** modules ask third-party sources (search engines, registries, breach and threat feeds) and never contact the target.\n\n**Active** modules contact the target the way an ordinary visitor would: DNS lookups to its servers, fetching its pages, reading its certificates. The target can see them in its logs.\n\n**Invasive** modules probe the target the way an attacker would: port scans, vulnerability and injection tests. Run them only against systems you are authorised to test.\n\nThe **Passive Only** profile runs no module that contacts the target.`,
      },
      {
        title: 'API keys',
        content: `The **Recommended** filter on the **Modules** page lists the modules most worth getting a key for, with the reason and the cost. It turns nothing on or off.\n\nA module marked **Needs a key** is left out of a scan until its key is saved. Open **Modules**, expand the module, enter the key, and press **Test key**: it checks the key with the service (using a free status call where there is one, otherwise one harmless lookup, and it says which).\n\nA saved key is never shown again: pages and API answers show \`********\`. Keys are stored in the database as plain text, so treat database backups as secrets.\n\n**Export keys** and **Import keys** on the Modules page move every key to another install in one file.`,
      },
      {
        title: 'External tools',
        content: `Modules marked **External tool** run a program installed in the scan worker image (nmap, nuclei, testssl.sh, httpx, subfinder, katana, nikto and others). The **External Tools Only** profile runs all of them.`,
      },
      {
        title: 'Lists, US registers and exploited flaws',
        content: `Some checks download a whole list and compare it on your own server, so no name is sent out: command and control servers, spammers, open proxies, cryptomining domains, URLhaus, subdomain takeover fingerprints, RansomLook's leak-site listings and CISA's exploited flaws. If a download fails and there is no recent copy, the scan lists it under **Sources not fully checked**.\n\n**CVE exploitation** says for each CVE found whether attackers are known to use it. The CVE numbers are sent to FIRST for its scores.\n\n**SEC EDGAR** and **FINRA BrokerCheck** are United States registers: a name that is not there says nothing about people or companies elsewhere. FINRA permits its data only for certain purposes, and forbids unsolicited marketing, so turn the module off for work that does not fit.`,
      },
      {
        title: 'How modules work together',
        content: `Each module **consumes** some event types and **produces** others (both are listed on its page here). When a module produces an event, every module that consumes that type receives it, so one finding leads to the next: a domain gives host names, host names give addresses, addresses give open ports and owners.`,
      },
    ],
  },
  {
    title: 'Workspaces',
    desc: 'Group scans, and report on the same targets over time.',
    icon: FolderOpen,
    sections: [
      {
        title: 'What a workspace is',
        content: `A workspace groups scans: for example every scan of yourself (email address, phone number, name), run again each month. Add scans from the scan list.`,
      },
      {
        title: 'Cross-scan correlations',
        content: `The workspace's **Correlations** tab shows findings that compare the linked scans with each other, such as a domain name, address or technology **found in more than one scan**, or a value that is rare across them, followed by each scan's own correlations. Single scans never run these rules, because one scan cannot answer "in more than one scan". The findings are recalculated when a scan is linked, unlinked or deleted; **Run Correlations** recalculates them now. They belong to the workspace, so no scan's own results change.`,
      },
      {
        title: 'The IaC Map',
        content: `The **IaC Map** tab generates Terraform, Ansible and Docker Compose drafts for every linked scan (untick any to leave it out) and draws **a diagram of the merged infrastructure**. The diagram exists only here: a single scan's **IaC** tab has just the list of files and the result of checking each one. A scan that found no infrastructure gives a generic skeleton. Nothing is deployed; the files are text to review.`,
      },
      {
        title: 'The workspace report',
        content: `The workspace's AI report reads the **newest finished scan of each target**, each judged against its own target. It lists the identifiers and findings that more than one target's scan found, once, and compares each target with its **previous finished scan**: what is new, what is no longer found, and a note when the two scans ran different modules.`,
      },
    ],
  },
  {
    title: 'Notifications and monitoring',
    desc: 'Messages when a scan ends, and watching a domain for changes.',
    icon: Bell,
    sections: [
      {
        title: 'Getting messages',
        content: `On **Notifications**, add a destination (Slack, Discord, Microsoft Teams, ntfy, email or a webhook) and press **Save and test**. Then make a rule under **Rules**: which events send a message, for which targets, and where to. Nothing is sent until there is a rule. Operators and administrators can change both.\n\nFor email, an administrator first enters the mail server under **Settings > Mail Server**.\n\n**History** shows what was sent in the last 30 days, and why a message failed. The bell in the sidebar shows the same events with no set-up.`,
      },
      {
        title: 'Watching a domain',
        content: `**Monitoring** checks a domain every 6 hours to every week and reports hosts that are new, gone, back or moved to another network. It reads public certificate logs (crt.sh), your finished scans of the domain, and DNS. It never contacts the hosts, but it does send the domain's name to crt.sh.\n\nThe first check only notes what is there.`,
      },
    ],
  },
  {
    title: 'Accounts and security',
    desc: 'Roles, two-factor sign-in, access tokens and the REST API.',
    icon: Shield,
    sections: [
      {
        title: 'Roles',
        content: `Every user has one role, and each can do everything the one before it can:\n\n**viewer**: read scans, results and reports.\n\n**analyst**: also start and stop scans, make reports, export data, and change schedules and watched domains.\n\n**operator**: also delete scans and schedules, and change notifications.\n\n**admin**: also change the configuration and module keys, manage users, sign-in providers and the AI provider, and make access tokens.\n\nEvery route checks the role on the server (a route with no assigned permission needs admin), and a refused request says which permission it needed. Everyone signed in can read the audit log. Emergency switch: if the rule locks the wrong people out, set SF_RBAC_ENFORCE=false on the API and restart it; every signed-in user can then do what an administrator can until you set it back, so use it only to get back in.`,
      },
      {
        title: 'Two-factor sign-in',
        content: `On the **Account** page, turn on a second step at sign-in: scan the QR code with any authenticator app, confirm with a code, and keep the ten recovery codes shown once. An administrator can reset it under **Settings > Users** for someone who lost both phone and codes. Single sign-on and LDAP accounts use their provider's own second factor.`,
      },
      {
        title: 'Access tokens',
        content: `**Access tokens** are for SpiderFoot's own REST API (send one as \`Authorization: Bearer <token>\`). They are not the third-party keys that modules need; those are on the Modules page. An administrator makes them under **Settings > Access Tokens**; your own are listed on the **Account** page. A token is shown once and can be revoked at any time. Its allowed endpoints (other addresses answer 403), rate limit (over it, 429) and allowed modules (a scan it starts may use only those) are enforced on every request. A token never acts above its owner's role and cannot make or change tokens.`,
      },
      {
        title: 'Using the REST API',
        content: `Scripts can do what this interface does through the API under **/api/v1/**, at this site's address. The older unversioned **/api/...** paths were removed and answer 410 Gone: add \`v1\`. **/api/docs** lists every route with its fields and a Try it out button; **/api/openapi.json** describes it for generating a client.\n\nA typical script: \`POST /api/v1/scans\` with a name, a target and a profile (from \`GET /api/v1/scan-profiles\`); poll \`GET /api/v1/scans/{id}\` until its status is FINISHED; then \`GET /api/v1/scans/{id}/export?format=json\` (or csv, stix, sarif). \`GET /api/v1/scans/{id}/modules\` says which sources were not fully checked.\n\nEvery route checks the role (a refused request answers 403 and names the permission; /api/docs shows it on each route), and each client has a limit per minute for each group of routes (30 for scans, for example). The full guide, with examples and limits, is **docs/guide/api.md** in the full documentation.`,
      },
    ],
  },
  {
    title: 'How it runs',
    desc: 'The services in the stack and what System Health shows.',
    icon: Layers,
    sections: [
      {
        title: 'The services',
        content: `**sf-frontend-ui**: this interface.\n\n**sf-api**: the REST API.\n\n**sf-celery-worker-active**: runs the scans and holds the external tools, including those that need raw network access. **sf-celery-worker**: reports, exports and other background work.\n\n**sf-agents**: writes the AI reports, indexes finished scans for search, and clears what deleted scans left behind.\n\n**sf-dns**: the DNS server of the scan workers.\n\n**sf-tor**: Tor, for .onion sites.\n\n**sf-postgres**: the database. **sf-redis**: the task queue. **sf-qdrant**: the search index of scan findings.`,
      },
      {
        title: 'The images',
        content: `The stack runs three SpiderFoot images, each built and scanned for every release:\n\n**spiderfoot-base**: SpiderFoot itself on Debian 13 (Python 3.12, slim). sf-api, sf-celery-worker, sf-agents, sf-dns and sf-tor all run it, each with its own command, so it is downloaded and stored once.\n\n**spiderfoot-active-scanner**: the same code plus the external tools (nmap, nuclei, httpx, sqlmap and the rest), for sf-celery-worker-active. It leaves out the AI search libraries, which only sf-api and sf-agents use.\n\n**spiderfoot-frontend**: this interface, served by nginx on Alpine.\n\nThe database, task queue and search index use the official PostgreSQL, Redis and Qdrant images. Packages nothing uses are left out of every image, which keeps them smaller and gives fewer vulnerabilities to patch. The full list is in the repository's docs/development/building.md.`,
      },
      {
        title: 'DNS in scans',
        content: `Every lookup a scan makes, by modules and external tools alike, goes through **sf-dns**. It asks the DNS server set in **Settings > Network** over DNS over TLS (or DNS over HTTPS for an https:// address), and asks your network's own DNS for local names and private reverse lookups.\n\n**Default server**: 94.140.14.140#unfiltered.adguard-dns.com (AdGuard's unfiltered resolver). Do not use a filtering resolver such as 9.9.9.9 or 1.1.1.2, which hides malicious domains from scans. The server you choose sees every public name your scans look up.\n\n**Blocklists**: in a test over DNS over HTTPS from a cloud host on 2026-12-26, SURBL's test names were answered through 9.9.9.10, 8.8.8.8 and NextDNS, and not through 1.1.1.1 or DNS.SB. On 2026-12-29, over DNS over TLS from another network, they were answered through AdGuard's unfiltered resolver. Other blocklists were not tested.`,
      },
      {
        title: 'System Health',
        content: `The Dashboard's **System Health** shows whether the database, cache, scan workers, sf-dns, Tor and the search index answer. A core service that is down stops scans from starting; **degraded** for sf-dns means the encrypted DNS server cannot be reached. A service is tried twice before it shows down, and Tor twice before it shows degraded; the API log says why.`,
      },
    ],
  },
];

/** The name a guide or section has in the address: "The AI report" is the-ai-report. */
const slug = (title: string) => title.toLowerCase().replace(/[^a-z0-9]+/g, '-');

function GuidesPanel() {
  const [params, go] = useAddress();
  const expandedGuide = GUIDES.find((g) => slug(g.title) === params.get('guide'));
  const expandedSection = params.get('section');

  return (
    <div className="space-y-4">
      {/* Guide navigation sidebar + content */}
      <div className="grid gap-4 md:grid-cols-3">
        {/* Left nav — guide list */}
        <div className="md:col-span-1 space-y-2">
          {GUIDES.map((guide) => (
            <button
              key={guide.title}
              onClick={() => {
                go({ guide: expandedGuide === guide ? null : slug(guide.title), section: null });
              }}
              className={`w-full flex items-center gap-3 p-4 rounded-xl border transition-all text-left ${
                expandedGuide === guide
                  ? 'bg-spider-600/10 border-spider-600/40 text-foreground'
                  : 'bg-dark-800/60 border-dark-700 text-dark-300 hover:border-dark-500 hover:text-foreground'
              }`}
            >
              <guide.icon className={`h-5 w-5 flex-shrink-0 ${expandedGuide === guide ? 'text-spider-400' : 'text-dark-500'}`} />
              <div className="flex-1 min-w-0">
                <p className="text-sm font-medium">{guide.title}</p>
                <p className="text-xs text-dark-500 truncate">{guide.desc}</p>
              </div>
              <ChevronRight className={`h-4 w-4 flex-shrink-0 transition-transform ${expandedGuide === guide ? 'rotate-90 text-spider-400' : 'text-dark-600'}`} />
            </button>
          ))}
        </div>

        {/* Right content — sections */}
        <div className="md:col-span-2">
          {expandedGuide ? (
            <div className="space-y-3">
              {expandedGuide.sections.map((section) => (
                <div key={section.title} className="bg-dark-800/60 border border-dark-700 rounded-xl overflow-hidden">
                  <button
                    onClick={() => go({ section: expandedSection === slug(section.title) ? null : slug(section.title) }, { replace: true })}
                    className="w-full flex items-center justify-between p-4 text-left hover:bg-dark-700/30 transition-colors"
                  >
                    <span className="text-sm font-medium text-foreground">{section.title}</span>
                    <ChevronDown className={`h-4 w-4 text-dark-400 transition-transform ${expandedSection === slug(section.title) ? 'rotate-180' : ''}`} />
                  </button>
                  {expandedSection === slug(section.title) && (
                    <div className="px-4 pb-4 animate-fade-in">
                      <div className="prose prose-sm prose-invert max-w-none">
                        {section.content.split('\n\n').map((para, i) => (
                          <p key={i} className="text-sm text-dark-300 leading-relaxed mb-3 last:mb-0">
                            {para.split(/(\*\*[^*]+\*\*|`[^`]+`)/).map((segment, j) => {
                              if (segment.startsWith('**') && segment.endsWith('**')) {
                                return <strong key={j} className="text-foreground font-semibold">{segment.slice(2, -2)}</strong>;
                              }
                              if (segment.startsWith('`') && segment.endsWith('`')) {
                                return <code key={j} className="px-1.5 py-0.5 bg-dark-700 text-spider-400 rounded text-xs font-mono">{segment.slice(1, -1)}</code>;
                              }
                              return <span key={j}>{segment}</span>;
                            })}
                          </p>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <div className="flex items-center justify-center h-64 text-dark-500">
              <div className="text-center">
                <BookOpen className="h-12 w-12 mx-auto mb-3 text-dark-600" />
                <p className="text-sm">Select a guide from the left to read its sections</p>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

