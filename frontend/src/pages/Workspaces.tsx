import { useQuery } from '@tanstack/react-query';
import { workspaceApi, scanApi, formatEpoch, type Workspace, type WorkspaceTarget, type Scan, type ScanCorrelation } from '../lib/api';
import { useTabAddress } from '../hooks/useAddress';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { useWorkspaceMutations } from '../hooks/useWorkspaceMutations';
import WorkspaceReportCard from '../components/workspace/WorkspaceReportCard';
import WorkspaceIaCTab from '../components/workspace/WorkspaceIaCTab';
import WorkspaceLaunchDialog from '../components/workspace/WorkspaceLaunchDialog';
import { workspaceScans } from '../lib/workspaceScans';
import { Loader2, RefreshCw, Briefcase, Plus, Trash2, Target, Copy, FolderOpen, Clock, Edit2, Radar, Link2, Unlink, Brain, MapPin, BarChart3, Shield, GitBranch } from 'lucide-react';
import { useState } from 'react';
import { StatusBadge, Toast, Tabs, ConfirmDialog, ModalShell, InfoNote, type ToastType } from '../components/ui';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';

const WORKSPACE_TABS = ['overview', 'targets', 'scans', 'correlations', 'geomap', 'iac', 'report'] as const;
type WorkspaceTab = typeof WORKSPACE_TABS[number];

/* Map user-friendly labels to SpiderFoot internal type names */
const TARGET_TYPES = [
  { label: 'Auto-detect', value: '' },
  { label: 'Domain', value: 'INTERNET_NAME' },
  { label: 'IP Address', value: 'IP_ADDRESS' },
  { label: 'IPv6 Address', value: 'IPV6_ADDRESS' },
  { label: 'Subnet', value: 'NETBLOCK_OWNER' },
  { label: 'Email', value: 'EMAILADDR' },
  { label: 'Phone', value: 'PHONE_NUMBER' },
  { label: 'Username', value: 'USERNAME' },
  { label: 'Human Name', value: 'HUMAN_NAME' },
  { label: 'Bitcoin Address', value: 'BITCOIN_ADDRESS' },
  { label: 'Ethereum Address', value: 'ETHEREUM_ADDRESS' },
  { label: 'ASN', value: 'BGP_AS_OWNER' },
];

function detectTargetType(target: string): string {
  const t = target.trim();
  if (!t) return '';
  if (/^(1|3|bc1)[a-zA-HJ-NP-Z0-9]{25,62}$/.test(t)) return 'BITCOIN_ADDRESS';
  if (/^0x[0-9a-fA-F]{40}$/.test(t)) return 'ETHEREUM_ADDRESS';
  if (/^(\d{1,3}\.){3}\d{1,3}(\/\d+)?$/.test(t)) {
    return t.includes('/') ? 'NETBLOCK_OWNER' : 'IP_ADDRESS';
  }
  if (/^[a-f0-9:]+$/i.test(t) && t.includes(':')) return 'IPV6_ADDRESS';
  if (/^[a-f0-9:]+\/\d{1,3}$/i.test(t) && t.includes(':')) return 'NETBLOCKV6_OWNER';
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(t)) return 'EMAILADDR';
  if (/^(\+?\d[\d\s-]{6,})$/.test(t)) return 'PHONE_NUMBER';
  if (/^AS\d+$/i.test(t)) return 'BGP_AS_OWNER';
  if (/^[a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(t)) return 'INTERNET_NAME';
  if (/^"[^"]+"$/.test(t) || /^@?[a-zA-Z0-9_]{1,30}$/.test(t)) return 'USERNAME';
  if (/\s/.test(t)) return 'HUMAN_NAME';
  return 'INTERNET_NAME';
}

export default function WorkspacesPage() {
  useDocumentTitle('Workspaces');
  const [showCreate, setShowCreate] = useState(false);
  const [showEdit, setShowEdit] = useState(false);
  const [showImportScans, setShowImportScans] = useState(false);
  const [showLaunch, setShowLaunch] = useState(false);
  /* The open workspace and tab are in the address: /workspaces/<id>?tab=scans. The tab stays when another is opened. */
  const { workspaceId } = useParams<{ workspaceId: string }>();
  const selectedWorkspace = workspaceId ?? null;
  const navigate = useNavigate();
  const { search } = useLocation();
  const setSelectedWorkspace = (id: string | null) => {
    if (id !== selectedWorkspace) navigate(id ? { pathname: `/workspaces/${encodeURIComponent(id)}`, search } : '/workspaces', { replace: !id });
  };
  const [createForm, setCreateForm] = useState({ name: '', description: '' });
  const [editForm, setEditForm] = useState({ name: '', description: '' });
  const [targetForm, setTargetForm] = useState({ target: '', target_type: '' });
  const [toast, setToast] = useState<{ type: ToastType; message: string } | null>(null);
  const [confirm, setConfirm] = useState<{
    title: string; message: string; action: () => void; danger?: boolean; confirmLabel?: string;
  } | null>(null);
  const [activeTab, setActiveTab] = useTabAddress(WORKSPACE_TABS);

  const workspaceTabs = [
    { key: 'overview' as const, label: 'Overview', icon: BarChart3 },
    { key: 'targets' as const, label: 'Targets', icon: Target },
    { key: 'scans' as const, label: 'Scans', icon: Radar },
    { key: 'correlations' as const, label: 'Correlations', icon: Shield },
    { key: 'geomap' as const, label: 'GeoMap', icon: MapPin },
    { key: 'iac' as const, label: 'IaC Map', icon: GitBranch },
    { key: 'report' as const, label: 'AI Report', icon: Brain },
  ];

  const { data: workspacesData, isLoading } = useQuery({
    queryKey: ['workspaces'],
    queryFn: ({ signal }) => workspaceApi.list(undefined, signal),
  });

  const workspaces: Workspace[] = workspacesData?.items ?? [];

  const { data: workspaceDetail, error: workspaceError } = useQuery({
    queryKey: ['workspace', selectedWorkspace],
    queryFn: ({ signal }) => workspaceApi.get(selectedWorkspace!, signal),
    enabled: !!selectedWorkspace,
    refetchOnMount: 'always',   // scans are deleted and finish on other pages
  });

  const { data: targets } = useQuery({
    queryKey: ['workspace-targets', selectedWorkspace],
    queryFn: ({ signal }) => workspaceApi.targets(selectedWorkspace!, signal),
    enabled: !!selectedWorkspace,
  });

  const { data: summary } = useQuery({
    queryKey: ['workspace-summary', selectedWorkspace],
    queryFn: ({ signal }) => workspaceApi.summary(selectedWorkspace!, signal),
    enabled: !!selectedWorkspace,
    refetchOnMount: 'always',
  });

  /* Fetch scans list to show workspace-associated scans */
  const { data: scansData } = useQuery({
    queryKey: ['workspace-scans', selectedWorkspace, { page: 1, page_size: 200 }],
    queryFn: ({ signal }) => scanApi.list({ page: 1, page_size: 200 }, signal),
    enabled: !!selectedWorkspace,
    refetchOnMount: 'always',
    // while a scan is under way, keep its status current
    refetchInterval: (q) => (q.state.data?.items ?? []).some((s: Scan) => ['CREATED', 'QUEUED', 'STARTING', 'STARTED', 'RUNNING'].includes((s.status ?? '').toUpperCase())) ? 10_000 : false,
  });
  const allScans: Scan[] = scansData?.items ?? [];

  const showToast = (t: { type: ToastType; message: string }) => setToast(t);

  const {
    createMutation, deleteMutation, cloneMutation,
    updateMutation, addTargetMutation, deleteTargetMutation,
    refreshContents, linkScanMutation, unlinkScanMutation, runCorrelationsMutation,
  } = useWorkspaceMutations(selectedWorkspace, showToast, {
    onCreateSuccess: () => { setShowCreate(false); setCreateForm({ name: '', description: '' }); },
    onDeleteSuccess: (id) => { if (id === selectedWorkspace) setSelectedWorkspace(null); },
    onUpdateSuccess: () => setShowEdit(false),
  });

  const targetList: WorkspaceTarget[] = targets?.items ?? [];
  const linkedScanIds = new Set(
    (workspaceDetail?.scans as Array<{ scan_id: string }> ?? []).map((s) => s.scan_id)
  );
  const displayScans = workspaceScans(allScans, linkedScanIds, targetList);

  return (
    <div>
      <div className="flex items-center justify-between mb-6">
        <h1 className="text-2xl font-bold text-foreground">Workspaces</h1>
        <button className="btn-primary flex items-center gap-2" onClick={() => setShowCreate(true)}>
          <Plus className="h-4 w-4" /> New Workspace
        </button>
      </div>

      <InfoNote className="mb-6" title="What a workspace is for">
        <p>A workspace groups the targets and scans of one investigation (a client, a person, your own network) so they can
          be compared, searched and reported on together. Add targets and press Launch Scan, or link scans you have
          already run.</p>
      </InfoNote>

      {/* Create Dialog */}
      {showCreate && (
        <ModalShell title="Create Workspace" onClose={() => setShowCreate(false)}>
          <div className="space-y-4">
            <div>
              <label className="block text-sm text-dark-300 mb-1">Workspace Name</label>
              <input className="input-field w-full" value={createForm.name} onChange={(e) => setCreateForm({ ...createForm, name: e.target.value })} placeholder="e.g. Project Alpha" />
            </div>
            <div>
              <label className="block text-sm text-dark-300 mb-1">Description</label>
              <textarea className="input-field w-full h-20" value={createForm.description} onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })} placeholder="Describe this workspace..." />
            </div>
            <div className="flex justify-end gap-3 pt-2">
              <button className="btn-secondary" onClick={() => setShowCreate(false)}>Cancel</button>
              <button className="btn-primary" disabled={!createForm.name || createMutation.isPending} onClick={() => createMutation.mutate(createForm)}>
                {createMutation.isPending ? 'Creating...' : 'Create'}
              </button>
            </div>
          </div>
        </ModalShell>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Workspace List */}
        <div className="lg:col-span-1 space-y-3">
          {isLoading && <p className="text-dark-400">Loading workspaces...</p>}
          {workspaces.map((w) => (
            <div
              key={w.workspace_id}
              className={`card cursor-pointer transition-colors border ${
                selectedWorkspace === w.workspace_id
                  ? 'border-spider-600 bg-dark-800/80'
                  : 'border-transparent hover:border-dark-600'
              }`}
              onClick={() => setSelectedWorkspace(w.workspace_id)}
            >
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-spider-600/20 rounded-lg">
                    <Briefcase className="h-5 w-5 text-spider-400" />
                  </div>
                  <div>
                    <h3 className="font-semibold text-foreground">{w.name}</h3>
                    <p className="text-xs text-dark-400">{w.description || 'No description'}</p>
                  </div>
                </div>
                <div className="flex items-center gap-1">
                  <button
                    className="text-dark-400 hover:text-dark-200 p-1"
                    title="Edit"
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelectedWorkspace(w.workspace_id);
                      setEditForm({ name: w.name, description: w.description || '' });
                      setShowEdit(true);
                    }}
                  >
                    <Edit2 className="h-4 w-4" />
                  </button>
                  <button
                    className="text-blue-400 hover:text-blue-300 p-1"
                    title="Clone"
                    onClick={(e) => { e.stopPropagation(); cloneMutation.mutate(w.workspace_id); }}
                  >
                    <Copy className="h-4 w-4" />
                  </button>
                  <button
                    className="text-red-400 hover:text-red-300 p-1"
                    title="Delete"
                    onClick={(e) => { e.stopPropagation(); setConfirm({ title: 'Delete Workspace', message: `Permanently delete "${w.name}"? This cannot be undone.`, action: () => { deleteMutation.mutate(w.workspace_id); setConfirm(null); }, danger: true }); }}
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
              <div className="flex gap-3 mt-2 text-xs text-dark-500">
                <span className="flex items-center gap-1"><Clock className="h-3 w-3" /> {formatEpoch(w.created_time)}</span>
                {w.target_count != null && (
                  <span>{w.target_count} targets</span>
                )}
                {w.scan_count != null && (
                  <span>{w.scan_count} scans</span>
                )}
              </div>
            </div>
          ))}
          {!isLoading && workspaces.length === 0 && (
            <div className="card text-center py-8">
              <FolderOpen className="h-12 w-12 text-dark-600 mx-auto mb-3" />
              <p className="text-dark-400">No workspaces yet. Create one to get started.</p>
            </div>
          )}
        </div>

        {/* Workspace Detail */}
        <div className="lg:col-span-2">
          {selectedWorkspace && (workspaceError as { response?: { status?: number } } | null)?.response?.status === 404 ? (
            <div className="card text-center py-8">
              <p className="text-dark-400">This workspace does not exist. It may have been deleted.</p>
            </div>
          ) : selectedWorkspace ? (
            <div className="space-y-6">
              {/* Workspace Header + Actions */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h2 className="text-xl font-bold text-foreground">
                    {workspaces.find((w) => w.workspace_id === selectedWorkspace)?.name || 'Workspace'}
                  </h2>
                  <p className="text-sm text-dark-400 mt-0.5">
                    {workspaces.find((w) => w.workspace_id === selectedWorkspace)?.description || 'No description'}
                  </p>
                </div>
                <div className="flex gap-2 flex-wrap">
                  <button className="btn-secondary text-sm" onClick={() => {
                    const w = workspaces.find((ws) => ws.workspace_id === selectedWorkspace);
                    if (w) { setEditForm({ name: w.name, description: w.description || '' }); setShowEdit(true); }
                  }}>
                    <Edit2 className="h-3.5 w-3.5" /> Edit
                  </button>
                  <button
                    className="btn-primary text-sm flex items-center gap-2"
                    onClick={() => setShowLaunch(true)}
                    disabled={targetList.length === 0}
                    title={targetList.length === 0 ? 'Add a target first' : 'Start a scan for each target'}
                  >
                    <Radar className="h-3.5 w-3.5" /> Launch Scan
                  </button>
                </div>
              </div>

              {/* Summary Stats - always visible */}
              {summary && (() => {
                const stats = summary?.summary?.statistics ?? summary;
                return (
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                  <div className="card">
                    <p className="text-sm text-dark-400">Targets</p>
                    <p className="text-2xl font-bold text-foreground">{stats.target_count ?? targetList.length}</p>
                  </div>
                  <div className="card">
                    <p className="text-sm text-dark-400">Scans</p>
                    <p className="text-2xl font-bold text-foreground">{stats.scan_count ?? 0}</p>
                  </div>
                  <div className="card">
                    <p className="text-sm text-dark-400">Events</p>
                    <p className="text-2xl font-bold text-foreground">{stats.total_events ?? 0}</p>
                  </div>
                  <div className="card">
                    <p className="text-sm text-dark-400">Correlations</p>
                    <p className="text-2xl font-bold text-foreground">{stats.correlation_count ?? 0}</p>
                  </div>
                </div>
                );
              })()}

              {/* Tab Bar */}
              <Tabs<WorkspaceTab>
                tabs={workspaceTabs}
                active={activeTab}
                // re-read on every switch: scans are deleted and finish elsewhere while this page stays open
                onChange={(t) => { setActiveTab(t); refreshContents(); }}
              />

              {/* Tab Content */}
              {activeTab === 'overview' && (
                <div className="space-y-6 animate-fade-in">
                  {/* Workspace Info */}
                  {workspaceDetail && (
                    <div className="card">
                      <h2 className="text-lg font-semibold text-foreground mb-3">Workspace Details</h2>
                      <div className="grid grid-cols-2 gap-4 text-sm">
                        <div>
                          <p className="text-dark-400">ID</p>
                          <p className="text-foreground font-mono text-xs">{workspaceDetail.workspace_id}</p>
                        </div>
                        <div>
                          <p className="text-dark-400">Created</p>
                          <p className="text-foreground">{formatEpoch(workspaceDetail.created_time)}</p>
                        </div>
                        {workspaceDetail.modified_time && (
                          <div>
                            <p className="text-dark-400">Last Modified</p>
                            <p className="text-foreground">{formatEpoch(workspaceDetail.modified_time)}</p>
                          </div>
                        )}
                        <div>
                          <p className="text-dark-400">Targets</p>
                          <p className="text-foreground">{targetList.length}</p>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Quick target overview */}
                  {targetList.length > 0 && (
                    <div className="card">
                      <div className="flex items-center justify-between mb-3">
                        <h3 className="text-sm font-semibold text-foreground">Targets ({targetList.length})</h3>
                        <button className="text-spider-400 hover:text-spider-300 text-xs" onClick={() => setActiveTab('targets')}>Manage &rarr;</button>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        {targetList.slice(0, 10).map((t) => (
                          <span key={t.target_id} className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-dark-700/50 rounded-lg text-xs text-dark-300 font-mono">
                            <Target className="h-3 w-3 text-spider-400" />
                            {t.value}
                          </span>
                        ))}
                        {targetList.length > 10 && <span className="text-xs text-dark-500 py-1">+{targetList.length - 10} more</span>}
                      </div>
                    </div>
                  )}

                  {/* Quick linked scans overview */}
                  {(() => {
                    if (displayScans.length === 0) return null;
                    return (
                      <div className="card">
                        <div className="flex items-center justify-between mb-3">
                          <h3 className="text-sm font-semibold text-foreground">Recent Scans ({displayScans.length})</h3>
                          <button className="text-spider-400 hover:text-spider-300 text-xs" onClick={() => setActiveTab('scans')}>View all &rarr;</button>
                        </div>
                        <div className="space-y-2">
                          {displayScans.slice(0, 5).map((s) => (
                            <Link key={s.scan_id} to={`/scans/${s.scan_id}`} className="flex items-center justify-between p-2.5 bg-dark-700/50 rounded-lg hover:bg-dark-700 transition-colors">
                              <div className="flex items-center gap-2 min-w-0">
                                <Radar className="h-3.5 w-3.5 text-spider-400 flex-shrink-0" />
                                <span className="text-sm text-foreground truncate">{s.name || 'Untitled'}</span>
                              </div>
                              <StatusBadge status={s.status ?? ''} />
                            </Link>
                          ))}
                        </div>
                      </div>
                    );
                  })()}
                </div>
              )}

              {activeTab === 'targets' && (
                <div className="card animate-fade-in">
                  <h2 className="text-lg font-semibold text-foreground mb-4">Targets</h2>

                  {/* Add Target */}
                  <div className="flex flex-col sm:flex-row gap-3 mb-4">
                    <input
                      className="input-field flex-1 min-w-0"
                      value={targetForm.target}
                      onChange={(e) => setTargetForm({ ...targetForm, target: e.target.value })}
                      placeholder="e.g. example.com, 192.168.1.0/24"
                    />
                    <select
                      className="input-field sm:w-48"
                      value={targetForm.target_type}
                      onChange={(e) => setTargetForm({ ...targetForm, target_type: e.target.value })}
                    >
                      {TARGET_TYPES.map((t) => (
                        <option key={t.value} value={t.value}>{t.label}</option>
                      ))}
                    </select>
                    <button
                      className="btn-primary flex items-center gap-2"
                      disabled={!targetForm.target || addTargetMutation.isPending}
                      onClick={() => {
                        const resolvedType = targetForm.target_type || detectTargetType(targetForm.target);
                        if (!resolvedType) {
                          setToast({ type: 'error', message: 'Cannot detect target type. Please select one.' });
                          return;
                        }
                        addTargetMutation.mutate(
                          { target: targetForm.target.trim(), target_type: resolvedType },
                          { onSuccess: () => setTargetForm({ target: '', target_type: '' }) },
                        );
                      }}
                    >
                      <Plus className="h-4 w-4" /> Add
                    </button>
                  </div>

                  {/* Target list */}
                  {targetList.length > 0 ? (
                    <div className="space-y-2">
                      {targetList.map((t) => (
                        <div key={t.target_id} className="flex items-center justify-between p-3 bg-dark-700/50 rounded-lg">
                          <div className="flex items-center gap-3">
                            <Target className="h-4 w-4 text-spider-400" />
                            <span className="text-foreground text-sm font-mono">{t.value}</span>
                            <span className="badge badge-info text-xs">{t.type}</span>
                          </div>
                          <button
                            className="text-red-400 hover:text-red-300"
                            title={`Remove ${t.value}`}
                            aria-label={`Remove target ${t.value}`}
                            onClick={() => {
                              const scans = (workspaceDetail?.scans as Array<{ target_id?: string }> ?? []).filter((s) => s.target_id === t.target_id).length;
                              setConfirm({
                                title: 'Remove Target',
                                message: `Remove "${t.value}" from this workspace?${scans ? ` Its ${scans} linked scan(s) are unlinked too. The scans themselves are not deleted.` : ''}`,
                                confirmLabel: 'Remove',
                                action: () => { deleteTargetMutation.mutate(t.target_id); setConfirm(null); },
                              });
                            }}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-dark-400 text-sm">No targets in this workspace.</p>
                  )}
                </div>
              )}

              {activeTab === 'scans' && (
                <div className="card animate-fade-in">
                  <div className="flex items-center justify-between mb-4">
                    <h2 className="text-lg font-semibold text-foreground">Linked Scans</h2>
                    <button
                      className="btn-secondary text-sm flex items-center gap-2"
                      onClick={() => setShowImportScans(true)}
                    >
                      <Link2 className="h-3.5 w-3.5" /> Link Scan
                    </button>
                  </div>

                  {(() => {
                    if (displayScans.length === 0) {
                      return (
                        <p className="text-dark-400 text-sm">
                          No scans linked. Use "Link Scan" to associate existing scans for cross-scan correlation.
                        </p>
                      );
                    }

                    return (
                      <div className="space-y-2 max-h-[500px] overflow-y-auto">
                        {displayScans.map((s) => (
                          <div
                            key={s.scan_id}
                            className="flex items-center justify-between p-3 bg-dark-700/50 rounded-lg hover:bg-dark-700 transition-colors"
                          >
                            <Link
                              to={`/scans/${s.scan_id}`}
                              className="flex items-center gap-3 min-w-0 flex-1"
                            >
                              <Radar className="h-4 w-4 text-spider-400 flex-shrink-0" />
                              <div className="min-w-0">
                                <p className="text-sm text-foreground truncate">{s.name || 'Untitled'}</p>
                                <p className="text-xs text-dark-500 font-mono">{s.target}</p>
                              </div>
                            </Link>
                            <div className="flex items-center gap-3">
                              <StatusBadge status={s.status ?? ''} />
                              <span className="text-xs text-dark-500 whitespace-nowrap">{formatEpoch(s.started ?? 0)}</span>
                              {linkedScanIds.has(s.scan_id) ? (
                                <button
                                  className="text-red-400 hover:text-red-300 p-1"
                                  title="Unlink scan from workspace"
                                  onClick={(e) => {
                                    e.preventDefault();
                                    unlinkScanMutation.mutate(s.scan_id);
                                  }}
                                >
                                  <Unlink className="h-3.5 w-3.5" />
                                </button>
                              ) : (
                                <button
                                  className="text-spider-400 hover:text-spider-300 p-1"
                                  title="Link scan to workspace"
                                  onClick={(e) => {
                                    e.preventDefault();
                                    linkScanMutation.mutate(s.scan_id);
                                  }}
                                >
                                  <Link2 className="h-3.5 w-3.5" />
                                </button>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    );
                  })()}
                </div>
              )}

              {activeTab === 'correlations' && (
                <div className="card animate-fade-in">
                  <h2 className="text-lg font-semibold text-foreground mb-4 flex items-center gap-2">
                    <Shield className="h-5 w-5 text-spider-400" /> Cross-Scan Correlations
                  </h2>
                  <div className="flex items-start justify-between gap-4 mb-4">
                    <p className="text-sm text-dark-400">
                      Findings that compare the linked scans with each other (a value found in more than one scan, or
                      one that stands out across them), followed by each scan&apos;s own correlations. The cross-scan
                      findings are recalculated whenever a scan is linked, unlinked or deleted; you can also run them now.
                    </p>
                    <button
                      className="btn-secondary flex-shrink-0"
                      onClick={() => runCorrelationsMutation.mutate()}
                      disabled={runCorrelationsMutation.isPending || !selectedWorkspace}
                    >
                      {runCorrelationsMutation.isPending ? (
                        <><Loader2 className="h-4 w-4 animate-spin" /> Running...</>
                      ) : (
                        <><RefreshCw className="h-4 w-4" /> Run Correlations</>
                      )}
                    </button>
                  </div>
                  {(() => {
                    const stats = summary?.summary?.statistics ?? summary;
                    const correlationCount = stats?.correlation_count ?? 0;
                    const correlations = summary?.summary?.correlations ?? [];
                    if (correlationCount === 0 && correlations.length === 0) {
                      return (
                        <div className="text-center py-12">
                          <Shield className="h-12 w-12 text-dark-600 mx-auto mb-3" />
                          <p className="text-dark-400">No correlations found yet.</p>
                          <p className="text-dark-500 text-sm mt-1">Link at least two scans, then run correlations to compare them.</p>
                        </div>
                      );
                    }
                    const riskColor: Record<string, string> = {
                      CRITICAL: 'corr-text-critical',
                      HIGH: 'corr-text-high',
                      MEDIUM: 'corr-text-medium',
                      LOW: 'corr-text-low',
                      INFO: 'corr-text-info',
                    };
                    const riskBg: Record<string, string> = {
                      CRITICAL: 'corr-card-high',
                      HIGH: 'corr-card-high',
                      MEDIUM: 'corr-card-medium',
                      LOW: 'corr-card-low',
                      INFO: 'corr-card-info',
                    };
                    return (
                      <div className="space-y-4">
                        {/* Severity cards */}
                        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                          <div className="p-3 bg-dark-700/50 rounded-lg text-center">
                            <p className="text-xl font-bold text-foreground">{correlationCount || correlations.length}</p>
                            <p className="text-xs text-dark-400">Total</p>
                          </div>
                          <div className="p-3 corr-card-high rounded-lg text-center">
                            <p className="text-xl font-bold corr-text-critical">{stats?.critical_count ?? 0}</p>
                            <p className="text-xs text-dark-400">Critical</p>
                          </div>
                          <div className="p-3 corr-card-high rounded-lg text-center">
                            <p className="text-xl font-bold corr-text-high">{stats?.high_count ?? 0}</p>
                            <p className="text-xs text-dark-400">High</p>
                          </div>
                          <div className="p-3 corr-card-medium rounded-lg text-center">
                            <p className="text-xl font-bold corr-text-medium">{stats?.medium_count ?? 0}</p>
                            <p className="text-xs text-dark-400">Medium</p>
                          </div>
                          <div className="p-3 corr-card-low rounded-lg text-center">
                            <p className="text-xl font-bold corr-text-low">{(stats?.low_count ?? 0) + (stats?.info_count ?? 0)}</p>
                            <p className="text-xs text-dark-400">Low/Info</p>
                          </div>
                        </div>

                        {/* Correlation list */}
                        {correlations.length > 0 && (
                          <div className="space-y-2 max-h-[500px] overflow-y-auto">
                            {correlations.map((c: ScanCorrelation, i: number) => (
                              <Link
                                key={c.id || i}
                                to={`/scans/${c.scan_id}`}
                                className={`flex items-center justify-between p-3 ${riskBg[c.rule_risk] || 'bg-dark-700/50'} rounded-lg hover:brightness-110 transition-all`}
                              >
                                <div className="flex items-center gap-3 min-w-0">
                                  <Shield className={`h-4 w-4 flex-shrink-0 ${riskColor[c.rule_risk] || 'text-dark-400'}`} />
                                  <div className="min-w-0">
                                    <p className="text-sm text-foreground truncate">{c.title || c.rule_name}</p>
                                    <p className="text-xs text-dark-500">{c.rule_id} &middot; {c.event_count ?? 0} events{c.scan_ids && c.scan_ids.length > 0 ? ` · across ${c.scan_ids.length} scan(s)` : ''}</p>
                                  </div>
                                </div>
                                <span className={`text-xs font-medium ${riskColor[c.rule_risk] || 'text-dark-400'} flex-shrink-0 ml-2`}>
                                  {c.rule_risk}
                                </span>
                              </Link>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })()}
                </div>
              )}

              {activeTab === 'geomap' && (
                <div className="card animate-fade-in">
                  <h2 className="text-lg font-semibold text-foreground mb-4 flex items-center gap-2">
                    <MapPin className="h-5 w-5 text-spider-400" /> Geographic Distribution
                  </h2>
                  <p className="text-sm text-dark-400 mb-4">
                    Aggregate geographic data from all linked scans.
                  </p>
                  {(() => {
                    const stats = summary?.summary?.statistics ?? summary;
                    const geoCount = stats?.geo_count ?? stats?.country_count ?? 0;
                    if (geoCount === 0) {
                      return (
                        <div className="text-center py-12">
                          <MapPin className="h-12 w-12 text-dark-600 mx-auto mb-3" />
                          <p className="text-dark-400">No geographic data available yet.</p>
                          <p className="text-dark-500 text-sm mt-1">Run scans to discover geographic intelligence about your targets.</p>
                        </div>
                      );
                    }
                    return (
                      <div className="space-y-3">
                        <div className="p-4 bg-dark-700/50 rounded-lg">
                          <p className="text-lg font-bold text-foreground">{geoCount} locations</p>
                          <p className="text-xs text-dark-400">discovered across workspace scans</p>
                        </div>
                        <p className="text-xs text-dark-500">
                          Open individual scans to view the interactive GeoMap.
                        </p>
                      </div>
                    );
                  })()}
                </div>
              )}

              {activeTab === 'iac' && selectedWorkspace && (
                <WorkspaceIaCTab
                  key={selectedWorkspace}
                  workspaceId={selectedWorkspace}
                  workspace={workspaces.find((w) => w.workspace_id === selectedWorkspace)}
                  targets={targetList}
                  scans={displayScans}
                />
              )}

              {activeTab === 'report' && selectedWorkspace && (
                <div className="animate-fade-in">
                  <WorkspaceReportCard key={selectedWorkspace} workspaceId={selectedWorkspace} workspace={workspaces.find((w) => w.workspace_id === selectedWorkspace)} summary={summary} scanIds={(workspaceDetail?.scans as Array<{ scan_id: string }> ?? []).map((s) => s.scan_id)} />
                </div>
              )}
            </div>
          ) : (
            <div className="card text-center py-16">
              <Briefcase className="h-16 w-16 text-dark-600 mx-auto mb-4" />
              <p className="text-dark-400 text-lg">Select a workspace to view details</p>
              <p className="text-dark-500 text-sm mt-1">Or create a new one to get started</p>
            </div>
          )}
        </div>
      </div>

      {/* Edit Workspace Dialog */}
      {showEdit && selectedWorkspace && (
        <ModalShell title="Edit Workspace" onClose={() => setShowEdit(false)}>
          <div className="space-y-4">
            <div>
              <label className="block text-sm text-dark-300 mb-1">Workspace Name</label>
              <input className="input-field w-full" value={editForm.name} onChange={(e) => setEditForm({ ...editForm, name: e.target.value })} />
            </div>
            <div>
              <label className="block text-sm text-dark-300 mb-1">Description</label>
              <textarea className="input-field w-full h-20" value={editForm.description} onChange={(e) => setEditForm({ ...editForm, description: e.target.value })} />
            </div>
            <div className="flex justify-end gap-3 pt-2">
              <button className="btn-secondary" onClick={() => setShowEdit(false)}>Cancel</button>
              <button className="btn-primary" disabled={!editForm.name || updateMutation.isPending} onClick={() => updateMutation.mutate({ id: selectedWorkspace, data: editForm })}>
                {updateMutation.isPending ? 'Saving...' : 'Save Changes'}
              </button>
            </div>
          </div>
        </ModalShell>
      )}

      {/* Link Existing Scan / Launch Workspace Scan Dialog */}
      {showImportScans && selectedWorkspace && (
        <ModalShell title="Link Scans to Workspace" onClose={() => setShowImportScans(false)}>
          <p className="text-sm text-dark-400 mb-4">
            Select existing scans to link for cross-scan correlation analysis.
          </p>

          {/* Available scans to link */}
          <div className="space-y-2 max-h-[350px] overflow-y-auto mb-4">
            {allScans.length > 0 ? (
              (() => {
                const linkedIds = new Set(
                  (workspaceDetail?.scans as Array<{ scan_id: string }> ?? []).map((s) => s.scan_id)
                );
                const unlinkable = allScans.filter((s) => !linkedIds.has(s.scan_id));
                if (unlinkable.length === 0) {
                  return <p className="text-dark-400 text-sm py-4 text-center">All scans are already linked.</p>;
                }
                return unlinkable.map((s) => (
                  <div key={s.scan_id} className="flex items-center justify-between p-3 bg-dark-700/50 rounded-lg">
                    <div className="flex items-center gap-3 min-w-0 flex-1">
                      <Radar className="h-4 w-4 text-spider-400 flex-shrink-0" />
                      <div className="min-w-0">
                        <p className="text-sm text-foreground truncate">{s.name || 'Untitled'}</p>
                        <p className="text-xs text-dark-500 font-mono">{s.target}</p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <StatusBadge status={s.status ?? ''} />
                      <button
                        className="btn-secondary text-xs px-2 py-1 flex items-center gap-1"
                        onClick={() => linkScanMutation.mutate(s.scan_id)}
                        disabled={linkScanMutation.isPending}
                      >
                        <Link2 className="h-3 w-3" /> Link
                      </button>
                    </div>
                  </div>
                ));
              })()
            ) : (
              <p className="text-dark-400 text-sm py-4 text-center">No scans available. Run a scan first.</p>
            )}
          </div>

          <div className="flex justify-end">
            <button className="btn-secondary" onClick={() => setShowImportScans(false)}>Done</button>
          </div>
        </ModalShell>
      )}

      {showLaunch && selectedWorkspace && (
        <WorkspaceLaunchDialog
          workspaceId={selectedWorkspace}
          onClose={() => setShowLaunch(false)}
          onStarted={(r) => {
            refreshContents();
            const problems = [...r.failed.map((f) => `${f.value}: ${f.error}`), ...r.started.filter((s) => s.warning).map((s) => `${s.value}: ${s.warning}`)];
            setToast(problems.length
              ? { type: 'error', message: `${r.message}. ${problems.join('; ')}` }
              : { type: 'success', message: r.message });
            setShowLaunch(false);
            setActiveTab('scans');
          }}
        />
      )}

      {/* Confirm Dialog */}
      {confirm && (
        <ConfirmDialog
          open
          title={confirm.title}
          message={confirm.message}
          danger={confirm.danger}
          confirmLabel={confirm.confirmLabel ?? (confirm.danger ? 'Delete' : 'Confirm')}
          onConfirm={confirm.action}
          onCancel={() => setConfirm(null)}
        />
      )}

      {toast && <Toast type={toast.type} message={toast.message} onClose={() => setToast(null)} />}
    </div>
  );
}
