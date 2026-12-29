/**
 * SpiderFoot Frontend API Client
 *
 * Hand-written Axios-based helpers for the backend API.
 * Covers all major router endpoints for scans, config, data, workspaces,
 * reports, auth, schedules, STIX, ASM, monitoring and more.
 *
 * Generated OpenAPI SDK is available at `@/api` (sdk.gen.ts) but
 * this file remains the primary client used by all page components.
 *
 * Regenerate the SDK:  npm run generate:api
 */
import { saveReturnPath } from './returnPath';
import axios from 'axios';

const api = axios.create({
  baseURL: '',
  headers: {
    'Content-Type': 'application/json',
    'X-Requested-With': 'XMLHttpRequest',
  },
  // Matches build-spiderfoot.sh's prod patch (client stays above nginx's
  // 630s so a genuine hang surfaces as a 504, not a silent client abort).
  // Report generation is legitimately slow, not hung.
  timeout: 660_000,
});

// Request interceptor — attach JWT token if available
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('sf_access_token') || localStorage.getItem('sf_api_key');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

/**
 * Retrieve auth headers for non-Axios consumers (e.g. EventSource).
 * Returns an object with Authorization and/or X-API-Key if set.
 */
export function getAuthHeaders(): Record<string, string> {
  const headers: Record<string, string> = {
    'X-Requested-With': 'XMLHttpRequest',
  };
  try {
    const jwt = localStorage.getItem('sf_access_token');
    const apiKey = localStorage.getItem('sf_api_key');
    if (jwt) headers['Authorization'] = `Bearer ${jwt}`;
    else if (apiKey) headers['X-API-Key'] = apiKey;
  } catch { /* localStorage blocked */ }
  return headers;
}

// Response interceptor — handle 401 with token refresh, 429 with retry-after
// Use a shared promise to deduplicate concurrent refresh attempts:
// the first 401 triggers a refresh; subsequent 401s await the same promise.
let refreshPromise: Promise<string> | null = null;

/** Maximum auto-retries for rate-limited (429) responses. */
const MAX_429_RETRIES = 2;

api.interceptors.response.use(
  (r) => r,
  async (error) => {
    const originalRequest = error.config;

    // ── 429 Retry-After handling ──
    if (
      error.response?.status === 429 &&
      (originalRequest._retryCount ?? 0) < MAX_429_RETRIES
    ) {
      originalRequest._retryCount = (originalRequest._retryCount ?? 0) + 1;
      const retryAfter = error.response.headers?.['retry-after'];
      // Respect Retry-After header (seconds), default 2s, cap at 30s
      const delaySec = retryAfter ? Math.min(Number(retryAfter) || 2, 30) : 2;
      await new Promise((r) => setTimeout(r, delaySec * 1000));
      return api(originalRequest);
    }

    // ── 401 Token refresh ──
    if (
      error.response?.status === 401 &&
      !originalRequest._retry &&
      !originalRequest.url?.includes('/auth/login') &&
      !originalRequest.url?.includes('/auth/refresh')
    ) {
      originalRequest._retry = true;
      const refreshToken = localStorage.getItem('sf_refresh_token');
      if (refreshToken) {
        try {
          // If a refresh is already in-flight, wait for it instead of issuing another
          if (!refreshPromise) {
            refreshPromise = api
              .post('/api/v1/auth/refresh', { refresh_token: refreshToken })
              .then((res) => {
                const newToken: string = res.data.access_token;
                try {
                  localStorage.setItem('sf_access_token', newToken);
                  localStorage.setItem('sf_api_key', newToken);
                } catch { /* QuotaExceeded — token is in-memory via closure */ }
                return newToken;
              });
          }
          const newToken = await refreshPromise;
          originalRequest.headers.Authorization = `Bearer ${newToken}`;
          return api(originalRequest);
        } catch (refreshError) {
          // Only a refused refresh ends the session; a restart of the server does not
          const status = (refreshError as { response?: { status?: number } })?.response?.status;
          if (!status || status >= 500) return Promise.reject(error);
          try {
            localStorage.removeItem('sf_access_token');
            localStorage.removeItem('sf_refresh_token');
            localStorage.removeItem('sf_api_key');
          } catch { /* ignore storage errors on clear */ }
          // Redirect to login after refresh failure (avoid redirect loops)
          if (typeof window !== 'undefined' && !window.location.pathname.startsWith('/login')) {
            saveReturnPath(window.location.pathname + window.location.search);
            window.location.href = '/login';
          }
        } finally {
          refreshPromise = null;
        }
      }
    }
    return Promise.reject(error);
  },
);

export default api;

// ── Shared Types ──────────────────────────────────────────────
export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
  has_next: boolean;
  has_previous: boolean;
}

// ── Scan Types & API ──────────────────────────────────────────
export interface Scan {
  scan_id: string;
  name: string;
  target: string;
  status: string;
  created: number;
  started: number;
  ended: number;
  // extended
  state_machine?: object;
  result_count?: number;
  profile?: string;
  engine?: string;
}

export interface ScanCreateRequest {
  name: string;
  target: string;
  modules?: string[];
  type_filter?: string[];
  engine?: string;
  profile?: string;
  /** How the module list was chosen; recorded with the scan and shown in Scan Settings. */
  selection?: string;
  stealth_level?: StealthLevelName;
  /** Optional, for person searches: where the subject is based. Weighs the accounts found; never sent to any service. */
  subject_country?: string;
  subject_region?: string;
  /** Must be true to start a profile that tests the target actively (e.g. web-app-test). */
  authorised_to_test?: boolean;
  /** External (the default) or internal: decides the modules, the DNS server and the scope guard's rules. */
  scope?: 'external' | 'internal';
  /** Optional, web-app-test only: request headers ('Name: value') sent to the target so the logged-in part is tested. A credential: kept in Redis for the scan only. */
  request_headers?: string[];
  /** Optional: scans sharing a label are about one subject; each report also sees the others. */
  subject_label?: string;
}

/** Stealth level names accepted by the scan-creation endpoint. */
export type StealthLevelName = 'none' | 'low' | 'medium' | 'high' | 'maximum';

export interface ScanCreateResponse {
  id: string;
  name: string;
  target: string;
  status: string;
  message: string;
}

export interface EventSummaryDetail {
  key: string;
  description: string;
  last_in: number;
  total: number;
  unique_total: number;
}

export interface ScanEvent {
  generated: number;
  data: string;
  module: string;
  hash: string;
  type: string;
  source_event_hash: string;
  confidence: number;
  visibility: number;
  risk: number;
  false_positive?: boolean;
  source_data?: string;
}

export interface ScanCorrelation {
  id: string;
  title: string;
  rule_id: string;
  rule_risk: string;
  rule_name: string;
  rule_descr: string;
  rule_logic: string;
  event_count: number;
  scan_id?: string;
  /** Set on a workspace's cross-scan findings: every scan the finding spans. */
  scan_ids?: string[];
}

export interface ScanLogEntry {
  generated: number;
  component: string;
  type: string;
  message: string;
  rowid: number;
}

export interface ModuleOutcome {
  module: string;
  name: string;
  /** The service or list the module asks. */
  source: string;
  state: 'ran' | 'partial' | 'stopped';
  /** A code such as quota or key-missing; absent when the source was fully checked. */
  reason?: string;
  reason_title: string;
  reason_meaning: string;
  detail?: string;
  /** ISO time a used-up quota comes back, when the provider said so. */
  resets_at?: string;
}

export const scanApi = {
  list: (params?: { page?: number; page_size?: number; sort_by?: string; sort_order?: string }, signal?: AbortSignal) =>
    api.get<PaginatedResponse<Scan>>('/api/v1/scans', { params, signal }).then((r) => r.data),

  search: (params: {
    /** Text in the name, the target or the scan ID. */
    q?: string;
    target?: string; status?: string; tag?: string;
    started_after?: string; started_before?: string;
    module?: string; sort_by?: string; sort_order?: string;
    limit?: number; offset?: number;
  }, signal?: AbortSignal) =>
    api.get<{ total: number; scans: Scan[]; facets: { status: Record<string, number> } }>(
      '/api/v1/scans/search', { params, signal },
    ).then((r) => r.data),

  get: (id: string, signal?: AbortSignal) => api.get<Scan>(`/api/v1/scans/${id}`, { signal }).then((r) => r.data),

  create: (data: ScanCreateRequest, signal?: AbortSignal) =>
    api.post<ScanCreateResponse>('/api/v1/scans', data, { signal }).then((r) => r.data),

  delete: (id: string, signal?: AbortSignal) => api.delete(`/api/v1/scans/${id}`, { signal }).then((r) => r.data),

  deleteFull: (id: string, signal?: AbortSignal) => api.delete(`/api/v1/scans/${id}/full`, { signal }).then((r) => r.data),

  stop: (id: string, signal?: AbortSignal) =>
    api.post<{ message: string; status: string }>(`/api/v1/scans/${id}/stop`, null, { signal }).then((r) => r.data),

  rerun: (id: string, signal?: AbortSignal) =>
    api.post<{ new_scan_id: string; message: string }>(`/api/v1/scans/${id}/rerun`, null, { signal }).then((r) => r.data),

  clone: (id: string, signal?: AbortSignal) =>
    api.post<{ new_scan_id: string; message: string }>(`/api/v1/scans/${id}/clone`, null, { signal }).then((r) => r.data),

  summary: (id: string, by: 'type' | 'module' | 'entity' = 'type', signal?: AbortSignal) =>
    api.get<{
      summary: Record<string, number>;
      details: EventSummaryDetail[];
      total_types: number;
    }>(`/api/v1/scans/${id}/summary`, { params: { by }, signal }).then((r) => r.data),

  events: (id: string, params?: {
    event_type?: string; filter_fp?: boolean;
    /** Any of these asks for one page of results; `total` then counts every match. */
    limit?: number; offset?: number; q?: string; correlation_id?: string;
  }, signal?: AbortSignal) =>
    api.get<{ events: ScanEvent[]; total: number }>(`/api/v1/scans/${id}/events`, { params, signal }).then((r) => r.data),

  eventsUnique: (id: string, eventType?: string, signal?: AbortSignal) =>
    api.get<{ events: { data: string; type: string; count: number }[]; total: number }>(
      `/api/v1/scans/${id}/events/unique`, { params: { event_type: eventType || 'ALL' }, signal },
    ).then((r) => r.data),

  correlations: (id: string, signal?: AbortSignal) =>
    api.get<{ correlations: ScanCorrelation[]; total: number }>(`/api/v1/scans/${id}/correlations`, { signal }).then((r) => r.data),

  correlationsSummary: (id: string, by: 'risk' | 'rule' = 'risk', signal?: AbortSignal) =>
    api.get(`/api/v1/scans/${id}/correlations/summary`, { params: { by }, signal }).then((r) => r.data),

  runCorrelations: (id: string, signal?: AbortSignal) =>
    api.post(`/api/v1/scans/${id}/correlations/run`, null, { signal }).then((r) => r.data),

  logs: (id: string, params?: { limit?: number; offset?: number }, signal?: AbortSignal) =>
    api.get<{ logs: ScanLogEntry[]; total: number }>(`/api/v1/scans/${id}/logs`, { params, signal }).then((r) => r.data),

  /** How each module of the scan ended, and why a source was not fully checked. */
  modules: (id: string, signal?: AbortSignal) =>
    api.get<{ modules: ModuleOutcome[]; total: number; not_fully_checked: number }>(`/api/v1/scans/${id}/modules`, { signal })
      .then((r) => r.data),

  timeline: (id: string, limit = 200, signal?: AbortSignal) =>
    api.get(`/api/v1/scans/${id}/timeline`, { params: { limit }, signal }).then((r) => r.data),

  options: (id: string, signal?: AbortSignal) =>
    api.get(`/api/v1/scans/${id}/options`, { signal }).then((r) => r.data),

  exportEvents: (id: string, params?: { event_type?: string; filetype?: string }, signal?: AbortSignal) =>
    api.get(`/api/v1/scans/${id}/events/export`, { params, responseType: 'blob' as const, signal }),

  exportLogs: (id: string, signal?: AbortSignal) =>
    api.get(`/api/v1/scans/${id}/logs/export`, { responseType: 'blob' as const, signal }),

  viz: (id: string, gexf = false, signal?: AbortSignal) =>
    api.get(`/api/v1/scans/${id}/viz`, { params: { gexf: gexf ? '1' : '0' }, signal }).then((r) => r.data),

  compare: (scanA: string, scanB: string, signal?: AbortSignal) =>
    api.get('/api/v1/scans/compare', { params: { scan_a: scanA, scan_b: scanB }, signal }).then((r) => r.data),

  setFalsePositive: (id: string, resultIds: string[], fp: boolean, signal?: AbortSignal) =>
    api.post(`/api/v1/scans/${id}/results/falsepositive`, { resultids: resultIds, fp: fp ? '1' : '0' }, { signal }).then((r) => r.data),

  tags: (id: string, signal?: AbortSignal) =>
    api.get<{ scan_id: string; tags: string[] }>(`/api/v1/scans/${id}/tags`, { signal }).then((r) => r.data),

  setTags: (id: string, tags: string[], signal?: AbortSignal) =>
    api.put(`/api/v1/scans/${id}/tags`, tags, { signal }).then((r) => r.data),

  metadata: (id: string, signal?: AbortSignal) =>
    api.get(`/api/v1/scans/${id}/metadata`, { signal }).then((r) => r.data),

  notes: (id: string, signal?: AbortSignal) =>
    api.get<{ notes: string }>(`/api/v1/scans/${id}/notes`, { signal }).then((r) => r.data),

  setNotes: (id: string, notes: string, signal?: AbortSignal) =>
    api.patch(`/api/v1/scans/${id}/notes`, { notes }, { signal }).then((r) => r.data),

  archive: (id: string, signal?: AbortSignal) => api.post(`/api/v1/scans/${id}/archive`, null, { signal }).then((r) => r.data),
  unarchive: (id: string, signal?: AbortSignal) => api.post(`/api/v1/scans/${id}/unarchive`, null, { signal }).then((r) => r.data),

  bulkStop: (ids: string[], signal?: AbortSignal) =>
    api.post('/api/v1/scans/bulk/stop', { scan_ids: ids }, { signal }).then((r) => r.data),
  bulkDelete: (ids: string[], signal?: AbortSignal) =>
    api.post('/api/v1/scans/bulk/delete', { scan_ids: ids }, { signal }).then((r) => r.data),

  profiles: (signal?: AbortSignal) =>
    api.get<{ profiles: ScanProfile[]; total: number }>('/api/v1/scan-profiles', { signal }).then((r) => r.data),
  searchTypes: (signal?: AbortSignal) =>
    api.get<{ search_types: SearchType[]; total: number }>('/api/v1/search-types', { signal }).then((r) => r.data),

  profile: (name: string, signal?: AbortSignal) =>
    api.get<ScanProfile>(`/api/v1/scan-profiles/${name}`, { signal }).then((r) => r.data),
};

export interface WebSearchTestResult {
  ok: boolean;
  message: string;
  results?: number;
  engines?: string[];
  unresponsive?: string[];
}

export interface EmbeddingInUse {
  provider: string | null;
  model: string | null;
  dimensions: number | null;
  /** Host the text is sent to; null when it stays in the container. */
  sends_to: string | null;
  ok: boolean;
  message: string | null;
}

export interface SearchStatus {
  search: EmbeddingInUse;
  /** Null when the AI service did not answer. */
  indexing: EmbeddingInUse | null;
  same_model: boolean | null;
  vector_store: { url: string | null; reachable: boolean; findings: number | null; dimensions: number | null; message: string | null };
}

export const ragApi = {
  /** The embedding model and vector store in use, and whether they work. They are set in the stack file. */
  status: (signal?: AbortSignal) => api.get<SearchStatus>('/api/v1/rag/status', { signal }).then((r) => r.data),
};

export interface TuningStatus {
  available: boolean;
  worker: { cores: number; memory_limit: number; memory_free: number | null; tools_at_once: number; automatic: boolean; at: number } | null;
  tools_running: number;
  lowered: { address: string; ceiling: number }[];
  recent: { at: number; text: string }[];
}

export const tuningApi = {
  /** What the scan worker found about its machine, and how scans slowed down lately. */
  status: (signal?: AbortSignal) => api.get<TuningStatus>('/api/v1/tuning/status', { signal }).then((r) => r.data),
};

export const webSearchApi = {
  /** Test a SearXNG address (the saved one when none is given). The answer is a verdict, never the server's response. */
  test: (url?: string, signal?: AbortSignal) =>
    api.post<WebSearchTestResult>('/api/v1/websearch/test', url ? { url } : {}, { signal }).then((r) => r.data),
};

export type TargetOnlineStatus = 'online' | 'offline' | 'resolves' | 'unresolved' | 'private' | 'not_checked';

export const targetApi = {
  /** A quick hint about a typed domain or IP address. With `contact` false only the name is looked up; with it true the host is
   * also tried on web ports (used only when the scan about to start tests the target actively). Advice only. */
  /** Looked up the way the scan will: this network's DNS for an internal scan, the encrypted DNS server for an external one. */
  online: (target: string, contact: boolean, scope: 'external' | 'internal' = 'external', signal?: AbortSignal) =>
    api.get<{ status: TargetOnlineStatus }>('/api/v1/target/online', { params: { target, contact, scope }, signal }).then((r) => r.data),
};

export type KeyImportAction = 'add' | 'same' | 'overwrite' | 'keep' | 'unknown_module' | 'unknown_option' | 'not_a_key';

export interface KeyImportResult {
  applied: number;
  dry_run: boolean;
  counts: Partial<Record<KeyImportAction, number>>;
  items: { module: string; option: string; action: KeyImportAction }[];
}

export const keyTransferApi = {
  /** The modules' API keys as one passphrase-encrypted file (administrators only). */
  export: (passphrase: string, signal?: AbortSignal) =>
    api.post<{ bundle: Record<string, unknown>; count: number }>('/api/v1/settings/api-keys/export', { passphrase }, { signal }).then((r) => r.data),
  /** Preview (apply false) or apply an exported file. Values are never returned. */
  import: (bundle: Record<string, unknown>, passphrase: string, apply: boolean, overwrite: boolean, signal?: AbortSignal) =>
    api.post<KeyImportResult>('/api/v1/settings/api-keys/import', { bundle, passphrase, apply, overwrite }, { signal }).then((r) => r.data),
};

export interface ScanProfile {
  name: string;
  display_name: string;
  description: string;
  category: string;
  module_count: number;
  modules: string[];
  tags: string[];
  max_threads: number;
  timeout_minutes: number;
  /** Keyed modules the profile can use: they join a scan once their API key is saved. */
  optional_total?: number;
  optional_active?: string[];
  optional_inactive?: string[];
  /** Neighbour expansion (netblocks, subnets) is switched off for this profile. */
  disable_expansion?: boolean;
  /** The profile tests the target actively: the scan starts only when the person confirms they are authorised. */
  requires_authorisation?: boolean;
}

/** The modules an automatic selection leaves out for a target (rule 2), and why. */
export interface ReachLeftOut {
  reach: 'public' | 'internal' | null;
  reason: string;
  modules: string[];
}

/** One search offered on the New Scan page, with the profile it runs and what that profile would run now. */
export interface SearchType {
  key: 'domain' | 'ip' | 'email' | 'phone' | 'name' | 'asn';
  label: string;
  profile: string;
  example: string;
  target_types: string[];
  profile_info: ScanProfile | null;
}

// ── Module / Data API ─────────────────────────────────────────
/** A module's declared type (spiderfoot/module_type.py, docs/modules/classification.md). */
export interface ModuleTypeInfo {
  kind: 'Passive' | 'Active' | 'Invasive' | 'Storage';
  category: string;
  contacts: ('none' | 'target' | 'third_party' | 'dns')[];
  reach: 'public' | 'internal' | 'any';
  invasive: boolean;
  key: { need: 'none' | 'optional' | 'required'; options: string[] };
  speed: 'fast' | 'normal' | 'slow';
  network: 'direct' | 'tor';
  reliability: 'normal' | 'unreliable';
  results: 'general' | 'identifier_check' | 'person_record';
  service: { name: string; website: string; reach_out: 'one' | 'many'; cost: 'free' | 'free_with_key' | 'paid' } | null;
  tool: string | null;
  /** What profiles select on, worked out from the type (module_type.TRAITS). */
  traits?: string[];
}

export interface Module {
  name: string;
  descr?: string;
  description?: string;
  /** Some listings give the category on its own; it is always the type's category. */
  category?: string;
  provides?: string[];
  consumes?: string[];
  opts?: Record<string, unknown>;
  optdescs?: Record<string, string>;
  meta?: Record<string, unknown>;
  enabled?: boolean;
  type?: ModuleTypeInfo | null;
}

export interface KeyTestResult {
  status: 'ok' | 'refused' | 'limited' | 'unreachable' | 'no_key' | 'no_test' | 'error';
  message: string;
}

export const dataApi = {
  modules: (params?: { page?: number; page_size?: number }, signal?: AbortSignal) =>
    api.get<PaginatedResponse<Module>>('/api/v1/data/modules', { params, signal }).then((r) => r.data),

  module: (name: string, signal?: AbortSignal) =>
    api.get<{ module: Module }>(`/api/v1/data/modules/${name}`, { signal }).then((r) => r.data),

  /** Ask the service behind a module whether it accepts the key (saved values, or `options` typed but not saved). */
  testModuleKey: (name: string, options: Record<string, string> = {}) =>
    api.post<KeyTestResult>(`/api/v1/data/modules/${name}/test-key`, { options }).then((r) => r.data),

  moduleOptions: (name: string, signal?: AbortSignal) =>
    api.get(`/api/v1/data/modules/${name}/options`, { signal }).then((r) => r.data),

  moduleCategories: (signal?: AbortSignal) =>
    api.get<{ module_categories: string[] }>('/api/v1/data/module-categories', { signal }).then((r) => r.data),

  moduleTypes: (signal?: AbortSignal) =>
    api.get<{ module_types: string[] }>('/api/v1/data/module-types', { signal }).then((r) => r.data),

  entityTypes: (signal?: AbortSignal) =>
    api.get<{ entity_types: string[] }>('/api/v1/data/entity-types', { signal }).then((r) => r.data),

  /** Which modules can ever actually fire for this target, per its detected
   * type — null `reachable` means the type couldn't be determined, which
   * callers should treat as "don't filter anything", not "nothing fires". */
  reachableModules: (target: string, scope: 'external' | 'internal' = 'external', signal?: AbortSignal) =>
    api.get<{ target_type: string | null; reachable: string[] | null; left_out?: ReachLeftOut | null }>(
      '/api/v1/data/modules/reachable', { params: { target, scope }, signal },
    ).then((r) => r.data),

  riskLevels: (signal?: AbortSignal) =>
    api.get<{ risk_levels: string[] }>('/api/v1/data/risk-levels', { signal }).then((r) => r.data),

  sources: (signal?: AbortSignal) =>
    api.get('/api/v1/data/sources', { signal }).then((r) => r.data),

  modulesStatus: (signal?: AbortSignal) =>
    api.get<{
      total: number; enabled: number; disabled: number;
      modules: { module: string; enabled: boolean }[];
    }>('/api/v1/data/modules/status', { signal }).then((r) => r.data),

  moduleStats: (signal?: AbortSignal) =>
    api.get('/api/v1/data/modules/stats', { signal }).then((r) => r.data),

  moduleDependencies: (signal?: AbortSignal) =>
    api.get('/api/v1/data/modules/dependencies', { signal }).then((r) => r.data),

  enableModule: (name: string, signal?: AbortSignal) =>
    api.post(`/api/v1/data/modules/${name}/enable`, null, { signal }).then((r) => r.data),

  disableModule: (name: string, signal?: AbortSignal) =>
    api.post(`/api/v1/data/modules/${name}/disable`, null, { signal }).then((r) => r.data),

  validateModuleConfig: (name: string, config: Record<string, unknown>, signal?: AbortSignal) =>
    api.post(`/api/v1/data/modules/${name}/validate-config`, config, { signal }).then((r) => r.data),

  globalOptions: (signal?: AbortSignal) =>
    api.get('/api/v1/data/global-options', { signal }).then((r) => r.data),
};

// ── Config API ────────────────────────────────────────────────
export interface AIProviderStatus {
  id: string;
  label: string;
  needs_key: boolean;
  key_set: boolean;
  model: string;
  api_base: string;
  default_model: string;
  default_api_base: string;
}

export interface AIProvidersResponse {
  active: string;
  source: 'gui' | 'environment';
  providers: AIProviderStatus[];
}

export interface AIModelsResponse {
  models: Array<{ id: string; label: string }>;
  /** Set (with an empty list) when the provider could not be asked; the message never contains a key. */
  error: string | null;
}

/** Per-provider LLM settings. API keys are write-only: the server never returns them. */
export const aiProvidersApi = {
  list: (signal?: AbortSignal) =>
    api.get<AIProvidersResponse>('/api/v1/ai/providers', { signal }).then((r) => r.data),

  update: (id: string, body: { api_key?: string; model?: string; api_base?: string }) =>
    api.put<AIProvidersResponse>(`/api/v1/ai/providers/${id}`, body).then((r) => r.data),

  models: (id: string, signal?: AbortSignal) =>
    api.get<AIModelsResponse>(`/api/v1/ai/providers/${id}/models`, { signal }).then((r) => r.data),

  clearKey: (id: string) =>
    api.delete<AIProvidersResponse>(`/api/v1/ai/providers/${id}/key`).then((r) => r.data),

  setActive: (provider: string) =>
    api.put<AIProvidersResponse>('/api/v1/ai/providers/active', { provider }).then((r) => r.data),
};

export const configApi = {
  get: (signal?: AbortSignal) =>
    api.get<{ summary: object; config: Record<string, unknown>; version: string }>('/api/v1/config', { signal }).then((r) => r.data),

  update: (options: Record<string, unknown>, signal?: AbortSignal) =>
    api.patch('/api/v1/config', { options }, { signal }).then((r) => r.data),

  replace: (newConfig: Record<string, unknown>, signal?: AbortSignal) =>
    api.put('/api/v1/config', newConfig, { signal }).then((r) => r.data),

  reload: (signal?: AbortSignal) => api.post('/api/v1/config/reload', null, { signal }).then((r) => r.data),

  /** Every setting back to its factory value; deletes the saved API keys. */
  reset: (signal?: AbortSignal) => api.post('/api/v1/config/reset', null, { signal }).then((r) => r.data),

  validate: (options: Record<string, unknown>, signal?: AbortSignal) =>
    api.post('/api/v1/config/validate', { options }, { signal }).then((r) => r.data),

  validateAll: (signal?: AbortSignal) =>
    api.get('/api/v1/config/validate', { signal }).then((r) => r.data),

  scanDefaults: (signal?: AbortSignal) =>
    api.get<{ scan_defaults: object }>('/api/v1/config/scan-defaults', { signal }).then((r) => r.data),

  updateScanDefaults: (options: Record<string, unknown>, signal?: AbortSignal) =>
    api.patch('/api/v1/config/scan-defaults', { options }, { signal }).then((r) => r.data),

  summary: (signal?: AbortSignal) =>
    api.get('/api/v1/config/summary', { signal }).then((r) => r.data),

  exportConfig: (signal?: AbortSignal) =>
    api.get('/api/v1/config/export', { signal }).then((r) => r.data),

  importConfig: (config: Record<string, unknown>, signal?: AbortSignal) =>
    api.post<{ message: string; changed: number }>('/api/v1/config/import', { config }, { signal }).then((r) => r.data),

  history: (params?: { limit?: number; section?: string }, signal?: AbortSignal) =>
    api.get('/api/v1/config/history', { params, signal }).then((r) => r.data),

  diff: (signal?: AbortSignal) => api.get('/api/v1/config/diff', { signal }).then((r) => r.data),

  modules: (signal?: AbortSignal) =>
    api.get<{ modules: Module[] }>('/api/v1/modules', { signal }).then((r) => r.data),

  eventTypes: (signal?: AbortSignal) =>
    api.get<{ event_types: Array<{ name: string; description?: string }> }>('/api/v1/event-types', { signal }).then((r) => r.data),

  moduleConfig: (name: string, signal?: AbortSignal) =>
    api.get<{ module: string; config: Record<string, unknown> }>(`/api/v1/module-config/${name}`, { signal }).then((r) => r.data),

  updateModuleConfig: (name: string, config: Record<string, unknown>, signal?: AbortSignal) =>
    api.put(`/api/v1/module-config/${name}`, config, { signal }).then((r) => r.data),

  updateModuleOptions: (name: string, options: Record<string, unknown>, signal?: AbortSignal) =>
    api.patch(`/api/v1/modules/${name}/options`, { options }, { signal }).then((r) => r.data),

  credentials: (signal?: AbortSignal) => api.get('/api/v1/config/credentials', { signal }).then((r) => r.data),
  createCredential: (data: Record<string, unknown>, signal?: AbortSignal) =>
    api.post('/api/v1/config/credentials', data, { signal }).then((r) => r.data),
  deleteCredential: (id: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/config/credentials/${id}`, { signal }).then((r) => r.data),
};

// ── Workspace API ─────────────────────────────────────────────
export interface Workspace {
  workspace_id: string;
  name: string;
  description: string;
  created_time: number;
  modified_time?: number;
  target_count?: number;
  scan_count?: number;
  targets?: unknown[];
  scans?: unknown[];
  metadata?: Record<string, unknown>;
}

export interface WorkspaceTarget {
  target_id: string;
  value: string;
  type: string;
  added_time: number;
  metadata?: Record<string, unknown>;
}

export interface WorkspaceLaunchTarget {
  target_id: string;
  value: string;
  type: string;
  search: string | null;
  profile: string | null;
  module_count: number;
  invasive_modules: string[];
  requires_authorisation: boolean;
}

export interface WorkspaceLaunchResult {
  started: Array<{ target_id: string; value: string; scan_id: string; warning?: string }>;
  failed: Array<{ target_id: string; value: string; error: string }>;
  message: string;
}

export const workspaceApi = {
  list: (params?: { page?: number; page_size?: number }, signal?: AbortSignal) =>
    api.get<PaginatedResponse<Workspace>>('/api/v1/workspaces', { params, signal }).then((r) => r.data),

  get: (id: string, signal?: AbortSignal) =>
    api.get<Workspace>(`/api/v1/workspaces/${id}`, { signal }).then((r) => r.data),

  create: (data: { name: string; description?: string }, signal?: AbortSignal) =>
    api.post('/api/v1/workspaces', data, { signal }).then((r) => r.data),

  update: (id: string, params: { name?: string; description?: string }, signal?: AbortSignal) =>
    api.put(`/api/v1/workspaces/${id}`, null, { params, signal }).then((r) => r.data),

  delete: (id: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/workspaces/${id}`, { signal }).then((r) => r.data),

  summary: (id: string, signal?: AbortSignal) =>
    api.get(`/api/v1/workspaces/${id}/summary`, { signal }).then((r) => r.data),

  targets: (id: string, signal?: AbortSignal) =>
    api.get<PaginatedResponse<WorkspaceTarget>>(`/api/v1/workspaces/${id}/targets`, { signal }).then((r) => r.data),

  addTarget: (id: string, data: { target: string; target_type: string }, signal?: AbortSignal) =>
    api.post(`/api/v1/workspaces/${id}/targets`, data, { signal }).then((r) => r.data),

  deleteTarget: (id: string, targetId: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/workspaces/${id}/targets/${targetId}`, { signal }).then((r) => r.data),

  clone: (id: string, signal?: AbortSignal) =>
    api.post(`/api/v1/workspaces/${id}/clone`, null, { signal }).then((r) => r.data),

  launchPlan: (id: string, scope: 'external' | 'internal', signal?: AbortSignal) =>
    api.get<{ targets: WorkspaceLaunchTarget[]; max_targets: number }>(`/api/v1/workspaces/${id}/launch-plan`, { params: { scope }, signal }).then((r) => r.data),

  multiScan: (id: string, body: { target_ids: string[]; scope: 'external' | 'internal'; authorised_to_test?: boolean }, signal?: AbortSignal) =>
    api.post<WorkspaceLaunchResult>(`/api/v1/workspaces/${id}/multi-scan`, body, { signal }).then((r) => r.data),

  runCorrelations: (workspaceId: string, signal?: AbortSignal) =>
    api.post<{ message: string; scans: number; results: number }>(`/api/v1/workspaces/${workspaceId}/correlations/run`, null, { signal }).then((r) => r.data),

  linkScan: (workspaceId: string, scanId: string, signal?: AbortSignal) =>
    api.post(`/api/v1/workspaces/${workspaceId}/scans/${scanId}`, null, { signal }).then((r) => r.data),

  unlinkScan: (workspaceId: string, scanId: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/workspaces/${workspaceId}/scans/${scanId}`, { signal }).then((r) => r.data),

  scans: (id: string, signal?: AbortSignal) =>
    api.get<{ scans: Array<{ scan_id: string; name: string; target: string; status: string; created: number }> }>(`/api/v1/workspaces/${id}`, { signal }).then((r) => r.data?.scans ?? []),
};

// ── Health API ────────────────────────────────────────────────
export interface HealthComponent {
  status: string;
  message?: string;
  latency_ms?: number;
  /** A core service: down or degraded means the system needs attention. */
  core?: boolean;
  [key: string]: unknown;
}

export interface HealthResponse {
  status: 'up' | 'degraded' | 'down';
  uptime_seconds: number;
  components: Record<string, HealthComponent>;
  /** Components whose failure makes the whole system down or degraded (e.g. the database, sf-dns). */
  core?: string[];
}

export const healthApi = {
  check: (signal?: AbortSignal) => api.get<HealthResponse>('/health', { validateStatus: () => true, signal }).then((r) => r.data),
  live: (signal?: AbortSignal) => api.get('/health/live', { signal }).then((r) => r.data),
  ready: (signal?: AbortSignal) => api.get('/health/ready', { validateStatus: () => true, signal }).then((r) => r.data),
  dashboard: (signal?: AbortSignal) => api.get('/health/dashboard', { validateStatus: () => true, signal }).then((r) => r.data),
  component: (name: string, signal?: AbortSignal) => api.get(`/health/${name}`, { validateStatus: () => true, signal }).then((r) => r.data),
  version: (signal?: AbortSignal) => api.get('/version', { signal }).then((r) => r.data),
};

// ── AI Config API ─────────────────────────────────────────
export const aiConfigApi = {
  recommend: (data: {
    target: string;
    target_type: string;
    objective?: string;
    stealth?: string;
    include_api_key_modules?: boolean;
    max_modules?: number;
    exclude_modules?: string[];
    prefer_modules?: string[];
    scope_limit?: string;
  }, signal?: AbortSignal) => api.post('/api/v1/ai-config/recommend', data, { signal }).then((r) => r.data),

  getRecommendation: (id: string, signal?: AbortSignal) =>
    api.get(`/api/v1/ai-config/recommend/${id}`, { signal }).then((r) => r.data),

  compare: (data: {
    target: string;
    target_type: string;
    objectives: string[];
    stealth?: string;
  }, signal?: AbortSignal) => api.post('/api/v1/ai-config/compare', data, { signal }).then((r) => r.data),

  feedback: (data: {
    recommendation_id: string;
    rating: number;
    actual_duration_minutes?: number;
    actual_events?: number;
    notes?: string;
  }, signal?: AbortSignal) => api.post('/api/v1/ai-config/feedback', data, { signal }).then((r) => r.data),

  presets: (signal?: AbortSignal) =>
    api.get<{ presets: Array<{ id: string; name: string; description: string; estimated_time: string; module_count: string; stealth: string }> }>('/api/v1/ai-config/presets', { signal }).then((r) => r.data),

  targetTypes: (signal?: AbortSignal) =>
    api.get<{ target_types: Array<{ id: string; name: string; description: string }> }>('/api/v1/ai-config/target-types', { signal }).then((r) => r.data),

  stealthLevels: (signal?: AbortSignal) =>
    api.get<{ stealth_levels: Array<{ id: string; name: string; description: string; timing: Record<string, number> }> }>('/api/v1/ai-config/stealth-levels', { signal }).then((r) => r.data),

  modules: (params?: { category?: string; passive_only?: boolean; target_type?: string }, signal?: AbortSignal) =>
    api.get<{ modules: Array<Record<string, unknown>>; total: number }>('/api/v1/ai-config/modules', { params, signal }).then((r) => r.data),
};

// ── Agents Service API ────────────────────────────────────────
// The agents run as a separate container (sf-agents:8100).
// Traefik routes /api/v1/agents/* → agents service (strips /api/v1/agents prefix).
// nginx.conf proxies /api/v1/agents/* → ${SF_AGENTS_URL} for direct port-3000 access.
export interface AgentMetrics {
  name: string;
  processed_total: number;
  errors_total: number;
  avg_processing_time_ms: number;
  last_processed?: string | null;
}

export interface AgentStatusResponse {
  agents: Record<string, AgentMetrics>;
  total_agents: number;
}

export const agentApi = {
  /** Status and metrics for all loaded agents. */
  status: (signal?: AbortSignal) =>
    api.get<AgentStatusResponse>('/api/v1/agents/status', { signal }).then((r) => r.data),

  /** Health check of the agents sub-service. */
  health: (signal?: AbortSignal) =>
    api.get<{ status: string; service: string; agents: number }>('/api/v1/agents/health', { signal }).then((r) => r.data),

  /** Submit events for agent analysis. */
  process: (data: {
    events: Array<Record<string, unknown>>;
    scan_id?: string;
    agent_name?: string;
  }, signal?: AbortSignal) =>
    api.post<{ results: Array<Record<string, unknown>>; total: number }>('/api/v1/agents/process', data, { signal }).then((r) => r.data),

  /** Generate an AI-powered scan report. */
  generateReport: (data: {
    scan_id: string;
    target: string;
    scan_name?: string;
    findings?: Array<Record<string, unknown>>;
    correlations?: Array<Record<string, unknown>>;
    stats?: Record<string, unknown>;
  }, signal?: AbortSignal) =>
    api.post('/api/v1/agents/report', data, { signal }).then((r) => r.data),
};

// ── Agents Report API (used by ReportTab & WorkspaceReportCard) ──
export interface ReportJobStep { key: string; label: string; state: 'done' | 'running' | 'waiting' }
export interface ReportJob {
  job_id: string;
  status: 'running' | 'done' | 'error';
  phase: string | null;
  steps: ReportJobStep[];
  elapsed_s: number;
  phase_elapsed_s: number;
  error?: string | null;
}
type ReportRequest = { scan_id?: string; scan_ids?: string[]; target: string; scan_name?: string; findings?: Array<Record<string, unknown>>; correlations?: Array<Record<string, unknown>>; stats?: Record<string, unknown>; agent_results?: Array<Record<string, unknown>>; geo_data?: Record<string, unknown>; workspace_id?: string };

export const agentsApi = {
  /** Start an AI report as a background job; returns at once with its id and steps. */
  reportStart: (data: ReportRequest, signal?: AbortSignal) =>
    api.post<ReportJob>('/api/v1/agents/report/start', data, { signal }).then((r) => r.data),
  /** Which step the report is on, and for how long. */
  reportStatus: (jobId: string, signal?: AbortSignal) =>
    api.get<ReportJob>(`/api/v1/agents/report/status/${jobId}`, { signal }).then((r) => r.data),
  /** The finished report (the same shape `report` returns). */
  reportResult: (jobId: string, signal?: AbortSignal) =>
    api.get(`/api/v1/agents/report/result/${jobId}`, { signal }).then((r) => r.data),
  report: (data: { scan_id?: string; scan_ids?: string[]; target: string; scan_name?: string; findings?: Array<Record<string, unknown>>; correlations?: Array<Record<string, unknown>>; stats?: Record<string, unknown>; agent_results?: Array<Record<string, unknown>>; geo_data?: Record<string, unknown>; workspace_id?: string }, signal?: AbortSignal) =>
    api.post('/api/v1/agents/report', data, { signal }).then((r) => r.data),
};

// ── Stored Reports API (sf-api's Postgres-backed ReportStore) ────
// The agents /report call above now also persists into this same store
// server-side (see spiderfoot/agents/service.py::_persist_report), so
// ReportTab/WorkspaceReportCard check here first before falling back to
// their localStorage cache — otherwise a report only ever existed in the
// browser that generated it. See PR #393 discussion, 2026-09-12.
export interface StoredReportListItem {
  report_id: string;
  scan_id: string;
  workspace_id?: string | null;
  title: string;
  status: string;
  report_type: string;
  generation_time_ms: number;
  created_at: number;
}

export interface StoredReport extends StoredReportListItem {
  executive_summary?: string | null;
  recommendations?: string | null;
  sections: Array<{ title: string; content: string; section_type: string }>;
  metadata: Record<string, unknown>;
  total_tokens_used: number;
}

export const reportsApi = {
  /** Most recent stored reports for a scan (newest first). */
  listByScan: (scanId: string, limit = 1, signal?: AbortSignal) =>
    api.get<StoredReportListItem[]>('/api/v1/reports', { params: { scan_id: scanId, limit }, signal }).then((r) => r.data),

  /** Most recent stored reports for a workspace (newest first). */
  listByWorkspace: (workspaceId: string, limit = 1, signal?: AbortSignal) =>
    api.get<StoredReportListItem[]>('/api/v1/reports', { params: { workspace_id: workspaceId, limit }, signal }).then((r) => r.data),

  /** Fetch a stored report's full content. */
  get: (reportId: string, signal?: AbortSignal) =>
    api.get<StoredReport>(`/api/v1/reports/${reportId}`, { signal }).then((r) => r.data),

  /** Permanently delete a stored report. */
  delete: (reportId: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/reports/${reportId}`, { signal }).then((r) => r.data),
};

// ── IaC Generation API ────────────────────────────────────────

export interface IaCRequest {
  provider?: 'aws' | 'azure' | 'gcp' | 'digitalocean' | 'vmware';
  include_terraform?: boolean;
  include_ansible?: boolean;
  include_docker?: boolean;
  include_packer?: boolean;
  validate?: boolean;
}

export interface IaCValidationResult {
  artifact_type: string;
  file_name: string;
  valid: boolean;
  errors: string[];
  warnings: string[];
}

export interface IaCResponse {
  scan_id: string;
  provider: string;
  profile_summary: {
    ip_count: number;
    port_count: number;
    service_count: number;
    web_server: string | null;
    os_detected: string | null;
  };
  /** Map of category → list of file names */
  files: Record<string, string[]>;
  /** Map of category → map of filename → file content string */
  bundle: Record<string, Record<string, string>>;
  validation: IaCValidationResult[];
  all_valid: boolean;
  message?: string;
}

export interface IaCReviewIssue {
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: 'security' | 'best_practice' | 'hardening' | 'optimisation';
  file: string;
  description: string;
  fix: string;
}

export interface IaCReviewData {
  security_score: number;
  review_status: 'approved' | 'needs_changes' | 'rejected';
  summary: string;
  issues: IaCReviewIssue[];
  positive_findings: string[];
  compliance_notes: string;
  raw_response?: string;
}

export interface IaCReviewResponse {
  agent: string;
  result_type: string;
  data: IaCReviewData;
  confidence: number;
  processing_time_ms: number;
  error: string | null;
}

export const iacApi = {
  /** Generate IaC artifacts (Terraform, Ansible, Docker Compose, Packer) from a finished scan. */
  generate: (scanId: string, data: IaCRequest = {}, signal?: AbortSignal) =>
    api.post<IaCResponse>(`/api/v1/scans/${scanId}/iac`, data, { signal }).then((r) => r.data),

  /** Ask the IaC Advisor agent to review a generated bundle for security / best-practice issues. */
  review: (data: {
    scan_id?: string;
    target?: string;
    provider?: string;
    bundle: IaCResponse['bundle'];
    files: IaCResponse['files'];
  }, signal?: AbortSignal) =>
    api.post<IaCReviewResponse>('/api/v1/agents/iac/review', data, { signal }).then((r) => r.data),
};

// ── Helpers ───────────────────────────────────────────────────

/** Detect if a numeric timestamp is in seconds or milliseconds and normalise to ms. */
function normaliseEpoch(epoch: number): number {
  if (!epoch) return 0;
  // Values below 1e12 are in seconds (up to ~year 33658); above are milliseconds
  return epoch < 1e12 ? epoch * 1000 : epoch;
}

export function formatEpoch(epoch: number): string {
  if (!epoch) return '\u2014';
  return new Date(normaliseEpoch(epoch)).toLocaleString();
}

export function formatDuration(startEpoch: number, endEpoch: number): string {
  if (!startEpoch) return '\u2014';
  const startMs = normaliseEpoch(startEpoch);
  const endMs = endEpoch ? normaliseEpoch(endEpoch) : Date.now();
  const seconds = Math.floor((endMs - startMs) / 1000);
  if (seconds < 0) return '\u2014';
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return `${h}h ${m}m`;
}

export const SCAN_STATUSES = [
  'CREATED', 'STARTING', 'RUNNING', 'FINISHED', 'ABORTED', 'ERROR-FAILED', 'STOPPED', 'SKIPPED',
] as const;

export function statusColor(status: string): string {
  switch (status?.toUpperCase()) {
    case 'RUNNING': case 'STARTING': return 'status-text-running';
    case 'FINISHED': return 'status-text-finished';
    case 'ABORTED': case 'STOPPED': return 'status-text-aborted';
    case 'ERROR-FAILED': return 'status-text-failed';
    case 'SKIPPED': return 'status-text-skipped';
    default: return 'status-text-default';
  }
}

export function statusBadgeClass(status: string): string {
  switch (status?.toUpperCase()) {
    case 'RUNNING': case 'STARTING': return 'badge badge-running';
    case 'FINISHED': return 'badge badge-success';
    case 'ABORTED': case 'STOPPED': return 'badge badge-medium';
    case 'ERROR-FAILED': return 'badge badge-critical';
    case 'SKIPPED': return 'badge badge-skipped';
    default: return 'badge badge-info';
  }
}

/* ── Schedule API ──────────────────────────────────────────── */

export interface Schedule {
  id: string;
  name: string;
  target: string;
  profile: string | null;
  scope: 'external' | 'internal';
  engine: string | null;
  modules: string[] | null;
  interval_hours: number;
  enabled: boolean;
  description: string;
  tags: string[];
  notify_on_change: boolean;
  max_runs: number;
  runs_completed: number;
  last_run_at: number | null;
  next_run_at: number | null;
  last_scan_id: string | null;
  /** Why the last run did not start (empty when it did). */
  last_error: string;
  created_at: number;
}

export interface ScheduleCreate {
  name: string;
  target: string;
  profile?: string | null;
  scope?: 'external' | 'internal';
  engine?: string;
  modules?: string[];
  interval_hours?: number;
  enabled?: boolean;
  description?: string;
  tags?: string[];
  notify_on_change?: boolean;
  max_runs?: number;
}

export const scheduleApi = {
  list: (signal?: AbortSignal) =>
    api.get<{ schedules: Schedule[]; total: number }>('/api/v1/schedules', { signal }).then((r) => r.data),

  get: (id: string, signal?: AbortSignal) =>
    api.get<Schedule>(`/api/v1/schedules/${id}`, { signal }).then((r) => r.data),

  create: (data: ScheduleCreate, signal?: AbortSignal) =>
    api.post<Schedule>('/api/v1/schedules', data, { signal }).then((r) => r.data),

  update: (id: string, data: Partial<ScheduleCreate>, signal?: AbortSignal) =>
    api.put<Schedule>(`/api/v1/schedules/${id}`, data, { signal }).then((r) => r.data),

  delete: (id: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/schedules/${id}`, { signal }).then((r) => r.data),

  trigger: (id: string, signal?: AbortSignal) =>
    api.post<{ message: string; scan_id?: string }>(`/api/v1/schedules/${id}/trigger`, null, { signal }).then((r) => r.data),
};

/* ── STIX Export API ───────────────────────────────────────── */

export const stixApi = {
  exportBundle: (scanId: string, _eventTypes?: string[], signal?: AbortSignal) =>
    api.get(`/api/v1/scans/${scanId}/export/stix`, { signal }).then((r) => r.data),

  exportBundlePost: (data: { scan_id: string; event_types?: string[]; stix_version?: string }, signal?: AbortSignal) =>
    api.post('/api/v1/stix/export', data, { signal }).then((r) => r.data),

  eventTypes: (signal?: AbortSignal) =>
    api.get<{ event_types: string[] }>('/api/v1/stix/event-types', { signal }).then((r) => r.data),
};

/* ── Reports API ───────────────────────────────────────────── */

export interface Report {
  report_id: string;
  scan_id: string;
  format: string;
  status: string;
  created_at: number;
  completed_at?: number;
  download_url?: string;
}

export const reportApi = {
  get: (id: string, signal?: AbortSignal) =>
    api.get<Report>(`/api/v1/reports/${id}`, { signal }).then((r) => r.data),

  status: (id: string, signal?: AbortSignal) =>
    api.get<{ status: string; progress?: number }>(`/api/v1/reports/${id}/status`, { signal }).then((r) => r.data),

  exportReport: (id: string, format?: string, signal?: AbortSignal) =>
    api.get(`/api/v1/reports/${id}/export`, { params: { format }, responseType: 'blob' as const, signal }),

  list: (params?: { page?: number; page_size?: number; scan_id?: string }, signal?: AbortSignal) =>
    api.get<PaginatedResponse<Report>>('/api/v1/reports', { params, signal }).then((r) => r.data),

  delete: (id: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/reports/${id}`, { signal }).then((r) => r.data),
};

/* ── Report Templates API ─────────────────────────────────── */

export const reportTemplateApi = {
  list: (params?: { page?: number; page_size?: number; category?: string }, signal?: AbortSignal) =>
    api.get('/api/v1/report-templates', { params, signal }).then((r) => r.data),

  get: (id: string, signal?: AbortSignal) =>
    api.get(`/api/v1/report-templates/${id}`, { signal }).then((r) => r.data),

  create: (data: Record<string, unknown>, signal?: AbortSignal) =>
    api.post('/api/v1/report-templates', data, { signal }).then((r) => r.data),

  update: (id: string, data: Record<string, unknown>, signal?: AbortSignal) =>
    api.patch(`/api/v1/report-templates/${id}`, data, { signal }).then((r) => r.data),

  delete: (id: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/report-templates/${id}`, { signal }).then((r) => r.data),

  clone: (id: string, signal?: AbortSignal) =>
    api.post(`/api/v1/report-templates/${id}/clone`, null, { signal }).then((r) => r.data),

  render: (id: string, data: { scan_data?: Record<string, unknown>; variables?: Record<string, unknown> } = {}, signal?: AbortSignal) =>
    api.post('/api/v1/report-templates/render', { template_id: id, ...data }, { signal }).then((r) => r.data),

  variables: (signal?: AbortSignal) =>
    api.get('/api/v1/report-templates/variables', { signal }).then((r) => r.data),

  categories: (signal?: AbortSignal) =>
    api.get('/api/v1/report-templates/categories', { signal }).then((r) => r.data),

  formats: (signal?: AbortSignal) =>
    api.get('/api/v1/report-templates/formats', { signal }).then((r) => r.data),
};

/* ── Audit API ─────────────────────────────────────────────── */

export interface AuditEntry {
  id: string;
  action: string;
  user: string;
  resource: string;
  resource_id?: string;
  timestamp: number;
  details?: Record<string, unknown>;
  ip_address?: string;
}

export const auditApi = {
  list: (params?: {
    page?: number; page_size?: number; action?: string;
    user?: string; resource?: string; start_date?: string; end_date?: string;
  }, signal?: AbortSignal) =>
    api.get<PaginatedResponse<AuditEntry>>('/api/v1/audit', { params, signal }).then((r) => r.data),

  actions: (signal?: AbortSignal) =>
    api.get<{ actions: string[] }>('/api/v1/audit/actions', { signal }).then((r) => r.data),

  stats: (signal?: AbortSignal) =>
    api.get('/api/v1/audit/stats', { signal }).then((r) => r.data),
};

/* ── API Keys API ──────────────────────────────────────────── */

export interface ApiKey {
  key_id: string;
  name: string;
  prefix: string;
  created_at: number;
  expires_at?: number;
  last_used_at?: number;
  scopes?: string[];
  revoked: boolean;
}

export const keysApi = {
  list: (signal?: AbortSignal) =>
    api.get<{ keys: ApiKey[]; total: number }>('/api/v1/keys', { signal }).then((r) => r.data),

  create: (data: { name: string; expires_days?: number; scopes?: string[] }, signal?: AbortSignal) =>
    api.post<{ key_id: string; key: string }>('/api/v1/keys', data, { signal }).then((r) => r.data),

  get: (id: string, signal?: AbortSignal) =>
    api.get<ApiKey>(`/api/v1/keys/${id}`, { signal }).then((r) => r.data),

  delete: (id: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/keys/${id}`, { signal }).then((r) => r.data),

  revoke: (id: string, signal?: AbortSignal) =>
    api.post(`/api/v1/keys/${id}/revoke`, null, { signal }).then((r) => r.data),
};

/* ── Tasks API ─────────────────────────────────────────────── */

export interface Task {
  task_id: string;
  name: string;
  status: string;
  progress?: number;
  created_at: number;
  started_at?: number;
  completed_at?: number;
  result?: unknown;
  error?: string;
}

export const tasksApi = {
  list: (params?: { status?: string; page?: number; page_size?: number }, signal?: AbortSignal) =>
    api.get<PaginatedResponse<Task>>('/api/v1/tasks', { params, signal }).then((r) => r.data),

  active: (signal?: AbortSignal) =>
    api.get<{ tasks: Task[]; total: number }>('/api/v1/tasks/active', { signal }).then((r) => r.data),

  get: (id: string, signal?: AbortSignal) =>
    api.get<Task>(`/api/v1/tasks/${id}`, { signal }).then((r) => r.data),

  submit: (data: Record<string, unknown>, signal?: AbortSignal) =>
    api.post('/api/v1/tasks', data, { signal }).then((r) => r.data),

  deleteCompleted: (signal?: AbortSignal) =>
    api.delete('/api/v1/tasks/completed', { signal }).then((r) => r.data),

  cancel: (id: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/tasks/${id}`, { signal }).then((r) => r.data),
};

/* ── Tags & Groups API ─────────────────────────────────────── */

export interface Tag {
  tag_id: string;
  name: string;
  color?: string;
  parent_id?: string;
  created_at: number;
  item_count?: number;
}

export interface TagGroup {
  group_id: string;
  name: string;
  description?: string;
  tag_ids: string[];
  created_at: number;
}

export const tagApi = {
  list: (params?: { page?: number; page_size?: number }, signal?: AbortSignal) =>
    api.get<PaginatedResponse<Tag>>('/api/v1/tags', { params, signal }).then((r) => r.data),

  tree: (signal?: AbortSignal) =>
    api.get('/api/v1/tags/tree', { signal }).then((r) => r.data),

  create: (data: { name: string; color?: string; parent_id?: string }, signal?: AbortSignal) =>
    api.post<Tag>('/api/v1/tags', data, { signal }).then((r) => r.data),

  get: (id: string, signal?: AbortSignal) =>
    api.get<Tag>(`/api/v1/tags/${id}`, { signal }).then((r) => r.data),

  update: (id: string, data: Partial<Tag>, signal?: AbortSignal) =>
    api.patch<Tag>(`/api/v1/tags/${id}`, data, { signal }).then((r) => r.data),

  delete: (id: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/tags/${id}`, { signal }).then((r) => r.data),

  stats: (signal?: AbortSignal) =>
    api.get('/api/v1/tags/stats', { signal }).then((r) => r.data),

  colors: (signal?: AbortSignal) =>
    api.get<{ colors: string[] }>('/api/v1/tags/colors', { signal }).then((r) => r.data),

  assign: (tagId: string, data: { resource_type: string; resource_id: string }, signal?: AbortSignal) =>
    api.post('/api/v1/tags/assign', { tag_id: tagId, ...data }, { signal }).then((r) => r.data),

  unassign: (tagId: string, data: { resource_type: string; resource_id: string }, signal?: AbortSignal) =>
    api.post('/api/v1/tags/unassign', { tag_id: tagId, ...data }, { signal }).then((r) => r.data),

  // Groups
  groups: (signal?: AbortSignal) =>
    api.get<{ groups: TagGroup[]; total: number }>('/api/v1/groups', { signal }).then((r) => r.data),

  createGroup: (data: { name: string; description?: string; tag_ids?: string[] }, signal?: AbortSignal) =>
    api.post<TagGroup>('/api/v1/groups', data, { signal }).then((r) => r.data),

  getGroup: (id: string, signal?: AbortSignal) =>
    api.get<TagGroup>(`/api/v1/groups/${id}`, { signal }).then((r) => r.data),

  updateGroup: (id: string, data: Partial<TagGroup>, signal?: AbortSignal) =>
    api.patch<TagGroup>(`/api/v1/groups/${id}`, data, { signal }).then((r) => r.data),

  deleteGroup: (id: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/groups/${id}`, { signal }).then((r) => r.data),
};

/* ── Monitor API (watched domains) ─────────────────────────── */

export interface MonitoredDomain {
  domain: string;
  enabled: boolean;
  interval_hours: number;
  created: number;
  last_check: number | null;
  next_check: number;
  /** Set while a check is under way. */
  checking_since: number | null;
  /** When the first check noted what is there; changes count from then on. */
  baseline: number | null;
  failures: number;
  last_error: string;
  warning: string;
  hosts: number;
  /** In the last 7 days. */
  recent_changes: number;
}

export interface MonitoredHost {
  hostname: string;
  addresses: string[];
  up: boolean;
  first_seen: number;
  last_seen: number;
}

export interface DomainChange {
  id: number;
  domain: string;
  kind: 'new' | 'gone' | 'back' | 'moved';
  hostname: string;
  old: string[];
  new: string[];
  detected: number;
}

export type MonitoredDomainDetail = MonitoredDomain & { host_list: MonitoredHost[]; changes: DomainChange[] };

export const monitorApi = {
  list: (signal?: AbortSignal) =>
    api.get<{ domains: MonitoredDomain[] }>('/api/v1/monitor/domains', { signal }).then((r) => r.data.domains),

  get: (domain: string, signal?: AbortSignal) =>
    api.get<MonitoredDomainDetail>(`/api/v1/monitor/domains/${encodeURIComponent(domain)}`, { signal }).then((r) => r.data),

  add: (data: { domain: string; interval_hours: number }) =>
    api.post<MonitoredDomain>('/api/v1/monitor/domains', data).then((r) => r.data),

  update: (domain: string, data: { enabled?: boolean; interval_hours?: number }) =>
    api.patch<MonitoredDomain>(`/api/v1/monitor/domains/${encodeURIComponent(domain)}`, data).then((r) => r.data),

  remove: (domain: string) =>
    api.delete(`/api/v1/monitor/domains/${encodeURIComponent(domain)}`).then(() => undefined),

  check: (domain: string) =>
    api.post<MonitoredDomain>(`/api/v1/monitor/domains/${encodeURIComponent(domain)}/check`).then((r) => r.data),

  changes: (limit = 100, signal?: AbortSignal) =>
    api.get<{ changes: DomainChange[] }>('/api/v1/monitor/changes', { params: { limit }, signal }).then((r) => r.data.changes),
};

/* ── ASM (Attack Surface Management) API ───────────────────── */

export interface AsmAsset {
  asset_id: string;
  type: string;
  value: string;
  risk_level?: string;
  first_seen: number;
  last_seen: number;
  tags?: string[];
  metadata?: Record<string, unknown>;
}

export const asmApi = {
  assets: (params?: {
    page?: number; page_size?: number; type?: string;
    risk_level?: string; search?: string;
  }, signal?: AbortSignal) =>
    api.get<PaginatedResponse<AsmAsset>>('/api/v1/asm/assets', { params, signal }).then((r) => r.data),

  getAsset: (id: string, signal?: AbortSignal) =>
    api.get<AsmAsset>(`/api/v1/asm/assets/${id}`, { signal }).then((r) => r.data),

  summary: (signal?: AbortSignal) =>
    api.get('/api/v1/asm/summary', { signal }).then((r) => r.data),

  types: (signal?: AbortSignal) =>
    api.get<{ types: string[] }>('/api/v1/asm/types', { signal }).then((r) => r.data),

  risks: (signal?: AbortSignal) =>
    api.get('/api/v1/asm/risks', { signal }).then((r) => r.data),

  ingest: (events: Array<{ event_type: string; data: string; scan_id?: string; module?: string }>, signal?: AbortSignal) =>
    api.post('/api/v1/asm/ingest/batch', { events }, { signal }).then((r) => r.data),

  addTags: (assetId: string, tags: string[], signal?: AbortSignal) =>
    api.post(`/api/v1/asm/assets/${assetId}/tags`, { tags }, { signal }).then((r) => r.data),

  link: (sourceId: string, targetId: string, signal?: AbortSignal) =>
    api.post('/api/v1/asm/link', { asset_id_1: sourceId, asset_id_2: targetId }, { signal }).then((r) => r.data),
};

/* ── Notifications API ─────────────────────────────────────── */

export interface DestinationField {
  key: string;
  label: string;
  type: 'text' | 'url' | 'password' | 'number' | 'bool' | 'select';
  /** Never returned by the API: a saved one is only named in `secrets_set`. */
  secret?: boolean;
  required?: boolean;
  default?: string | number;
  placeholder?: string;
  help?: string;
  options?: { value: string; label: string }[];
}

export interface DestinationKind { id: string; label: string; summary: string; fields: DestinationField[] }

export interface NotifyEventType { id: string; label: string; help: string }

export type DestinationValues = Record<string, string | number | boolean>;

export interface NotifyDestination {
  id: string;
  name: string;
  kind: string;
  enabled: boolean;
  created: number;
  last_ok: number | null;
  last_error: string | null;
  last_error_at: number | null;
  values: DestinationValues;
  secrets_set: string[];
  /** The saved address or password can no longer be decrypted. */
  unreadable: boolean;
  points_to: string;
}

export type RiskLevel = '' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export interface NotifyRuleBody {
  name: string;
  enabled: boolean;
  events: string[];
  min_risk: RiskLevel;
  only_new: boolean;
  targets: string[];
  destinations: string[];
}

export type NotifyRule = NotifyRuleBody & { id: string; created: number };

export interface NotifyDelivery {
  id: string;
  event_id: string;
  destination_id: string;
  destination_name: string;
  destination_kind: string;
  status: 'waiting' | 'sent' | 'failed';
  attempts: number;
  next_attempt: number;
  error: string;
  created: number;
  finished: number | null;
  type: string;
  target: string;
  title: string;
  link: string;
}

export interface NotifyFeedEvent {
  id: string;
  type: string;
  target: string;
  title: string;
  message: string;
  link: string;
  created: number;
}

export const notificationApi = {
  kinds: (signal?: AbortSignal) =>
    api.get<{ kinds: DestinationKind[]; events: NotifyEventType[] }>('/api/v1/notifications/kinds', { signal }).then((r) => r.data),

  feed: (limit = 50, signal?: AbortSignal) =>
    api.get<{ events: NotifyFeedEvent[] }>('/api/v1/notifications/feed', { params: { limit }, signal }).then((r) => r.data.events),

  settings: (signal?: AbortSignal) =>
    api.get<{ public_url: string; mail_server_set: boolean }>('/api/v1/notifications/settings', { signal }).then((r) => r.data),

  saveSettings: (data: { public_url: string; only_if_unset?: boolean }) =>
    api.put<{ public_url: string; mail_server_set: boolean }>('/api/v1/notifications/settings', data).then((r) => r.data),

  destinations: (signal?: AbortSignal) =>
    api.get<{ destinations: NotifyDestination[] }>('/api/v1/notifications/destinations', { signal }).then((r) => r.data.destinations),

  addDestination: (data: { name: string; kind: string; values: DestinationValues }) =>
    api.post<NotifyDestination>('/api/v1/notifications/destinations', data).then((r) => r.data),

  updateDestination: (id: string, data: { name?: string; enabled?: boolean; values?: DestinationValues }) =>
    api.patch<NotifyDestination>(`/api/v1/notifications/destinations/${id}`, data).then((r) => r.data),

  deleteDestination: (id: string) =>
    api.delete(`/api/v1/notifications/destinations/${id}`).then(() => undefined),

  testDestination: (id: string) =>
    api.post<{ ok: boolean; error: string }>(`/api/v1/notifications/destinations/${id}/test`).then((r) => r.data),

  rules: (signal?: AbortSignal) =>
    api.get<{ rules: NotifyRule[] }>('/api/v1/notifications/rules', { signal }).then((r) => r.data.rules),

  addRule: (data: NotifyRuleBody) =>
    api.post<NotifyRule>('/api/v1/notifications/rules', data).then((r) => r.data),

  saveRule: (id: string, data: NotifyRuleBody) =>
    api.put<NotifyRule>(`/api/v1/notifications/rules/${id}`, data).then((r) => r.data),

  deleteRule: (id: string) =>
    api.delete(`/api/v1/notifications/rules/${id}`).then(() => undefined),

  deliveries: (params: { limit: number; offset: number; status: string }, signal?: AbortSignal) =>
    api.get<{ deliveries: NotifyDelivery[]; total: number }>('/api/v1/notifications/deliveries', { params, signal }).then((r) => r.data),

  retryDelivery: (id: string) =>
    api.post(`/api/v1/notifications/deliveries/${id}/retry`).then(() => undefined),
};

/* ── Mail server (Settings) ────────────────────────────────── */

export interface MailServer {
  set: boolean;
  values: DestinationValues;
  secrets_set: string[];
  unreadable: boolean;
  fields: DestinationField[];
}

export const mailServerApi = {
  get: (signal?: AbortSignal) => api.get<MailServer>('/api/v1/config/mail-server', { signal }).then((r) => r.data),
  /** A password that is left out keeps its saved value. */
  save: (values: DestinationValues) => api.put<MailServer>('/api/v1/config/mail-server', { values }).then((r) => r.data),
  remove: () => api.delete('/api/v1/config/mail-server').then(() => undefined),
  test: (to: string) => api.post<{ ok: boolean; error: string }>('/api/v1/config/mail-server/test', { to }).then((r) => r.data),
};

/* ── Data Retention API ────────────────────────────────────── */

export const retentionApi = {
  list: (signal?: AbortSignal) =>
    api.get('/api/v1/retention/rules', { signal }).then((r) => r.data),

  get: (id: string, signal?: AbortSignal) =>
    api.get(`/api/v1/retention/rules/${id}`, { signal }).then((r) => r.data),

  create: (data: Record<string, unknown>, signal?: AbortSignal) =>
    api.post('/api/v1/retention/rules', data, { signal }).then((r) => r.data),

  update: (id: string, data: Record<string, unknown>, signal?: AbortSignal) =>
    api.patch(`/api/v1/retention/rules/${id}`, data, { signal }).then((r) => r.data),

  delete: (id: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/retention/rules/${id}`, { signal }).then((r) => r.data),

  preview: (id: string, signal?: AbortSignal) =>
    api.post('/api/v1/retention/preview', null, { params: { rule_name: id }, signal }).then((r) => r.data),

  enforce: (id: string, signal?: AbortSignal) =>
    api.post('/api/v1/retention/enforce', null, { params: { rule_name: id }, signal }).then((r) => r.data),

  history: (signal?: AbortSignal) =>
    api.get('/api/v1/retention/history', { signal }).then((r) => r.data),

  stats: (signal?: AbortSignal) =>
    api.get('/api/v1/retention/stats', { signal }).then((r) => r.data),
};

/* ── Scan Metrics API ──────────────────────────────────────── */

export const metricsApi = {
  prometheus: (signal?: AbortSignal) =>
    api.get('/metrics', { signal, responseType: 'text' as const }),

  dashboard: (signal?: AbortSignal) =>
    api.get('/api/v1/scan-metrics', { signal }).then((r) => r.data),

  reset: (signal?: AbortSignal) =>
    api.post('/api/v1/scan-metrics/reset', null, { signal }).then((r) => r.data),
};

/* ── Correlation Rules API ─────────────────────────────────── */

export const correlationRuleApi = {
  list: (params?: { page?: number; page_size?: number }, signal?: AbortSignal) =>
    api.get('/api/v1/correlation-rules', { params, signal }).then((r) => r.data),

  get: (id: string, signal?: AbortSignal) =>
    api.get(`/api/v1/correlation-rules/${id}`, { signal }).then((r) => r.data),

  create: (data: Record<string, unknown>, signal?: AbortSignal) =>
    api.post('/api/v1/correlation-rules', data, { signal }).then((r) => r.data),

  update: (id: string, data: Record<string, unknown>, signal?: AbortSignal) =>
    api.put(`/api/v1/correlation-rules/${id}`, data, { signal }).then((r) => r.data),

  delete: (id: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/correlation-rules/${id}`, { signal }).then((r) => r.data),

  test: (ruleId: string, scanId: string, signal?: AbortSignal) =>
    api.post(`/api/v1/correlation-rules/${ruleId}/test`, { scan_id: scanId }, { signal }).then((r) => r.data),
};

/* ── Visualization API ─────────────────────────────────────── */

export const vizApi = {
  graph: (scanId: string, signal?: AbortSignal) =>
    api.get(`/api/v1/visualization/graph/${scanId}`, { signal }).then((r) => r.data),

  graphMulti: (scanIds: string[], signal?: AbortSignal) =>
    api.get('/api/v1/visualization/graph/multi', { params: { scan_ids: scanIds.join(','), format: 'json' }, signal }).then((r) => r.data),

  summary: (scanId: string, signal?: AbortSignal) =>
    api.get(`/api/v1/visualization/summary/${scanId}`, { signal }).then((r) => r.data),

  timeline: (scanId: string, signal?: AbortSignal) =>
    api.get(`/api/v1/visualization/timeline/${scanId}`, { signal }).then((r) => r.data),

  heatmap: (scanId: string, signal?: AbortSignal) =>
    api.get(`/api/v1/visualization/heatmap/${scanId}`, { signal }).then((r) => r.data),
};

/* ── Scan Comparison API ───────────────────────────────────── */

export const scanCompareApi = {
  compare: (scanA: string, scanB: string, signal?: AbortSignal) =>
    api.post('/api/v1/scan-comparison/compare', { scan_a: scanA, scan_b: scanB }, { signal }).then((r) => r.data),

  quick: (scanA: string, scanB: string, signal?: AbortSignal) =>
    api.get('/api/v1/scan-comparison/quick', { params: { scan_a: scanA, scan_b: scanB }, signal }).then((r) => r.data),

  history: (signal?: AbortSignal) =>
    api.get('/api/v1/scan-comparison/history', { signal }).then((r) => r.data),

  get: (id: string, signal?: AbortSignal) =>
    api.get(`/api/v1/scan-comparison/${id}`, { signal }).then((r) => r.data),

  categories: (signal?: AbortSignal) =>
    api.get('/api/v1/scan-comparison/categories', { signal }).then((r) => r.data),

  severityLevels: (signal?: AbortSignal) =>
    api.get('/api/v1/scan-comparison/severity-levels', { signal }).then((r) => r.data),
};

/* ── Auth / User Management API ────────────────────────────── */

export const authApi = {
  login: (data: { username: string; password: string }, signal?: AbortSignal) =>
    api.post('/api/v1/auth/login', data, { signal }).then((r) => r.data),

  ldapLogin: (data: { username: string; password: string }, signal?: AbortSignal) =>
    api.post('/api/v1/auth/ldap/login', data, { signal }).then((r) => r.data),

  refresh: (refreshToken: string, signal?: AbortSignal) =>
    api.post('/api/v1/auth/refresh', { refresh_token: refreshToken }, { signal }).then((r) => r.data),

  logout: (signal?: AbortSignal) =>
    api.post('/api/v1/auth/logout', null, { signal }).then((r) => r.data),

  me: (signal?: AbortSignal) =>
    api.get('/api/v1/auth/me', { signal }).then((r) => r.data),

  status: (signal?: AbortSignal) =>
    api.get('/api/v1/auth/status', { signal }).then((r) => r.data),

  // User management
  users: (signal?: AbortSignal) =>
    api.get('/api/v1/auth/users', { signal }).then((r) => r.data),

  createUser: (data: Record<string, unknown>, signal?: AbortSignal) =>
    api.post('/api/v1/auth/users', data, { signal }).then((r) => r.data),

  updateUser: (id: string, data: Record<string, unknown>, signal?: AbortSignal) =>
    api.patch(`/api/v1/auth/users/${id}`, data, { signal }).then((r) => r.data),

  deleteUser: (id: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/auth/users/${id}`, { signal }).then((r) => r.data),

  setPassword: (id: string, data: Record<string, unknown>, signal?: AbortSignal) =>
    api.post(`/api/v1/auth/users/${id}/password`, data, { signal }).then((r) => r.data),

  // Two-factor authentication (TOTP) for the signed-in user
  mfaStatus: (signal?: AbortSignal) =>
    api.get<{ enabled: boolean; recovery_codes_left: number }>('/api/v1/auth/mfa', { signal }).then((r) => r.data),

  mfaSetup: (signal?: AbortSignal) =>
    api.post<{ secret: string; otpauth_uri: string; qr_svg: string }>('/api/v1/auth/mfa/setup', null, { signal }).then((r) => r.data),

  mfaEnable: (code: string, signal?: AbortSignal) =>
    api.post<{ recovery_codes: string[] }>('/api/v1/auth/mfa/enable', { code }, { signal }).then((r) => r.data),

  mfaDisable: (data: { password: string; code: string }, signal?: AbortSignal) =>
    api.post('/api/v1/auth/mfa/disable', data, { signal }).then((r) => r.data),

  mfaRecoveryCodes: (data: { password: string; code: string }, signal?: AbortSignal) =>
    api.post<{ recovery_codes: string[] }>('/api/v1/auth/mfa/recovery-codes', data, { signal }).then((r) => r.data),

  mfaAdminReset: (userId: string, signal?: AbortSignal) =>
    api.post(`/api/v1/auth/users/${userId}/mfa/reset`, null, { signal }).then((r) => r.data),

  // Auth API keys (different from /api/v1/keys)
  authApiKeys: (signal?: AbortSignal) =>
    api.get('/api/v1/auth/api-keys', { signal }).then((r) => r.data),

  authApiKeysMine: (signal?: AbortSignal) =>
    api.get('/api/v1/auth/api-keys/mine', { signal }).then((r) => r.data),

  createAuthApiKey: (data: Record<string, unknown>, signal?: AbortSignal) =>
    api.post('/api/v1/auth/api-keys', data, { signal }).then((r) => r.data),

  revokeAuthApiKey: (id: string, signal?: AbortSignal) =>
    api.post(`/api/v1/auth/api-keys/${id}/revoke`, null, { signal }).then((r) => r.data),

  deleteAuthApiKey: (id: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/auth/api-keys/${id}`, { signal }).then((r) => r.data),

  // SSO providers
  ssoProviders: (signal?: AbortSignal) =>
    api.get('/api/v1/auth/sso/providers/all', { signal }).then((r) => r.data),

  createSsoProvider: (data: Record<string, unknown>, signal?: AbortSignal) =>
    api.post('/api/v1/auth/sso/providers', data, { signal }).then((r) => r.data),

  updateSsoProvider: (id: string, data: Record<string, unknown>, signal?: AbortSignal) =>
    api.patch(`/api/v1/auth/sso/providers/${id}`, data, { signal }).then((r) => r.data),

  deleteSsoProvider: (id: string, signal?: AbortSignal) =>
    api.delete(`/api/v1/auth/sso/providers/${id}`, { signal }).then((r) => r.data),
};

/* ── Frontend Data API (aggregated dashboard endpoints) ────── */

export const frontendDataApi = {
  moduleHealth: (metrics: Record<string, unknown>[], signal?: AbortSignal) =>
    api.post('/api/v1/frontend/module-health', { metrics }, { signal }).then((r) => r.data),

  timeline: (body: { events: Record<string, unknown>[]; bucket_seconds?: number; start?: number; end?: number; event_type?: string; page?: number; page_size?: number }, signal?: AbortSignal) =>
    api.post('/api/v1/frontend/timeline', body, { signal }).then((r) => r.data),

  resultsFilter: (body: { results: Record<string, unknown>[] } & Record<string, unknown>, signal?: AbortSignal) =>
    api.post('/api/v1/frontend/results/filter', body, { signal }).then((r) => r.data),

  threatMap: (points: Record<string, unknown>[], precision?: number, signal?: AbortSignal) =>
    api.post('/api/v1/frontend/threat-map', { points, precision }, { signal }).then((r) => r.data),

  scanDiff: (body: { added?: Record<string, unknown>[]; removed?: Record<string, unknown>[]; changed?: Record<string, unknown>[]; unchanged_count?: number }, signal?: AbortSignal) =>
    api.post('/api/v1/frontend/scan-diff', body, { signal }).then((r) => r.data),

  facets: (signal?: AbortSignal) =>
    api.get('/api/v1/frontend/facets', { signal }).then((r) => r.data),
};

/* ── Rate Limits API ───────────────────────────────────────── */

export const rateLimitApi = {
  list: (signal?: AbortSignal) =>
    api.get('/api/v1/rate-limits', { signal }).then((r) => r.data),

  stats: (signal?: AbortSignal) =>
    api.get('/api/v1/rate-limits/stats', { signal }).then((r) => r.data),

  tiers: (signal?: AbortSignal) =>
    api.get('/api/v1/rate-limits', { signal }).then((r) => r.data.tiers),

  endpointOverrides: (signal?: AbortSignal) =>
    api.get('/api/v1/rate-limits', { signal }).then((r) => r.data.endpoint_overrides),

  reset: (signal?: AbortSignal) =>
    api.post('/api/v1/rate-limits/stats/reset', null, { signal }).then((r) => r.data),
};
