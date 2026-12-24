import { Routes, Route, Navigate, useLocation, useNavigate, Link } from 'react-router-dom';
import { lazy, Suspense, useEffect } from 'react';
import Layout from './components/Layout';
import { useAuthStore } from './lib/auth';
import { clearReturnPath, readReturnPath } from './lib/returnPath';
import ErrorBoundary from './components/ErrorBoundary';

// Core pages (eagerly loaded — most visited)
import DashboardPage from './pages/Dashboard';
import ScansPage from './pages/Scans';
import LoginPage from './pages/Login';

// Secondary pages (lazy loaded for reduced initial bundle)
const ScanDetailPage = lazy(() => import('./pages/ScanDetail'));
const NewScanPage = lazy(() => import('./pages/NewScan'));
const SettingsPage = lazy(() => import('./pages/Settings'));
const AIConnectionsPage = lazy(() => import('./pages/AIConnections'));
const WorkspacesPage = lazy(() => import('./pages/Workspaces'));
const ModulesPage = lazy(() => import('./pages/Modules'));
const DocumentationPage = lazy(() => import('./pages/Documentation'));
const ApiKeysPage = lazy(() => import('./pages/ApiKeys'));
const AccountPage = lazy(() => import('./pages/Account'));
const SchedulesPage = lazy(() => import('./pages/Schedules'));
const MonitoringPage = lazy(() => import('./pages/Monitoring'));
const NotificationsPage = lazy(() => import('./pages/Notifications'));
const AgentsPage = lazy(() => import('./pages/Agents'));

function LazyFallback() {
  return (
    <div className="flex items-center justify-center h-64">
      <div className="animate-spin h-8 w-8 border-2 border-spider-500 border-t-transparent rounded-full" />
    </div>
  );
}

/**
 * Auth-aware route guard. When auth is required and the user is not
 * authenticated, redirects to /login. When auth is optional (default),
 * all routes are accessible.
 */
function RequireAuth({ children }: { children: React.ReactNode }) {
  const { isAuthenticated, authRequired, isLoading } = useAuthStore();
  const location = useLocation();

  if (isLoading) {
    return <LazyFallback />;
  }

  if (authRequired && !isAuthenticated) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  return <>{children}</>;
}

/**
 * Permission-aware route guard.  Redirects to "/" when the current user
 * lacks the required permission.  Falls through silently when auth is
 * not enforced (authRequired === false) so development isn't impacted.
 */
function RequirePermission({ permission, children }: { permission: string; children: React.ReactNode }) {
  const { hasPermission, authRequired, isLoading } = useAuthStore();

  // Don't render protected content until auth status has resolved, otherwise a
  // permission-gated page could flash before authRequired/permissions are known.
  if (isLoading) {
    return <LazyFallback />;
  }

  if (authRequired && !hasPermission(permission)) {
    return <Navigate to="/" replace />;
  }

  return <>{children}</>;
}

export default function App() {
  const { fetchAuthStatus, fetchCurrentUser, setTokensFromUrl, accessToken } = useAuthStore();

  const navigate = useNavigate();

  // On mount: check for SSO tokens in URL, load auth status & current user
  useEffect(() => {
    if (setTokensFromUrl()) {
      // back from an identity provider: open the page that asked for the sign-in
      navigate(readReturnPath(), { replace: true });
      clearReturnPath();
    }
    fetchAuthStatus();
    // eslint-disable-next-line react-hooks/exhaustive-deps -- once, when the interface loads
  }, []);

  // Fetch current user when access token changes
  useEffect(() => {
    if (accessToken) {
      fetchCurrentUser();
    }
  }, [accessToken, fetchCurrentUser]);

  return (
    <ErrorBoundary>
    <Routes>
      {/* Login page — always accessible */}
      <Route path="/login" element={<LoginPage />} />

      {/* Protected routes */}
      <Route path="/" element={<RequireAuth><Layout /></RequireAuth>}>
        {/* Dashboard / overview */}
        <Route index element={<DashboardPage />} />

        {/* Scans — matches CherryPy: /scanlist, /newscan, /scaninfo?id= */}
        <Route path="scans" element={<ScansPage />} />
        <Route path="scans/new" element={<Suspense fallback={<LazyFallback />}><NewScanPage /></Suspense>} />
        <Route path="scans/:scanId" element={<Suspense fallback={<LazyFallback />}><ScanDetailPage /></Suspense>} />

        {/* Workspaces — matches CherryPy: /workspaces, /workspacedetails */}
        <Route path="workspaces/:workspaceId?" element={<Suspense fallback={<LazyFallback />}><WorkspacesPage /></Suspense>} />

        {/* Modules — browse & manage all loaded modules */}
        <Route path="modules" element={<Suspense fallback={<LazyFallback />}><ModulesPage /></Suspense>} />

        {/* Documentation — matches CherryPy: /documentation */}
        <Route path="documentation" element={<Suspense fallback={<LazyFallback />}><DocumentationPage /></Suspense>} />

        {/* Settings — matches CherryPy: /opts */}
        <Route path="settings" element={<Suspense fallback={<LazyFallback />}><SettingsPage /></Suspense>} />

        {/* Data Source Credentials — third-party API keys/tokens for scan modules */}
        {/* Moved: module API keys are now edited on the Modules page. */}
        <Route path="credentials" element={<Navigate to="/modules" replace />} />

        {/* AI Connections — the LLM provider for AI reports and RAG analysis */}
        <Route path="ai-connections" element={<Suspense fallback={<LazyFallback />}><AIConnectionsPage /></Suspense>} />

        {/* Schedules — recurring scan management */}
        <Route path="schedules" element={<Suspense fallback={<LazyFallback />}><SchedulesPage /></Suspense>} />

        {/* Monitoring — watched domains and what changed on them */}
        <Route path="monitoring" element={<Suspense fallback={<LazyFallback />}><MonitoringPage /></Suspense>} />

        {/* Notifications — where messages go, which events send one, and what was sent */}
        <Route path="notifications" element={<Suspense fallback={<LazyFallback />}><NotificationsPage /></Suspense>} />

        {/* AI Agents — agent status and metrics */}
        <Route path="agents" element={<Suspense fallback={<LazyFallback />}><AgentsPage /></Suspense>} />

        {/* Account: the signed-in user's own sign-in security (two-factor authentication) */}
        <Route path="account" element={<Suspense fallback={<LazyFallback />}><AccountPage /></Suspense>} />

        {/* Access Tokens — SpiderFoot's own REST API auth, not module credentials (admin only) */}
        <Route path="api-keys" element={<RequirePermission permission="system:admin"><Suspense fallback={<LazyFallback />}><ApiKeysPage /></Suspense></RequirePermission>} />

        {/* Moved: tabs in Settings, for administrators */}
        <Route path="users" element={<Navigate to="/settings?tab=users" replace />} />
        <Route path="sso-settings" element={<Navigate to="/settings?tab=sso" replace />} />

        {/* CherryPy URL redirects for backward compatibility */}
        <Route path="newscan" element={<Navigate to="/scans/new" replace />} />
        <Route path="opts" element={<Navigate to="/settings" replace />} />
        <Route path="index" element={<Navigate to="/" replace />} />

        {/* 404 catch-all */}
        <Route path="*" element={
          <div className="flex flex-col items-center justify-center h-64 text-center">
            <p className="text-6xl font-bold text-dark-600 mb-4">404</p>
            <p className="text-lg text-dark-400 mb-6">Page not found</p>
            <Link
              to="/"
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg bg-spider-600 text-white hover:bg-spider-500 transition-colors"
            >
              Back to Dashboard
            </Link>
          </div>
        } />
      </Route>
    </Routes>
    </ErrorBoundary>
  );
}
