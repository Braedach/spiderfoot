/**
 * SpiderFoot Login Page
 *
 * Supports local username/password, LDAP, OAuth2 and SAML SSO.
 * Displays available SSO providers fetched from the auth status endpoint.
 */
import { useState, useEffect } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useAuthStore, SSOProvider } from '../lib/auth';
import { clearReturnPath, readReturnPath, safePath, saveReturnPath } from '../lib/returnPath';
import {
  LogIn,
  Eye,
  EyeOff,
  Server,
  Globe,
  KeyRound,
  AlertCircle,
} from 'lucide-react';
import { clsx } from 'clsx';

export default function LoginPage() {
  const navigate = useNavigate();
  const { state } = useLocation();
  /* Signing in opens the page that was asked for, so a link still works for someone who is signed out. */
  const [returnPath] = useState(() => (state?.from ? safePath(state.from.pathname + state.from.search) : readReturnPath()));
  const {
    login,
    loginMfa,
    mfaToken,
    cancelMfa,
    ldapLogin,
    isAuthenticated,
    ssoProviders,
    fetchAuthStatus,
    setTokensFromUrl,
    error,
    clearError,
  } = useAuthStore();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loginMethod, setLoginMethod] = useState<'local' | 'ldap'>('local');
  const [selectedLdapProvider, setSelectedLdapProvider] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [mfaCode, setMfaCode] = useState('');

  // Check for SSO callback tokens in URL
  useEffect(() => {
    setTokensFromUrl();
  }, [setTokensFromUrl]);

  // Fetch auth status for SSO providers
  useEffect(() => {
    fetchAuthStatus();
  }, [fetchAuthStatus]);

  // Redirect if already authenticated
  useEffect(() => {
    if (isAuthenticated) {
      clearReturnPath();
      navigate(returnPath, { replace: true });
    }
  }, [isAuthenticated, navigate, returnPath]);

  const ldapProviders = ssoProviders.filter(
    (p: SSOProvider) => p.protocol === 'ldap' && p.enabled
  );
  const redirectProviders = ssoProviders.filter(
    (p: SSOProvider) => (p.protocol === 'oauth2' || p.protocol === 'saml') && p.enabled
  );

  const handleLocalLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    clearError();
    try {
      if ((await login(username, password)) === 'ok') navigate(returnPath, { replace: true });
    } catch {
      // Error is set in store
    } finally {
      setSubmitting(false);
    }
  };

  const handleMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    clearError();
    try {
      await loginMfa(mfaCode.trim());
      navigate(returnPath, { replace: true });
    } catch {
      setMfaCode('');
    } finally {
      setSubmitting(false);
    }
  };

  const handleLdapLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedLdapProvider) return;
    setSubmitting(true);
    clearError();
    try {
      await ldapLogin(selectedLdapProvider, username, password);
      navigate(returnPath, { replace: true });
    } catch {
      // Error is set in store
    } finally {
      setSubmitting(false);
    }
  };

  const handleRedirectLogin = (provider: SSOProvider) => {
    saveReturnPath(returnPath);
    window.location.href = provider.protocol === 'saml'
      ? `/api/v1/auth/sso/saml/login/${provider.id}`
      : `/api/v1/auth/sso/oauth2/login/${provider.id}`;
  };

  // URL error from SSO callback — sanitize to known error codes only
  const SSO_ERROR_MAP: Record<string, string> = {
    access_denied: 'Access denied by identity provider.',
    invalid_request: 'Invalid authentication request.',
    server_error: 'Identity provider encountered an error.',
    temporarily_unavailable: 'Identity provider is temporarily unavailable.',
    unauthorized_client: 'Client is not authorized for this operation.',
    auth_failed: 'Authentication failed. Please try again.',
    saml_unavailable: 'This sign-in service is not available right now. Sign in with your SpiderFoot password, or ask an administrator.',
    saml_expired: 'That sign-in took too long or was already used. Please try again.',
    saml_refused: 'The answer from the sign-in service was not accepted. An administrator can find the reason in the API log.',
    saml_browser: 'The sign-in ended in another browser or at another address than it started. Open SpiderFoot at its usual address and try again.',
    saml_account: 'Your account may not sign in here. Please ask an administrator.',
  };
  const rawUrlError = new URLSearchParams(window.location.search).get('error');
  const urlError = rawUrlError ? (SSO_ERROR_MAP[rawUrlError] ?? 'Authentication failed. Please try again.') : null;

  return (
    <div className="min-h-screen bg-dark-950 flex items-center justify-center p-4">
      <div className="w-full max-w-md">
        {/* Logo & title */}
        <div className="text-center mb-8">
          <div className="flex items-center justify-center gap-3 mb-4">
            <img src="/spiderfoot-icon.png" alt="SpiderFoot" className="h-12 w-12" />
            <h1 className="text-3xl font-bold text-foreground">SpiderFoot</h1>
          </div>
          <p className="text-dark-400 text-sm">OSINT Automation Platform</p>
        </div>

        {/* Login card */}
        <div className="bg-dark-900 border border-dark-700 rounded-xl p-6 shadow-2xl">
          {/* Error display */}
          {(error || urlError) && (
            <div className="mb-4 p-3 bg-red-500/10 border border-red-500/30 rounded-lg flex items-start gap-2">
              <AlertCircle className="h-5 w-5 text-red-400 mt-0.5 flex-shrink-0" />
              <p className="text-sm text-red-400">{error || urlError}</p>
            </div>
          )}

          {/* Login method tabs */}
          {ldapProviders.length > 0 && (
            <div className="flex mb-6 bg-dark-800 rounded-lg p-1">
              <button
                className={clsx(
                  'flex-1 py-2 px-3 text-sm font-medium rounded-md transition-colors flex items-center justify-center gap-1.5',
                  loginMethod === 'local'
                    ? 'bg-dark-700 text-foreground'
                    : 'text-dark-400 hover:text-dark-300'
                )}
                onClick={() => { setLoginMethod('local'); clearError(); }}
              >
                <KeyRound className="h-4 w-4" />
                Local
              </button>
              <button
                className={clsx(
                  'flex-1 py-2 px-3 text-sm font-medium rounded-md transition-colors flex items-center justify-center gap-1.5',
                  loginMethod === 'ldap'
                    ? 'bg-dark-700 text-foreground'
                    : 'text-dark-400 hover:text-dark-300'
                )}
                onClick={() => { setLoginMethod('ldap'); clearError(); }}
              >
                <Server className="h-4 w-4" />
                LDAP
              </button>
            </div>
          )}

          {/* Second step of a two-factor sign-in */}
          {mfaToken && (
            <form onSubmit={handleMfa} className="space-y-4">
              <div>
                <label htmlFor="mfa-code" className="block text-sm font-medium text-dark-300 mb-1.5">
                  Code from your authenticator app
                </label>
                <input
                  id="mfa-code"
                  type="text"
                  inputMode="text"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  className="w-full px-3 py-2.5 bg-dark-800 border border-dark-600 rounded-lg text-foreground placeholder-dark-500 focus:outline-none focus:border-spider-500 focus:ring-1 focus:ring-spider-500 transition-colors font-mono tracking-widest"
                  placeholder="123456"
                  autoFocus
                  autoComplete="one-time-code"
                  required
                  minLength={6}
                  maxLength={20}
                />
                <p className="text-xs text-dark-500 mt-1.5">
                  Lost your phone? Enter one of your recovery codes instead.
                </p>
              </div>
              <button
                type="submit"
                disabled={submitting || mfaCode.trim().length < 6}
                className="w-full py-2.5 bg-spider-600 hover:bg-spider-500 disabled:bg-dark-700 disabled:text-dark-500 text-white font-medium rounded-lg transition-colors flex items-center justify-center gap-2"
              >
                {submitting ? (
                  <div className="animate-spin h-4 w-4 border-2 border-white border-t-transparent rounded-full" />
                ) : (
                  <KeyRound className="h-4 w-4" />
                )}
                Verify
              </button>
              <button
                type="button"
                onClick={() => { cancelMfa(); setMfaCode(''); setPassword(''); }}
                className="w-full text-sm text-dark-400 hover:text-dark-200"
              >
                Back to sign in
              </button>
            </form>
          )}

          {/* Local login form */}
          {!mfaToken && loginMethod === 'local' && (
            <form onSubmit={handleLocalLogin} className="space-y-4">
              <div>
                <label className="block text-sm font-medium text-dark-300 mb-1.5">
                  Username
                </label>
                <input
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full px-3 py-2.5 bg-dark-800 border border-dark-600 rounded-lg text-foreground placeholder-dark-500 focus:outline-none focus:border-spider-500 focus:ring-1 focus:ring-spider-500 transition-colors"
                  placeholder="Enter username"
                  autoFocus
                  autoComplete="username"
                  required
                  minLength={1}
                />
              </div>
              <div>
                <label className="block text-sm font-medium text-dark-300 mb-1.5">
                  Password
                </label>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full px-3 py-2.5 bg-dark-800 border border-dark-600 rounded-lg text-foreground placeholder-dark-500 focus:outline-none focus:border-spider-500 focus:ring-1 focus:ring-spider-500 transition-colors pr-10"
                    placeholder="Enter password"
                    autoComplete="current-password"
                    required
                    minLength={1}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-dark-500 hover:text-dark-300"
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
              <button
                type="submit"
                disabled={submitting || !username || !password}
                className="w-full py-2.5 bg-spider-600 hover:bg-spider-500 disabled:bg-dark-700 disabled:text-dark-500 text-white font-medium rounded-lg transition-colors flex items-center justify-center gap-2"
              >
                {submitting ? (
                  <div className="animate-spin h-4 w-4 border-2 border-white border-t-transparent rounded-full" />
                ) : (
                  <LogIn className="h-4 w-4" />
                )}
                Sign In
              </button>
            </form>
          )}

          {/* LDAP login form */}
          {loginMethod === 'ldap' && (
            <form onSubmit={handleLdapLogin} className="space-y-4">
              <div>
                <label className="block text-sm font-medium text-dark-300 mb-1.5">
                  LDAP Provider
                </label>
                <select
                  value={selectedLdapProvider}
                  onChange={(e) => setSelectedLdapProvider(e.target.value)}
                  className="w-full px-3 py-2.5 bg-dark-800 border border-dark-600 rounded-lg text-foreground focus:outline-none focus:border-spider-500 focus:ring-1 focus:ring-spider-500 transition-colors"
                >
                  <option value="">Select provider...</option>
                  {ldapProviders.map((p: SSOProvider) => (
                    <option key={p.id} value={p.id}>{p.name}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-sm font-medium text-dark-300 mb-1.5">
                  Username
                </label>
                <input
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full px-3 py-2.5 bg-dark-800 border border-dark-600 rounded-lg text-foreground placeholder-dark-500 focus:outline-none focus:border-spider-500 focus:ring-1 focus:ring-spider-500 transition-colors"
                  placeholder="LDAP username"
                  autoComplete="username"
                />
              </div>
              <div>
                <label className="block text-sm font-medium text-dark-300 mb-1.5">
                  Password
                </label>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full px-3 py-2.5 bg-dark-800 border border-dark-600 rounded-lg text-foreground placeholder-dark-500 focus:outline-none focus:border-spider-500 focus:ring-1 focus:ring-spider-500 transition-colors pr-10"
                    placeholder="LDAP password"
                    autoComplete="current-password"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-dark-500 hover:text-dark-300"
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
              <button
                type="submit"
                disabled={submitting || !username || !password || !selectedLdapProvider}
                className="w-full py-2.5 bg-spider-600 hover:bg-spider-500 disabled:bg-dark-700 disabled:text-dark-500 text-white font-medium rounded-lg transition-colors flex items-center justify-center gap-2"
              >
                {submitting ? (
                  <div className="animate-spin h-4 w-4 border-2 border-white border-t-transparent rounded-full" />
                ) : (
                  <Server className="h-4 w-4" />
                )}
                Sign In with LDAP
              </button>
            </form>
          )}

          {/* SSO divider */}
          {redirectProviders.length > 0 && (
            <div className="mt-6">
              <div className="relative">
                <div className="absolute inset-0 flex items-center">
                  <div className="w-full border-t border-dark-700" />
                </div>
                <div className="relative flex justify-center text-xs">
                  <span className="bg-dark-900 px-2 text-dark-500 uppercase tracking-wider">
                    or continue with
                  </span>
                </div>
              </div>

              <div className="mt-4 space-y-2">
                {redirectProviders.map((p: SSOProvider) => (
                  <button
                    key={p.id}
                    onClick={() => handleRedirectLogin(p)}
                    className="w-full py-2.5 bg-dark-800 hover:bg-dark-700 border border-dark-600 text-foreground font-medium rounded-lg transition-colors flex items-center justify-center gap-2"
                  >
                    <Globe className="h-4 w-4 text-blue-400" />
                    {p.name}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <p className="text-center text-dark-600 text-xs mt-6">
          SpiderFoot OSINT Platform — Secure Access
        </p>
      </div>
    </div>
  );
}
