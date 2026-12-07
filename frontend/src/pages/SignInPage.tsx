import { useState, type FormEvent } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';

import { ApiError, getMe, loginStep1, verifyMfaStep2, type AuthCredential } from '../api';
import { useAuth } from '../auth';

export function SignInPage() {
  const { session, notice, signIn } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as { from?: string } | null)?.from ?? '/scans';

  const [mode, setMode] = useState<'apikey' | 'password'>('apikey');
  const [apiKey, setApiKey] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [challengeToken, setChallengeToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (session) {
    return <Navigate to={from} replace />;
  }

  async function submitApiKey(e: FormEvent) {
    e.preventDefault();
    const trimmed = apiKey.trim();
    if (!trimmed) {
      setError('Enter your API key');
      return;
    }
    setBusy(true);
    setError(null);
    const cred: AuthCredential = { mode: 'apikey', token: trimmed };
    try {
      const profile = await getMe(cred);
      signIn(cred, profile);
      navigate(from, { replace: true });
    } catch (err) {
      const invalid = err instanceof ApiError && err.status === 401;
      setError(invalid ? 'Invalid API key' : (err as Error).message);
      setBusy(false);
    }
  }

  async function submitPassword(e: FormEvent) {
    e.preventDefault();
    if (!email.trim() || !password) {
      setError('Enter your email and password');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await loginStep1(email.trim(), password);
      setChallengeToken(res.challenge_token);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed');
    } finally {
      setBusy(false);
    }
  }

  async function submitMfa(e: FormEvent) {
    e.preventDefault();
    if (!challengeToken || !mfaCode.trim()) {
      setError('Enter the 6-digit MFA code');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await verifyMfaStep2(challengeToken, mfaCode.trim());
      const cred: AuthCredential = { mode: 'bearer', token: res.access_token };
      const profile = await getMe(cred);
      signIn(cred, profile);
      navigate(from, { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid MFA code');
      setBusy(false);
    }
  }

  return (
    <main className="signin" id="main">
      <div className="signin-card">
        <p className="brand">Mini Gauntlet</p>
        <h1>Sign in</h1>
        <div className="mode-tabs" role="tablist" aria-label="Sign-in method">
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'apikey'}
            className={mode === 'apikey' ? 'tab active' : 'tab'}
            onClick={() => {
              setMode('apikey');
              setError(null);
            }}
          >
            API key
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'password'}
            className={mode === 'password' ? 'tab active' : 'tab'}
            onClick={() => {
              setMode('password');
              setError(null);
              setChallengeToken(null);
            }}
          >
            Email &amp; MFA
          </button>
        </div>

        {notice && (
          <p className="notice" role="status">
            {notice}
          </p>
        )}

        {mode === 'apikey' && (
          <form onSubmit={(e) => void submitApiKey(e)} noValidate>
            <label htmlFor="api-key">API key</label>
            <input
              id="api-key"
              type="password"
              autoComplete="off"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
            />
            {error && (
              <p className="alert-error" role="alert">
                {error}
              </p>
            )}
            <button type="submit" className="primary" disabled={busy}>
              {busy ? 'Signing in…' : 'Sign in'}
            </button>
          </form>
        )}

        {mode === 'password' && !challengeToken && (
          <form onSubmit={(e) => void submitPassword(e)} noValidate>
            <label htmlFor="email">Email</label>
            <input
              id="email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
            <label htmlFor="password">Password</label>
            <input
              id="password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            {error && (
              <p className="alert-error" role="alert">
                {error}
              </p>
            )}
            <button type="submit" className="primary" disabled={busy}>
              {busy ? 'Checking…' : 'Continue'}
            </button>
          </form>
        )}

        {mode === 'password' && challengeToken && (
          <form onSubmit={(e) => void submitMfa(e)} noValidate>
            <p className="muted">Enter the 6-digit TOTP code for {email}.</p>
            <label htmlFor="mfa-code">MFA code</label>
            <input
              id="mfa-code"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              value={mfaCode}
              onChange={(e) => setMfaCode(e.target.value)}
            />
            {error && (
              <p className="alert-error" role="alert">
                {error}
              </p>
            )}
            <button type="submit" className="primary" disabled={busy}>
              {busy ? 'Verifying…' : 'Verify & sign in'}
            </button>
          </form>
        )}
      </div>
    </main>
  );
}
