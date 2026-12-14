import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { Eye, EyeOff, LogIn, AlertCircle, ShieldAlert } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';

export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = location.state?.from?.pathname || '/';

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    if (!email.trim() || !password) {
      setError('Please enter both your analyst email/username and password.');
      return;
    }
    setSubmitting(true);
    try {
      await login({ identifier: email.trim(), password });
      navigate(from, { replace: true });
    } catch (err) {
      setError(err.friendlyMessage || 'Invalid credentials.');
    } finally {
      setSubmitting(false);
    }
  };

  const fillDemoCredentials = () => {
    setEmail('analyst@aegispulse.local');
    setPassword('Analyst@2026!');
  };

  return (
    <div>
      <div className="mb-6">
        <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 font-mono text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
          <ShieldAlert className="h-3.5 w-3.5" /> Authorized SOC Access
        </span>
        <h2 className="mt-3 text-2xl font-bold text-white">Analyst Sign In</h2>
        <p className="mt-1 text-xs text-slate-400">
          Authenticate to access threat telemetry, analyzers, and incident response queues.
        </p>
      </div>

      {error && (
        <div className="mb-4 flex items-start gap-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="mb-1.5 block text-xs font-medium text-slate-300">
            Email or Username
          </label>
          <input
            type="text"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="analyst@aegispulse.local"
            className="soc-input"
            autoComplete="username"
          />
        </div>

        <div>
          <label className="mb-1.5 block text-xs font-medium text-slate-300">Password</label>
          <div className="relative">
            <input
              type={showPass ? 'text' : 'password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••••••"
              className="soc-input pr-10"
              autoComplete="current-password"
            />
            <button
              type="button"
              onClick={() => setShowPass((v) => !v)}
              className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-cyan-400"
            >
              {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>
        </div>

        <button type="submit" disabled={submitting} className="soc-btn-primary w-full py-2.5">
          <LogIn className="h-4 w-4" />
          {submitting ? 'Authenticating...' : 'Sign In to SOC Console'}
        </button>
      </form>

      <div className="mt-5 rounded-lg border border-cyan-500/20 bg-[#060e20] p-3.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <p className="font-semibold text-slate-200">Demo Seeded SOC Analyst</p>
            <p className="mt-0.5 font-mono text-[11px] text-slate-400">
              analyst@aegispulse.local / Analyst@2026!
            </p>
          </div>
          <button
            type="button"
            onClick={fillDemoCredentials}
            className="rounded-md border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-semibold text-cyan-300 hover:bg-cyan-500/20"
          >
            Auto-fill
          </button>
        </div>
      </div>

      <p className="mt-6 text-center text-xs text-slate-400">
        Need a new analyst account?{' '}
        <Link to="/register" className="font-semibold text-cyan-400 hover:text-cyan-300">
          Register Analyst Account
        </Link>
      </p>
    </div>
  );
}
