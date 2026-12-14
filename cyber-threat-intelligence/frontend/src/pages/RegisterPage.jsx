import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { UserPlus, AlertCircle, CheckCircle2 } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';

export function RegisterPage() {
  const { register } = useAuth();
  const navigate = useNavigate();

  const [form, setForm] = useState({
    full_name: '',
    username: '',
    email: '',
    password: '',
    confirm_password: '',
    role: 'SOC Analyst',
  });
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const update = (field) => (e) => setForm((f) => ({ ...f, [field]: e.target.value }));

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    if (!form.full_name.trim() || !form.username.trim() || !form.email.trim()) {
      setError('All profile fields are required.');
      return;
    }
    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(form.username.trim())) {
      setError('Username must be 3-32 characters (letters, numbers, _, ., -).');
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(form.email.trim())) {
      setError('Please enter a valid email address.');
      return;
    }
    if (form.password.length < 8) {
      setError('Password must be at least 8 characters long.');
      return;
    }
    if (form.password !== form.confirm_password) {
      setError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      await register({
        full_name: form.full_name.trim(),
        username: form.username.trim(),
        email: form.email.trim(),
        password: form.password,
        role: form.role,
      });
      navigate('/', { replace: true });
    } catch (err) {
      setError(err.friendlyMessage || 'Registration failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div>
      <div className="mb-5">
        <h2 className="text-2xl font-bold text-white">Register SOC Analyst</h2>
        <p className="mt-1 text-xs text-slate-400">
          Create your analyst credentials to access the monitoring platform.
        </p>
      </div>

      {error && (
        <div className="mb-4 flex items-start gap-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-3.5">
        <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Full Name</label>
            <input
              type="text"
              value={form.full_name}
              onChange={update('full_name')}
              placeholder="Aarav Sharma"
              className="soc-input"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Username</label>
            <input
              type="text"
              value={form.username}
              onChange={update('username')}
              placeholder="asharma_soc"
              className="soc-input"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Email Address</label>
            <input
              type="email"
              value={form.email}
              onChange={update('email')}
              placeholder="analyst@organization.edu"
              className="soc-input"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Analyst Role</label>
            <select value={form.role} onChange={update('role')} className="soc-input">
              <option value="SOC Analyst">SOC Analyst (Tier 1)</option>
              <option value="Threat Intel Analyst">Threat Intel Analyst (Tier 2)</option>
              <option value="Incident Responder">Incident Responder</option>
            </select>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Password</label>
            <input
              type="password"
              value={form.password}
              onChange={update('password')}
              placeholder="Min 8 characters"
              className="soc-input"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">
              Confirm Password
            </label>
            <input
              type="password"
              value={form.confirm_password}
              onChange={update('confirm_password')}
              placeholder="Repeat password"
              className="soc-input"
            />
          </div>
        </div>

        <div className="flex items-center gap-2 text-[11px] text-slate-400">
          <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
          <span>Passwords are securely hashed using Werkzeug Scrypt/PBKDF2 in the database.</span>
        </div>

        <button type="submit" disabled={submitting} className="soc-btn-primary w-full py-2.5">
          <UserPlus className="h-4 w-4" />
          {submitting ? 'Creating Account...' : 'Create Analyst Account'}
        </button>
      </form>

      <p className="mt-5 text-center text-xs text-slate-400">
        Already registered?{' '}
        <Link to="/login" className="font-semibold text-cyan-400 hover:text-cyan-300">
          Sign In
        </Link>
      </p>
    </div>
  );
}
