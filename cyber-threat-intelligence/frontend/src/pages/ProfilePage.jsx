import { useEffect, useState } from 'react';
import { UserCircle, KeyRound, CheckCircle2, AlertCircle, Shield } from 'lucide-react';
import api from '../services/api';
import { useAuth } from '../hooks/useAuth';
import { formatTimestamp } from '../services/exportUtils';

export function ProfilePage() {
  const { user, updateUserLocal } = useAuth();
  const [fullName, setFullName] = useState(user?.full_name || '');
  const [role, setRole] = useState(user?.role || 'SOC Analyst');

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');

  const [auditLogs, setAuditLogs] = useState([]);
  const [feedback, setFeedback] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    api
      .get('/auth/activity')
      .then(({ data }) => setAuditLogs(data.logs || []))
      .catch(() => setAuditLogs([]));
  }, []);

  const handleProfileSave = async (e) => {
    e.preventDefault();
    setError('');
    setFeedback('');
    try {
      const { data } = await api.patch('/auth/profile', {
        full_name: fullName.trim(),
        role,
      });
      updateUserLocal(data.user);
      setFeedback('Analyst profile updated successfully.');
    } catch (err) {
      setError(err.friendlyMessage || 'Unable to update profile.');
    }
  };

  const handlePasswordChange = async (e) => {
    e.preventDefault();
    setError('');
    setFeedback('');
    if (newPassword.length < 8) {
      setError('New password must be at least 8 characters long.');
      return;
    }
    try {
      await api.post('/auth/change-password', {
        current_password: currentPassword,
        new_password: newPassword,
      });
      setCurrentPassword('');
      setNewPassword('');
      setFeedback('Password updated securely.');
    } catch (err) {
      setError(err.friendlyMessage || 'Password change failed.');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-slate-900 dark:text-white sm:text-2xl">
          Analyst Profile &amp; Security Activity
        </h2>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Manage your analyst credentials, role details, and personal audit history.
        </p>
      </div>

      {feedback && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-4 text-xs text-emerald-300">
          <CheckCircle2 className="h-4 w-4" />
          <span>{feedback}</span>
        </div>
      )}
      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 p-4 text-xs text-rose-300">
          <AlertCircle className="h-4 w-4" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="soc-panel p-5">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
            <UserCircle className="h-4 w-4 text-cyan-400" /> Profile Details
          </h3>
          <form onSubmit={handleProfileSave} className="mt-4 space-y-3.5">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Username</label>
              <input value={user?.username || ''} disabled className="soc-input opacity-70" />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Email</label>
              <input value={user?.email || ''} disabled className="soc-input opacity-70" />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Full Name</label>
              <input
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="soc-input"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Role</label>
              <select value={role} onChange={(e) => setRole(e.target.value)} className="soc-input">
                <option value="SOC Analyst">SOC Analyst (Tier 1)</option>
                <option value="Threat Intel Analyst">Threat Intel Analyst (Tier 2)</option>
                <option value="Incident Responder">Incident Responder</option>
                <option value="Admin">SOC Administrator</option>
              </select>
            </div>
            <button type="submit" className="soc-btn-primary text-xs">
              Save Profile Changes
            </button>
          </form>
        </div>

        <div className="soc-panel p-5">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
            <KeyRound className="h-4 w-4 text-cyan-400" /> Change Password
          </h3>
          <form onSubmit={handlePasswordChange} className="mt-4 space-y-3.5">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Current Password</label>
              <input
                type="password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="soc-input"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">New Password (min 8 chars)</label>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="soc-input"
              />
            </div>
            <button type="submit" className="soc-btn-primary text-xs">
              Update Password
            </button>
          </form>
        </div>
      </div>

      {/* Personal Audit Log */}
      <div className="soc-panel overflow-hidden">
        <div className="flex items-center gap-2 border-b border-slate-200/20 px-5 py-3.5">
          <Shield className="h-4 w-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
            Recent Account Audit Logs
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200/20 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-4 py-2.5">Action</th>
                <th className="px-4 py-2.5">Target</th>
                <th className="px-4 py-2.5">Details</th>
                <th className="px-4 py-2.5">IP</th>
                <th className="px-4 py-2.5">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/10">
              {auditLogs.map((log) => (
                <tr key={log.id}>
                  <td className="px-4 py-2.5 font-mono font-semibold text-cyan-400">{log.action}</td>
                  <td className="px-4 py-2.5 font-mono">{log.resource_type}</td>
                  <td className="px-4 py-2.5 text-slate-400">{log.details}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-400">{log.ip_address}</td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">
                    {formatTimestamp(log.created_at)}
                  </td>
                </tr>
              ))}
              {auditLogs.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-400">
                    No activity logged yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
