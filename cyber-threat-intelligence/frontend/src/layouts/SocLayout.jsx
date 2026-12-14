import { useEffect, useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard,
  ShieldAlert,
  Globe,
  Link2,
  BrainCircuit,
  BellRing,
  BarChart3,
  FolderKanban,
  FileText,
  UserCircle,
  Settings,
  LogOut,
  Search,
  RefreshCw,
  Sun,
  Moon,
  Menu,
  X,
  ShieldCheck,
  Radio,
  Database,
} from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { useTheme } from '../hooks/useTheme';
import { useSocSettings } from '../hooks/useSocSettings';
import { NotificationCenter } from '../components/NotificationCenter';
import { GlobalSearchModal } from '../components/GlobalSearchModal';

const NAV_GROUPS = [
  {
    label: 'SOC Operations',
    items: [
      { to: '/', label: 'Main Dashboard', icon: LayoutDashboard, end: true },
      { to: '/threats', label: 'Threat Intelligence', icon: ShieldAlert },
      { to: '/alerts', label: 'Security Alerts', icon: BellRing },
      { to: '/incidents', label: 'Incident Management', icon: FolderKanban },
    ],
  },
  {
    label: 'Analyzers & AI',
    items: [
      { to: '/ip-analyzer', label: 'IP Reputation', icon: Globe },
      { to: '/url-analyzer', label: 'Malicious URL Analyzer', icon: Link2 },
      { to: '/ai-classifier', label: 'AI Threat Classifier', icon: BrainCircuit },
    ],
  },
  {
    label: 'Analytics & Governance',
    items: [
      { to: '/analytics', label: 'Threat Analytics', icon: BarChart3 },
      { to: '/reports', label: 'PDF Reports', icon: FileText },
      { to: '/profile', label: 'Analyst Profile', icon: UserCircle },
      { to: '/settings', label: 'SOC Settings', icon: Settings },
    ],
  },
];

export function SocLayout() {
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const {
    apiStatus,
    refreshInterval,
    lastUpdated,
    refreshSystemStatus,
    unreadAlertsCount,
  } = useSocSettings();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const navigate = useNavigate();

  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen(true);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const handleGlobalRefresh = async () => {
    setRefreshing(true);
    await refreshSystemStatus();
    window.dispatchEvent(new Event('soc:manual-refresh'));
    setTimeout(() => setRefreshing(false), 350);
  };

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const hasLiveProvider =
    apiStatus?.providers?.virustotal ||
    apiStatus?.providers?.abuseipdb ||
    apiStatus?.providers?.alienvault_otx;

  const sidebarContent = (
    <div className="flex h-full flex-col">
      {/* Brand */}
      <div className="flex items-center justify-between border-b border-slate-200/20 px-4 py-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-400/40 bg-gradient-to-br from-cyan-500/25 to-blue-600/20 text-cyan-400 shadow-glow-cyan">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-sm font-bold tracking-wide text-slate-900 dark:text-white">
              AEGIS<span className="text-cyan-400">PULSE</span>
            </h1>
            <p className="font-mono text-[10px] uppercase tracking-widest text-slate-400">
              SOC Intelligence v1.0
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setSidebarOpen(false)}
          className="rounded-md p-1 text-slate-400 hover:text-white lg:hidden"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      {/* Navigation */}
      <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-4">
        {NAV_GROUPS.map((group) => (
          <div key={group.label}>
            <p className="mb-2 px-2.5 font-mono text-[10px] font-semibold uppercase tracking-widest text-slate-400 dark:text-slate-500">
              {group.label}
            </p>
            <div className="space-y-1">
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.end}
                    onClick={() => setSidebarOpen(false)}
                    className={({ isActive }) =>
                      `flex items-center justify-between rounded-lg px-3 py-2 text-xs font-medium transition-all ${
                        isActive
                          ? 'border border-cyan-500/35 bg-cyan-500/15 text-cyan-600 shadow-glow-cyan dark:text-cyan-300'
                          : 'border border-transparent text-slate-600 hover:bg-slate-200/60 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-cyan-500/10 dark:hover:text-white'
                      }`
                    }
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon className="h-4 w-4 shrink-0" />
                      {item.label}
                    </span>
                    {item.to === '/alerts' && unreadAlertsCount > 0 && (
                      <span className="rounded-full bg-rose-500/20 px-1.5 py-0.5 font-mono text-[10px] font-bold text-rose-400">
                        {unreadAlertsCount}
                      </span>
                    )}
                  </NavLink>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      {/* Sidebar Footer: User & API Mode */}
      <div className="border-t border-slate-200/20 p-3 space-y-2.5">
        <div className="rounded-lg border border-slate-200/30 bg-slate-100/70 px-3 py-2 dark:border-cyan-500/20 dark:bg-[#071024]">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              Telemetry Feed
            </span>
            {hasLiveProvider ? (
              <span className="inline-flex items-center gap-1 font-mono text-[10px] font-semibold text-emerald-400">
                <Radio className="h-3 w-3 animate-pulse" /> LIVE API
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 font-mono text-[10px] font-semibold text-amber-400">
                <Database className="h-3 w-3" /> DEMO MODE
              </span>
            )}
          </div>
          <p className="mt-1 truncate text-[11px] text-slate-500 dark:text-slate-400">
            {hasLiveProvider
              ? 'External Threat APIs Connected'
              : 'Simulated Demo + Local DB Active'}
          </p>
        </div>

        <button
          type="button"
          onClick={handleLogout}
          className="flex w-full items-center justify-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs font-semibold text-rose-500 transition hover:bg-rose-500/20 dark:text-rose-400"
        >
          <LogOut className="h-3.5 w-3.5" />
          Sign Out ({user?.username || 'Analyst'})
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-slate-100 text-slate-900 dark:bg-[#040814] dark:text-slate-100 cyber-grid-bg">
      {/* Desktop Sidebar */}
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-64 border-r border-slate-200/60 bg-white/90 backdrop-blur-xl dark:border-cyan-500/15 dark:bg-[#060d1f]/95 lg:block">
        {sidebarContent}
      </aside>

      {/* Mobile Sidebar Overlay */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/70 backdrop-blur-sm lg:hidden"
          onClick={() => setSidebarOpen(false)}
        >
          <aside
            className="h-full w-64 border-r border-cyan-500/20 bg-white dark:bg-[#060d1f]"
            onClick={(e) => e.stopPropagation()}
          >
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content Wrapper */}
      <div className="flex min-h-screen flex-col lg:pl-64">
        {/* Top Bar */}
        <header className="sticky top-0 z-20 border-b border-slate-200/60 bg-white/80 px-4 py-3 backdrop-blur-xl dark:border-cyan-500/15 dark:bg-[#060d1f]/85 sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => setSidebarOpen(true)}
                aria-label="Open Navigation Menu"
                className="rounded-lg border border-slate-300/60 p-2 text-slate-700 dark:border-cyan-500/20 dark:text-slate-200 lg:hidden"
              >
                <Menu className="h-4 w-4" />
              </button>

              <button
                type="button"
                onClick={() => setSearchOpen(true)}
                className="flex items-center gap-2.5 rounded-lg border border-slate-300/70 bg-slate-50 px-3 py-1.5 text-xs text-slate-500 transition hover:border-cyan-400/50 dark:border-cyan-500/20 dark:bg-[#091328] dark:text-slate-400 sm:w-72"
              >
                <Search className="h-3.5 w-3.5 text-cyan-400" />
                <span className="truncate">Global search IOCs, alerts...</span>
                <kbd className="ml-auto hidden rounded border border-slate-300/60 px-1.5 py-0.5 font-mono text-[10px] dark:border-slate-700 sm:inline">
                  Ctrl+K
                </kbd>
              </button>
            </div>

            <div className="flex items-center gap-2.5">
              <div className="hidden items-center gap-2 rounded-lg border border-slate-200/60 bg-slate-50/70 px-2.5 py-1.5 font-mono text-[11px] text-slate-500 dark:border-cyan-500/15 dark:bg-[#091328] dark:text-slate-400 md:flex">
                <span className="h-2 w-2 rounded-full bg-emerald-400" />
                <span>
                  Sync: {refreshInterval > 0 ? `${refreshInterval}s` : 'Manual'}
                </span>
                <span className="text-slate-600 dark:text-slate-600">|</span>
                <span>
                  {new Date(lastUpdated).toLocaleTimeString([], {
                    hour: '2-digit',
                    minute: '2-digit',
                    second: '2-digit',
                  })}
                </span>
              </div>

              <button
                type="button"
                onClick={handleGlobalRefresh}
                title="Refresh Telemetry Now"
                className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-300/60 bg-white/80 text-slate-700 transition hover:border-cyan-400/50 dark:border-cyan-500/20 dark:bg-[#091328] dark:text-slate-200"
              >
                <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin text-cyan-400' : ''}`} />
              </button>

              <button
                type="button"
                onClick={toggleTheme}
                title={`Switch to ${theme === 'dark' ? 'Light' : 'Dark'} Mode`}
                className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-300/60 bg-white/80 text-slate-700 transition hover:border-cyan-400/50 dark:border-cyan-500/20 dark:bg-[#091328] dark:text-slate-200"
              >
                {theme === 'dark' ? (
                  <Sun className="h-4 w-4 text-amber-400" />
                ) : (
                  <Moon className="h-4 w-4 text-slate-700" />
                )}
              </button>

              <NotificationCenter />

              <button
                type="button"
                onClick={() => navigate('/profile')}
                className="hidden items-center gap-2 rounded-lg border border-slate-300/60 bg-white/80 px-2.5 py-1.5 text-xs font-medium text-slate-700 transition hover:border-cyan-400/50 dark:border-cyan-500/20 dark:bg-[#091328] dark:text-slate-200 sm:flex"
              >
                <div className="flex h-5 w-5 items-center justify-center rounded-full bg-cyan-500/20 font-mono text-[10px] font-bold text-cyan-400">
                  {(user?.full_name || user?.username || 'A')[0].toUpperCase()}
                </div>
                <span className="max-w-[110px] truncate">
                  {user?.full_name || user?.username}
                </span>
              </button>
            </div>
          </div>
        </header>

        {/* Page Body */}
        <main className="flex-1 p-4 sm:p-6">
          <Outlet />
        </main>
      </div>

      <GlobalSearchModal open={searchOpen} onClose={() => setSearchOpen(false)} />
    </div>
  );
}
