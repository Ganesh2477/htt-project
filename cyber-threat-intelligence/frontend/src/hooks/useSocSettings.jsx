import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import api from '../services/api';
import { useAuth } from './useAuth';

const SocSettingsContext = createContext(null);

export function SocSettingsProvider({ children }) {
  const { isAuthenticated } = useAuth();
  const [refreshInterval, setRefreshIntervalState] = useState(() => {
    const saved = localStorage.getItem('soc_refresh_interval');
    return saved !== null ? Number(saved) : 30;
  });
  const [apiStatus, setApiStatus] = useState({
    mode: 'Simulated Demo Mode',
    providers: {
      virustotal: false,
      abuseipdb: false,
      alienvault_otx: false,
    },
    demo_fallback_enabled: true,
  });
  const [unreadAlertsCount, setUnreadAlertsCount] = useState(0);
  const [recentAlerts, setRecentAlerts] = useState([]);
  const [lastUpdated, setLastUpdated] = useState(new Date().toISOString());

  const setRefreshInterval = (seconds) => {
    const val = Number(seconds);
    setRefreshIntervalState(val);
    localStorage.setItem('soc_refresh_interval', String(val));
  };

  const refreshSystemStatus = useCallback(async () => {
    if (!isAuthenticated) return;
    try {
      const [settingsRes, alertsRes] = await Promise.all([
        api.get('/settings'),
        api.get('/alerts', { params: { status: 'New', limit: 8 } }),
      ]);
      if (settingsRes.data?.api_status) {
        setApiStatus(settingsRes.data.api_status);
      }
      const list = alertsRes.data?.alerts || [];
      setRecentAlerts(list);
      setUnreadAlertsCount(alertsRes.data?.counts?.new_count ?? list.length);
      setLastUpdated(new Date().toISOString());
    } catch {
      // Keep existing state silently if transient
    }
  }, [isAuthenticated]);

  useEffect(() => {
    refreshSystemStatus();
  }, [refreshSystemStatus]);

  return (
    <SocSettingsContext.Provider
      value={{
        refreshInterval,
        setRefreshInterval,
        apiStatus,
        unreadAlertsCount,
        recentAlerts,
        lastUpdated,
        setLastUpdated,
        refreshSystemStatus,
      }}
    >
      {children}
    </SocSettingsContext.Provider>
  );
}

export function useSocSettings() {
  const ctx = useContext(SocSettingsContext);
  if (!ctx) throw new Error('useSocSettings must be used inside SocSettingsProvider');
  return ctx;
}
