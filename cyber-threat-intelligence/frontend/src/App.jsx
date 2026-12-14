import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider } from './hooks/useAuth';
import { ThemeProvider } from './hooks/useTheme';
import { SocSettingsProvider } from './hooks/useSocSettings';
import { ProtectedRoute } from './components/ProtectedRoute';
import { SocLayout } from './layouts/SocLayout';
import { AuthLayout } from './layouts/AuthLayout';
import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';
import { DashboardPage } from './pages/DashboardPage';
import { ThreatIntelligencePage } from './pages/ThreatIntelligencePage';
import { IpAnalyzerPage } from './pages/IpAnalyzerPage';
import { UrlAnalyzerPage } from './pages/UrlAnalyzerPage';
import { AiClassificationPage } from './pages/AiClassificationPage';
import { SecurityAlertsPage } from './pages/SecurityAlertsPage';
import { ThreatAnalyticsPage } from './pages/ThreatAnalyticsPage';
import { IncidentManagementPage } from './pages/IncidentManagementPage';
import { ReportsPage } from './pages/ReportsPage';
import { ProfilePage } from './pages/ProfilePage';
import { SettingsPage } from './pages/SettingsPage';

export default function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <SocSettingsProvider>
          <BrowserRouter>
            <Routes>
              <Route element={<AuthLayout />}>
                <Route path="/login" element={<LoginPage />} />
                <Route path="/register" element={<RegisterPage />} />
              </Route>

              <Route
                element={
                  <ProtectedRoute>
                    <SocLayout />
                  </ProtectedRoute>
                }
              >
                <Route path="/" element={<DashboardPage />} />
                <Route path="/threats" element={<ThreatIntelligencePage />} />
                <Route path="/ip-analyzer" element={<IpAnalyzerPage />} />
                <Route path="/url-analyzer" element={<UrlAnalyzerPage />} />
                <Route path="/ai-classifier" element={<AiClassificationPage />} />
                <Route path="/alerts" element={<SecurityAlertsPage />} />
                <Route path="/analytics" element={<ThreatAnalyticsPage />} />
                <Route path="/incidents" element={<IncidentManagementPage />} />
                <Route path="/reports" element={<ReportsPage />} />
                <Route path="/profile" element={<ProfilePage />} />
                <Route path="/settings" element={<SettingsPage />} />
              </Route>

              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </BrowserRouter>
        </SocSettingsProvider>
      </AuthProvider>
    </ThemeProvider>
  );
}
