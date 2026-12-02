import { Navigate, Route, Routes } from 'react-router-dom';
import { GraphsPage } from './features/graphs/GraphsPage';
import { ActivityPage } from './features/scan/ActivityPage';
import { NewScanPage } from './features/scan/NewScanPage';
import { ScanProgressPage } from './features/scan/ScanProgressPage';
import { SettingsPage } from './features/settings/SettingsPage';
import { I18nProvider } from './i18n/I18nProvider';
import { AppLayout } from './layout/AppLayout';
import { DashboardPage } from './pages/DashboardPage';
import { FindingsPage } from './pages/FindingsPage';
import { PlaceholderPage } from './pages/PlaceholderPage';
import { ProjectProvider } from './project/ProjectProvider';
import { SessionGate } from './session/SessionGate';
import { ThemeProvider } from './theme/ThemeProvider';

/** The app without a router, so tests can supply a MemoryRouter. */
export function App() {
  return (
    <ThemeProvider>
      <I18nProvider>
        <SessionGate>
          <ProjectProvider>
            <Routes>
              <Route element={<AppLayout />}>
                <Route index element={<DashboardPage />} />
                <Route path="findings" element={<FindingsPage />} />
                <Route path="paths" element={<GraphsPage />} />
                <Route path="reports" element={<PlaceholderPage title="reports.title" subtitle="reports.subtitle" />} />
                <Route path="scans/new" element={<NewScanPage />} />
                <Route path="activity" element={<ActivityPage />} />
                <Route path="activity/:id" element={<ScanProgressPage />} />
                <Route path="settings" element={<SettingsPage />} />
                <Route path="*" element={<Navigate to="/" replace />} />
              </Route>
            </Routes>
          </ProjectProvider>
        </SessionGate>
      </I18nProvider>
    </ThemeProvider>
  );
}
