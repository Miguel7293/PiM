import { Navigate, Route, Routes } from 'react-router-dom';
import { I18nProvider } from './i18n/I18nProvider';
import { AppLayout } from './layout/AppLayout';
import { DashboardPage } from './pages/DashboardPage';
import { FindingsPage } from './pages/FindingsPage';
import { PlaceholderPage } from './pages/PlaceholderPage';
import { ThemeProvider } from './theme/ThemeProvider';

/** The app without a router, so tests can supply a MemoryRouter. */
export function App() {
  return (
    <ThemeProvider>
      <I18nProvider>
        <Routes>
          <Route element={<AppLayout />}>
            <Route index element={<DashboardPage />} />
            <Route path="findings" element={<FindingsPage />} />
            <Route path="paths" element={<PlaceholderPage title="paths.title" subtitle="paths.subtitle" />} />
            <Route path="reports" element={<PlaceholderPage title="reports.title" subtitle="reports.subtitle" />} />
            <Route path="scans/new" element={<PlaceholderPage title="scans.newTitle" subtitle="scans.newSubtitle" />} />
            <Route path="activity" element={<PlaceholderPage title="activity.title" subtitle="activity.subtitle" />} />
            <Route path="settings" element={<PlaceholderPage title="settings.title" subtitle="settings.subtitle" />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </I18nProvider>
    </ThemeProvider>
  );
}
