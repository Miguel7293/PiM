import { Outlet } from 'react-router-dom';
import { Sidebar } from './Sidebar';
import { Topbar } from './Topbar';

export function AppLayout() {
  return (
    <div className="pim-shell">
      <Sidebar />
      <div className="pim-shell__main">
        <Topbar />
        <main className="pim-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
