import { Link, NavLink } from 'react-router-dom';
import { useDashboard } from '../features/dashboard/useDashboard';
import { useI18n } from '../i18n/useI18n';
import { useProjects } from '../project/useProjects';
import { Wordmark } from './Logo';
import { analysisNav, operationNav, type NavItem } from './routes';

function NavEntry({ item, count }: { item: NavItem; count?: number }) {
  const { t } = useI18n();
  return (
    <NavLink to={item.path} end={item.path === '/'} className="pim-nav__item">
      {t(item.label)}
      {count !== undefined && (
        <>
          <span className="pim-nav__count" aria-hidden="true">
            {count}
          </span>
          <span className="pim-visually-hidden">({t('nav.findingsCount', { count })})</span>
        </>
      )}
    </NavLink>
  );
}

/** The findings entry, counting the selected project's latest scan. */
function FindingsNavEntry({ item, projectId }: { item: NavItem; projectId: string }) {
  const state = useDashboard(projectId);
  return <NavEntry item={item} count={state.status === 'ready' ? state.data.findings_total : undefined} />;
}

// The API reports no product version, so the header shows only the
// wordmark rather than a made-up number.
export function Sidebar() {
  const { t } = useI18n();
  const projects = useProjects();
  return (
    <nav className="pim-sidebar" aria-label={t('nav.label')}>
      <div className="pim-sidebar__head">
        <Link to="/" className="pim-logo" aria-label={t('app.home')}>
          <Wordmark />
        </Link>
      </div>
      <span className="pim-nav__section">{t('nav.analysis')}</span>
      {analysisNav.map((item) =>
        item.path === '/findings' && projects.status === 'ready' && projects.selected ? (
          // Keyed by project so the count reloads when the selection changes.
          <FindingsNavEntry key={`${item.path}:${projects.selected}`} item={item} projectId={projects.selected} />
        ) : (
          <NavEntry key={item.path} item={item} />
        ),
      )}
      <span className="pim-nav__section pim-nav__section--spaced">{t('nav.operation')}</span>
      {operationNav.map((item) => (
        <NavEntry key={item.path} item={item} />
      ))}
      <p className="pim-local" title={t('local.description')}>
        {t('local.title')} · {t('local.address')}
        <span className="pim-visually-hidden">. {t('local.description')}</span>
      </p>
    </nav>
  );
}
