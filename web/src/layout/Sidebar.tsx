import { Link, NavLink } from 'react-router-dom';
import { useDashboard } from '../features/dashboard/useDashboard';
import { useI18n } from '../i18n/useI18n';
import { useProjects } from '../project/useProjects';
import { Icon } from './icons';
import { LogoMark, Wordmark } from './Logo';
import { analysisNav, operationNav, type NavItem } from './routes';

function NavEntry({ item, count }: { item: NavItem; count?: number }) {
  const { t } = useI18n();
  return (
    <NavLink to={item.path} end={item.path === '/'} className="pim-nav__item">
      <Icon name={item.icon} />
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

export function Sidebar() {
  const { t } = useI18n();
  const projects = useProjects();
  return (
    <nav className="pim-sidebar" aria-label={t('nav.label')}>
      <Link to="/" className="pim-logo" aria-label={t('app.home')}>
        <LogoMark />
        <span className="pim-logo__text">
          <Wordmark />
          <span className="pim-logo__tagline">{t('app.tagline')}</span>
        </span>
      </Link>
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
      <div className="pim-local">
        <span className="pim-local__title">
          <span className="pim-local__dot" aria-hidden="true" />
          {t('local.title')} · <span className="pim-mono">{t('local.address')}</span>
        </span>
        <span className="pim-local__description">{t('local.description')}</span>
      </div>
    </nav>
  );
}
