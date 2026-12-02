import { Link, NavLink } from 'react-router-dom';
import { getSampleScan } from '../api/sample';
import { useI18n } from '../i18n/useI18n';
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

export function Sidebar() {
  const { t } = useI18n();
  const findingsCount = getSampleScan().findings?.findings.length ?? 0;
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
      {analysisNav.map((item) => (
        <NavEntry key={item.path} item={item} count={item.path === '/findings' ? findingsCount : undefined} />
      ))}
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
