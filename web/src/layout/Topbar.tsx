import { useId } from 'react';
import { Link } from 'react-router-dom';
import { buttonClass } from '../design/components/Button';
import { Select } from '../design/components/Select';
import { LANGS } from '../i18n/catalogs';
import { useI18n } from '../i18n/useI18n';
import { useProjects } from '../project/useProjects';
import { useTheme } from '../theme/useTheme';
import { Icon } from './icons';

export function Topbar() {
  const { t, lang, setLang } = useI18n();
  const { theme, toggleTheme } = useTheme();
  const { projects, selected, select } = useProjects();
  const searchId = useId();

  return (
    <header className="pim-topbar">
      <div className="pim-topbar__project">
        {projects.length > 0 ? (
          <Select
            label={t('topbar.project')}
            value={selected}
            onChange={select}
            options={projects.map((p) => ({ value: p.id, label: p.ecosystem ? `${p.name} · ${p.ecosystem}` : p.name }))}
          />
        ) : (
          <span className="pim-note">{t('topbar.noProjects')}</span>
        )}
      </div>
      <div className="pim-search" role="search">
        <Icon name="search" size={15} />
        <label htmlFor={searchId} className="pim-visually-hidden">
          {t('topbar.search')}
        </label>
        <input id={searchId} type="search" placeholder={t('topbar.searchPlaceholder')} className="pim-search__input" />
      </div>
      <div role="group" aria-label={t('topbar.language')} className="pim-segmented">
        {LANGS.map((code) => (
          <button
            key={code}
            type="button"
            lang={code}
            aria-pressed={lang === code}
            title={t(code === 'es' ? 'lang.esName' : 'lang.enName')}
            className="pim-segmented__option"
            onClick={() => setLang(code)}
          >
            {t(code === 'es' ? 'lang.es' : 'lang.en')}
          </button>
        ))}
      </div>
      <button
        type="button"
        className={buttonClass('ghost', 'pim-icon-button')}
        aria-label={t(theme === 'dark' ? 'topbar.themeToLight' : 'topbar.themeToDark')}
        onClick={toggleTheme}
      >
        <Icon name={theme === 'dark' ? 'sun' : 'moon'} />
      </button>
      <Link to="/scans/new" className={buttonClass('primary')}>
        <Icon name="plus" size={15} />
        {t('topbar.newScan')}
      </Link>
    </header>
  );
}
