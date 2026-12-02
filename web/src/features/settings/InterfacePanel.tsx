import { Card } from '../../design/components/Card';
import { Select } from '../../design/components/Select';
import { isLang, LANGS } from '../../i18n/catalogs';
import { useI18n } from '../../i18n/useI18n';
import { useTheme } from '../../theme/useTheme';

export function InterfacePanel() {
  const { t, lang, setLang } = useI18n();
  const { theme, setTheme } = useTheme();
  return (
    <div className="pim-settings__stack pim-settings__narrow">
      <Card title={t('settings.ui.title')}>
        <Select
          label={t('settings.ui.language')}
          value={lang}
          onChange={(v) => isLang(v) && setLang(v)}
          options={LANGS.map((l) => ({ value: l, label: t(l === 'es' ? 'lang.esName' : 'lang.enName') }))}
        />
        <Select
          label={t('settings.ui.theme')}
          value={theme}
          onChange={(v) => (v === 'dark' || v === 'light') && setTheme(v)}
          options={[
            { value: 'dark', label: t('settings.ui.themeDark') },
            { value: 'light', label: t('settings.ui.themeLight') },
          ]}
        />
      </Card>
      <Card title={t('settings.ui.dataTitle')}>
        <p className="pim-settings__text">{t('settings.ui.dataDir')}</p>
        <p className="pim-settings__warn" role="note">
          {t('settings.ui.backup')}
        </p>
      </Card>
    </div>
  );
}
