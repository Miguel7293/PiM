import { useState } from 'react';
import { Tabs } from '../../design/components/Tabs';
import type { MessageKey } from '../../i18n/catalogs';
import { useI18n } from '../../i18n/useI18n';
import { PageHeader } from '../../pages/PageHeader';
import { InterfacePanel } from './InterfacePanel';
import { KeysPanel } from './KeysPanel';
import { MirrorsPanel } from './MirrorsPanel';
import { ModelsPanel } from './ModelsPanel';
import './settings.css';

type Tab = 'models' | 'keys' | 'mirrors' | 'ui';

const TABS: [Tab, MessageKey][] = [
  ['models', 'settings.tab.models'],
  ['keys', 'settings.tab.keys'],
  ['mirrors', 'settings.tab.mirrors'],
  ['ui', 'settings.tab.ui'],
];

export function SettingsPage() {
  const { t } = useI18n();
  const [tab, setTab] = useState<Tab>('models');
  const label = TABS.find(([id]) => id === tab)?.[1] ?? 'settings.tab.models';

  return (
    <div className="pim-settings">
      <PageHeader title={t('settings.title')} subtitle={t('settings.subtitle')} />
      <Tabs
        label={t('settings.tabs')}
        value={tab}
        onChange={(id) => setTab(id as Tab)}
        tabs={TABS.map(([id, key]) => ({ id, label: t(key) }))}
      />
      <div role="tabpanel" aria-label={t(label)} className="pim-settings__panel">
        {tab === 'models' && <ModelsPanel />}
        {tab === 'keys' && <KeysPanel />}
        {tab === 'mirrors' && <MirrorsPanel />}
        {tab === 'ui' && <InterfacePanel />}
      </div>
    </div>
  );
}
