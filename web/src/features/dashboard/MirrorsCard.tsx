import { Link } from 'react-router-dom';
import type { MirrorStatus } from '../../api/dashboard';
import { Card } from '../../design/components/Card';
import { useI18n } from '../../i18n/useI18n';
import { useFormat } from './format';
import { mirrorDescription, mirrorName } from './labels';

type Freshness = 'fresh' | 'stale' | 'bundled';

function freshness(m: MirrorStatus): Freshness {
  if (!m.updated_at) return 'bundled';
  return m.stale ? 'stale' : 'fresh';
}

const freshnessKey = {
  fresh: 'dashboard.mirrorFresh',
  stale: 'dashboard.mirrorStale',
  bundled: 'dashboard.mirrorBundled',
} as const;

export function MirrorsCard({ mirrors, now }: { mirrors: MirrorStatus[]; now: string }) {
  const { t } = useI18n();
  const f = useFormat();
  return (
    <Card title={t('dashboard.mirrors')} action={<Link to="/settings">{t('dashboard.mirrorsUpdate')}</Link>}>
      <ul className="pim-dash-list">
        {mirrors.map((m) => {
          const state = freshness(m);
          const when = m.updated_at ? f.age(m.updated_at, now) : (m.version ?? '');
          return (
            <li key={m.id} className="pim-dash-mirror">
              <span className="pim-dash-mirror__text">
                <span className="pim-dash-mirror__name">{mirrorName(t, m.id)}</span>
                <span className="pim-dash-mirror__desc">{mirrorDescription(t, m.id)}</span>
              </span>
              <span className="pim-dash-mirror__age">
                <span className={`pim-dash-dot pim-dash-dot--${state}`} aria-hidden="true" />
                {state === 'stale' ? `${when} · ${t(freshnessKey[state])}` : when}
                {state !== 'stale' && <span className="pim-visually-hidden">{` · ${t(freshnessKey[state])}`}</span>}
              </span>
            </li>
          );
        })}
      </ul>
      <p className="pim-dash-footnote">{t('dashboard.mirrorsNote')}</p>
    </Card>
  );
}
