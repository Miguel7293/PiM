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

/** Each local database and how long ago it was downloaded. */
export function MirrorsCard({ mirrors, now }: { mirrors: MirrorStatus[]; now: string }) {
  const { t } = useI18n();
  const f = useFormat();
  return (
    <Card title={t('dashboard.mirrors')}>
      <ul className="pim-dash-mirrors">
        {mirrors.map((m) => {
          const state = freshness(m);
          const when = m.updated_at ? f.age(m.updated_at, now) : (m.version ?? '');
          const description = mirrorDescription(t, m.id);
          return (
            <li key={m.id} className="pim-dash-mirror" title={description || undefined}>
              <span className="pim-dash-mirror__name">{mirrorName(t, m.id)}</span>
              <span className={`pim-dash-mirror__age pim-dash-mirror__age--${state}`}>
                {when}
                {state === 'stale' ? (
                  ` · ${t(freshnessKey[state])}`
                ) : (
                  <span className="pim-visually-hidden">{` · ${t(freshnessKey[state])}`}</span>
                )}
              </span>
            </li>
          );
        })}
      </ul>
      <p className="pim-dash-footnote">{t('dashboard.mirrorsNote')}</p>
    </Card>
  );
}
