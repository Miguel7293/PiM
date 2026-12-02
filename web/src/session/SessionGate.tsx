import { useSyncExternalStore, type ReactNode } from 'react';
import { sessionStatus, subscribeSession } from '../api/session';
import { LANGS } from '../i18n/catalogs';
import { useI18n } from '../i18n/useI18n';
import { LogoMark, Wordmark } from '../layout/Logo';
import './session.css';

/** Renders children only while there is a session token the server accepts. */
export function SessionGate({ children }: { children: ReactNode }) {
  const status = useSyncExternalStore(subscribeSession, sessionStatus);
  if (status === 'active') return <>{children}</>;
  return <NoSession rejected={status === 'rejected'} />;
}

function NoSession({ rejected }: { rejected: boolean }) {
  const { t, lang, setLang } = useI18n();
  return (
    <main className="pim-session">
      <div className="pim-session__card">
        <div className="pim-session__brand">
          <LogoMark size={36} />
          <Wordmark />
        </div>
        <h1>{t(rejected ? 'session.rejectedTitle' : 'session.missingTitle')}</h1>
        <p>{t('session.howTo')}</p>
        <pre className="pim-session__cmd">
          <code>pim serve</code>
        </pre>
        <p className="pim-session__hint">{t('session.hint')}</p>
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
      </div>
    </main>
  );
}
