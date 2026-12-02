import { useMemo } from 'react';
import type { Lang } from '../../i18n/catalogs';
import { useI18n } from '../../i18n/useI18n';

export interface Formatters {
  /** "26 oct" / "Oct 26". */
  shortDate: (iso: string) => string;
  /** "1 dic, 09:42" / "Dec 1, 09:42". */
  dateTime: (iso: string) => string;
  /** "1 min 12 s" or "2,1 s". */
  duration: (ms: number) => string;
  /** "hace 2 horas" relative to `now`. */
  age: (iso: string, now: string) => string;
  /** 0.71 -> "71 %" / "71%". */
  percent: (ratio: number) => string;
  number: (n: number) => string;
}

const locales: Record<Lang, string> = { es: 'es-ES', en: 'en-US' };

const units: [Intl.RelativeTimeFormatUnit, number][] = [
  ['day', 86_400_000],
  ['hour', 3_600_000],
  ['minute', 60_000],
];

export function formatters(lang: Lang, t: ReturnType<typeof useI18n>['t']): Formatters {
  const locale = locales[lang];
  const short = new Intl.DateTimeFormat(locale, { day: 'numeric', month: 'short' });
  const full = new Intl.DateTimeFormat(locale, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
  const seconds = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 });
  const pct = new Intl.NumberFormat(locale, { style: 'percent', maximumFractionDigits: 0 });
  const num = new Intl.NumberFormat(locale);
  const relative = new Intl.RelativeTimeFormat(locale, { numeric: 'auto' });

  return {
    shortDate: (iso) => short.format(new Date(iso)).replace('.', ''),
    dateTime: (iso) => full.format(new Date(iso)).replace('.', ''),
    duration: (ms) => {
      const total = ms / 1000;
      if (total < 60) return t('duration.seconds', { value: seconds.format(total) });
      return t('duration.minSec', { min: Math.floor(total / 60), sec: Math.round(total % 60) });
    },
    age: (iso, now) => {
      const diff = new Date(iso).getTime() - new Date(now).getTime();
      for (const [unit, size] of units) {
        if (Math.abs(diff) >= size) return relative.format(Math.round(diff / size), unit);
      }
      return relative.format(0, 'minute');
    },
    percent: (ratio) => pct.format(ratio),
    number: (n) => num.format(n),
  };
}

export function useFormat(): Formatters {
  const { lang, t } = useI18n();
  return useMemo(() => formatters(lang, t), [lang, t]);
}
