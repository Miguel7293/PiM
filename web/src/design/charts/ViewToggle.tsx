import { useI18n } from '../../i18n/useI18n';
import { buttonClass } from '../components/Button';

export interface ViewToggleProps {
  showTable: boolean;
  onToggle: () => void;
  /** Id of the region the button swaps, for aria-controls. */
  controls: string;
}

/** "View as table" switch every chart offers for the same data. */
export function ViewToggle({ showTable, onToggle, controls }: ViewToggleProps) {
  const { t } = useI18n();
  return (
    <button
      type="button"
      className={buttonClass('ghost', 'pim-view-toggle')}
      aria-controls={controls}
      onClick={onToggle}
    >
      {showTable ? t('chart.viewChart') : t('chart.viewTable')}
    </button>
  );
}
