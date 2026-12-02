import { useId, useState, type ReactNode } from 'react';
import { Card } from '../../design/components/Card';
import { ViewToggle } from '../../design/charts/ViewToggle';

export interface ChartCardProps {
  title: string;
  className?: string;
  /** Header content next to the toggle, e.g. a legend or a link. */
  extra?: ReactNode;
  /** The same data as an accessible table. */
  table: ReactNode;
  children: ReactNode;
}

/** A card whose chart can be swapped for a table of the same data. */
export function ChartCard({ title, className, extra, table, children }: ChartCardProps) {
  const [showTable, setShowTable] = useState(false);
  const bodyId = useId();
  return (
    <Card
      title={title}
      className={className}
      action={
        <div className="pim-dash-actions">
          {extra}
          <ViewToggle showTable={showTable} controls={bodyId} onToggle={() => setShowTable((v) => !v)} />
        </div>
      }
    >
      <div id={bodyId}>{showTable ? table : children}</div>
    </Card>
  );
}
