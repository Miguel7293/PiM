import type { ReactNode } from 'react';

export interface EmptyStateProps {
  title: string;
  description?: string;
  action?: ReactNode;
}

export function EmptyState({ title, description, action }: EmptyStateProps) {
  return (
    <div className="pim-empty" role="status">
      <p className="pim-empty__title">{title}</p>
      {description && <p className="pim-empty__description">{description}</p>}
      {action}
    </div>
  );
}
