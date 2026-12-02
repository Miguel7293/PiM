import { useId, type ReactNode } from 'react';

export interface CardProps {
  title?: string;
  action?: ReactNode;
  className?: string;
  children: ReactNode;
}

/** Surface for one dashboard block; titled cards are labelled sections. */
export function Card({ title, action, className, children }: CardProps) {
  const headingId = useId();
  return (
    <section
      className={['pim-card', className].filter(Boolean).join(' ')}
      aria-labelledby={title ? headingId : undefined}
    >
      {(title || action) && (
        <div className="pim-card__header">
          {title && (
            <h2 id={headingId} className="pim-card__title">
              {title}
            </h2>
          )}
          {action}
        </div>
      )}
      {children}
    </section>
  );
}
