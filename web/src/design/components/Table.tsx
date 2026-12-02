import type { ReactNode } from 'react';

export interface Column<T> {
  key: string;
  header: string;
  render: (row: T) => ReactNode;
  align?: 'left' | 'right';
  /** Hide the header text visually while keeping it for screen readers. */
  hideHeader?: boolean;
}

export interface TableProps<T> {
  caption: string;
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  minWidth?: number;
}

/**
 * Data table inside a horizontally scrollable, keyboard-focusable region, so
 * wide tables never make the page itself scroll sideways.
 */
export function Table<T>({ caption, columns, rows, rowKey, minWidth = 640 }: TableProps<T>) {
  return (
    <div className="pim-table-scroll" role="region" aria-label={caption} tabIndex={0}>
      <table className="pim-table" style={{ minWidth }}>
        <caption className="pim-visually-hidden">{caption}</caption>
        <thead>
          <tr>
            {columns.map((column) => (
              <th key={column.key} scope="col" className={column.align === 'right' ? 'pim-table__num' : undefined}>
                <span className={column.hideHeader ? 'pim-visually-hidden' : undefined}>{column.header}</span>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={rowKey(row)}>
              {columns.map((column) => (
                <td key={column.key} className={column.align === 'right' ? 'pim-table__num' : undefined}>
                  {column.render(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
