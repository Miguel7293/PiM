import { cleanup, fireEvent, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderWithI18n, resetPrefs } from '../../test/render';
import { Button, buttonClass } from './Button';
import { Card } from './Card';
import { EmptyState } from './EmptyState';
import { KpiTile } from './KpiTile';
import { Notice } from './Notice';
import { Select } from './Select';
import { SeverityBadge } from './SeverityBadge';
import { StatusBadge } from './StatusBadge';
import { Table } from './Table';
import { Tabs } from './Tabs';

describe('base components', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('Card is a section labelled by its title', () => {
    renderWithI18n(
      <Card title="Resumen" action={<a href="#x">Ver</a>}>
        cuerpo
      </Card>,
    );
    const region = screen.getByRole('region', { name: 'Resumen' });
    expect(region.textContent).toContain('cuerpo');
    expect(screen.getByRole('link', { name: 'Ver' })).toBeTruthy();
  });

  it('KpiTile shows label, value and delta', () => {
    renderWithI18n(<KpiTile label="Críticas" value={2} delta="▼ 1" deltaTone="good" swatch="var(--sev-critical)" />);
    expect(screen.getByText('Críticas')).toBeTruthy();
    expect(screen.getByText('2')).toBeTruthy();
    expect(screen.getByText('▼ 1').className).toContain('pim-kpi__delta--good');
  });

  it('SeverityBadge always shows text and explains the severity', () => {
    renderWithI18n(<SeverityBadge severity="critical" />);
    const badge = screen.getByText('Crítica');
    expect(badge.getAttribute('title')).toMatch(/Atiéndela primero/);
  });

  it.each(['critical', 'high', 'medium', 'low', 'none', 'unknown'] as const)('SeverityBadge renders %s', (sev) => {
    const { container } = renderWithI18n(<SeverityBadge severity={sev} />);
    expect(container.textContent?.trim()).not.toBe('');
  });

  it('StatusBadge labels candidates as potential', () => {
    renderWithI18n(<StatusBadge status="candidate" />);
    expect(screen.getByText('Potencial').className).toContain('pim-status--candidate');
  });

  it('Button defaults to type=button and forwards clicks', () => {
    const onClick = vi.fn();
    renderWithI18n(
      <Button variant="primary" onClick={onClick}>
        Ejecutar
      </Button>,
    );
    const button = screen.getByRole('button', { name: 'Ejecutar' });
    expect(button.getAttribute('type')).toBe('button');
    expect(button.className).toBe(buttonClass('primary'));
    fireEvent.click(button);
    expect(onClick).toHaveBeenCalledOnce();
  });

  it('Select is labelled and reports changes', () => {
    const onChange = vi.fn();
    renderWithI18n(
      <Select
        label="Proyecto"
        value="a"
        onChange={onChange}
        options={[
          { value: 'a', label: 'A' },
          { value: 'b', label: 'B' },
        ]}
      />,
    );
    fireEvent.change(screen.getByLabelText('Proyecto'), { target: { value: 'b' } });
    expect(onChange).toHaveBeenCalledWith('b');
  });

  it('Tabs select on click and move with arrow keys', () => {
    const onChange = vi.fn();
    renderWithI18n(
      <Tabs
        label="Filtro"
        value="a"
        onChange={onChange}
        tabs={[
          { id: 'a', label: 'Uno' },
          { id: 'b', label: 'Dos' },
        ]}
      />,
    );
    expect(screen.getByRole('tablist', { name: 'Filtro' })).toBeTruthy();
    const [first, second] = screen.getAllByRole('tab');
    expect(first?.getAttribute('aria-selected')).toBe('true');
    expect(second?.tabIndex).toBe(-1);
    fireEvent.click(second!);
    expect(onChange).toHaveBeenLastCalledWith('b');
    fireEvent.keyDown(first!, { key: 'ArrowLeft' });
    expect(onChange).toHaveBeenLastCalledWith('b');
    fireEvent.keyDown(first!, { key: 'Home' });
    expect(onChange).toHaveBeenLastCalledWith('a');
  });

  it('Table renders rows inside a focusable scroll region', () => {
    renderWithI18n(
      <Table
        caption="Datos"
        rows={[{ id: '1', name: 'lodash' }]}
        rowKey={(r) => r.id}
        columns={[
          { key: 'name', header: 'Paquete', render: (r) => r.name },
          { key: 'actions', header: 'Acciones', hideHeader: true, render: () => '…' },
        ]}
      />,
    );
    const region = screen.getByRole('region', { name: 'Datos' });
    expect(region.className).toBe('pim-table-scroll');
    expect(region.tabIndex).toBe(0);
    expect(screen.getByRole('columnheader', { name: 'Paquete' })).toBeTruthy();
    expect(screen.getByRole('cell', { name: 'lodash' })).toBeTruthy();
  });

  it('EmptyState shows title, description and action', () => {
    renderWithI18n(<EmptyState title="Sin datos" description="Ejecuta una evaluación." action={<button>Ir</button>} />);
    expect(screen.getByRole('status').textContent).toContain('Sin datos');
    expect(screen.getByText('Ejecuta una evaluación.')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Ir' })).toBeTruthy();
  });

  it('Notice explains that findings are potential', () => {
    renderWithI18n(<Notice sampleData />);
    const note = screen.getByRole('note', { name: 'Aviso' });
    expect(note.textContent).toMatch(/potenciales/);
    expect(note.textContent).toMatch(/Datos de ejemplo/);
  });
});
