import { cleanup, fireEvent, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { I18nProvider } from '../../i18n/I18nProvider';
import { renderWithI18n, resetPrefs } from '../../test/render';
import { BarList } from './BarList';
import { Legend } from './Legend';
import { RingGauge } from './RingGauge';
import { ScatterChart } from './ScatterChart';
import { niceTicks, sequentialStep } from './scale';
import { SegmentedBar, segmentsSummary } from './SegmentedBar';
import { Sparkline, sparklinePoints } from './Sparkline';
import { StackedBarChart } from './StackedBarChart';
import { ViewToggle } from './ViewToggle';

const seg = (key: string, value: number) => ({ key, label: key.toUpperCase(), value, color: `var(--sev-${key})` });

const columns = [
  { key: 'a', label: '26 oct', segments: [seg('critical', 3), seg('high', 7)] },
  { key: 'b', label: '1 dic', segments: [seg('critical', 2), seg('high', 0)] },
];

describe('chart helpers', () => {
  it('niceTicks ends on a round value at or above the max', () => {
    expect(niceTicks(26)).toEqual([0, 10, 20, 30]);
    expect(niceTicks(3)).toEqual([0, 1, 2, 3]);
    expect(niceTicks(45)).toEqual([0, 20, 40, 60]);
    expect(niceTicks(0)).toEqual([0, 1]);
  });

  it('sequentialStep buckets counts into four steps', () => {
    expect([0, 1, 2, 3, 4, 5, 6, 20].map(sequentialStep)).toEqual([0, 1, 2, 2, 3, 3, 4, 4]);
  });

  it('sparklinePoints spans the box and puts higher values higher', () => {
    const points = sparklinePoints([1, 3]).split(' ');
    expect(points[0]).toBe('0,23');
    expect(points[1]).toBe('120,3');
    expect(sparklinePoints([])).toBe('');
  });

  it('segmentsSummary skips empty segments', () => {
    expect(segmentsSummary([seg('critical', 1), seg('high', 0), seg('low', 2)])).toBe('CRITICAL 1, LOW 2');
  });
});

describe('chart components', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('StackedBarChart shows a tooltip on hover and hides it on leave', () => {
    renderWithI18n(<StackedBarChart label="Tendencia" columns={columns} totalLabel={(n) => `${n} hallazgos`} />);
    expect(screen.queryByRole('tooltip')).toBeNull();
    const column = screen.getByTestId('column-a');
    fireEvent.mouseEnter(column);
    const tip = screen.getByRole('tooltip');
    expect(tip.textContent).toContain('26 oct · 10 hallazgos');
    expect(tip.textContent).toContain('HIGH7');
    fireEvent.mouseLeave(column);
    expect(screen.queryByRole('tooltip')).toBeNull();
  });

  it('StackedBarChart columns are focusable and show the tooltip on focus', () => {
    renderWithI18n(<StackedBarChart label="Tendencia" columns={columns} totalLabel={(n) => `${n} hallazgos`} />);
    const column = screen.getByRole('img', { name: /^1 dic: 2 hallazgos/ });
    expect(column.getAttribute('tabindex')).toBe('0');
    fireEvent.focus(column);
    const tip = screen.getByRole('tooltip');
    expect(tip.textContent).toContain('1 dic · 2 hallazgos');
    expect(column.getAttribute('aria-describedby')).toBe(tip.id);
    fireEvent.keyDown(column, { key: 'Escape' });
    expect(screen.queryByRole('tooltip')).toBeNull();
    fireEvent.focus(column);
    fireEvent.blur(column);
    expect(screen.queryByRole('tooltip')).toBeNull();
  });

  it('ScatterChart labels only the points given a label and has point tooltips', () => {
    renderWithI18n(
      <ScatterChart
        label="Dispersión"
        xTitle="EPSS"
        yTitle="CVSS"
        zone={{ x: 0.5, y: 5, label: 'ATENDER YA' }}
        points={[
          { key: 'p1', x: 0.7, y: 9.8, color: 'red', ring: true, label: 'jsonwebtoken', title: 'jsonwebtoken 0.4.0' },
          { key: 'p2', x: 0.1, y: 3, color: 'blue', title: 'debug 2.6.8', details: [{ key: 'c', label: 'CVSS', value: '3.0' }] },
        ]}
      />,
    );
    expect(screen.getByText('jsonwebtoken')).toBeTruthy();
    expect(screen.queryByText('debug')).toBeNull();
    expect(screen.getByText('ATENDER YA')).toBeTruthy();
    expect(screen.getByTestId('point-p1').getAttribute('class')).toContain('pim-chart__point--ring');
    const point = screen.getByRole('img', { name: 'debug 2.6.8, CVSS 3.0' });
    fireEvent.focus(point);
    expect(screen.getByRole('tooltip').textContent).toContain('debug 2.6.8');
    fireEvent.mouseLeave(point);
    expect(screen.queryByRole('tooltip')).toBeNull();
  });

  it('ViewToggle names the view it switches to', () => {
    const onToggle = vi.fn();
    const { rerender } = renderWithI18n(<ViewToggle showTable={false} onToggle={onToggle} controls="x" />);
    fireEvent.click(screen.getByRole('button', { name: 'Ver como tabla' }));
    expect(onToggle).toHaveBeenCalledOnce();
    rerender(
      <I18nProvider>
        <ViewToggle showTable onToggle={onToggle} controls="x" />
      </I18nProvider>,
    );
    expect(screen.getByRole('button', { name: 'Ver como gráfico' }).getAttribute('aria-controls')).toBe('x');
  });

  it('SegmentedBar scales segments and handles empty data', () => {
    const { container } = renderWithI18n(
      <>
        <SegmentedBar label="dos" segments={[seg('critical', 1), seg('high', 1)]} total={4} />
        <SegmentedBar label="nada" segments={[seg('critical', 0)]} />
      </>,
    );
    const segs = container.querySelectorAll<HTMLElement>('.pim-segbar__seg');
    expect(segs).toHaveLength(2);
    expect(segs[0]!.style.width).toBe('25%');
    expect(screen.getByRole('img', { name: 'nada' }).className).toContain('pim-segbar--empty');
  });

  it('RingGauge, BarList, Legend and Sparkline render text alternatives', () => {
    const { container } = renderWithI18n(
      <>
        <RingGauge value={78} color="var(--sev-high)" label="Riesgo 78 de 100" />
        <BarList label="OWASP" rows={[{ key: 'a', code: 'A03', name: 'Inyección', value: 6 }]} />
        <Legend label="Leyenda" items={[{ label: 'Crítica', color: 'red' }, { label: 'No revisada', mark: 'dashed' }]} />
        <Sparkline values={[1, 2, 3]} />
      </>,
    );
    expect(screen.getByRole('img', { name: 'Riesgo 78 de 100' }).textContent).toBe('78');
    expect(screen.getByRole('list', { name: 'OWASP' }).textContent).toContain('Inyección');
    expect(screen.getByRole('list', { name: 'Leyenda' }).textContent).toContain('No revisada');
    expect(container.querySelector('.pim-sparkline')?.getAttribute('aria-hidden')).toBe('true');
  });
});
