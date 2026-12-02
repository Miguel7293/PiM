import { useId, useMemo, useState } from 'react';
import type { Scan } from '../../api/types';
import { ViewToggle } from '../../design/charts/ViewToggle';
import { Card } from '../../design/components/Card';
import { SeverityBadge } from '../../design/components/SeverityBadge';
import { Table, type Column } from '../../design/components/Table';
import { useFormat } from '../dashboard/format';
import { useI18n } from '../../i18n/useI18n';
import { LARGE_GRAPH, structureElements, structureLayout, structureStyle } from './elements';
import { GraphCanvas } from './GraphCanvas';
import { GraphLegend } from './GraphLegend';
import { structureModel, type StructureNode } from './model';

export function StructureView({ scan }: { scan: Scan }) {
  const { t } = useI18n();
  const fmt = useFormat();
  const [onlyFindings, setOnlyFindings] = useState(true);
  const [showTable, setShowTable] = useState(false);
  const regionId = useId();
  const model = useMemo(() => structureModel(scan, onlyFindings), [scan, onlyFindings]);
  const elements = useMemo(() => structureElements(model, t), [model, t]);
  const layout = useMemo(() => structureLayout(model), [model]);

  return (
    <Card
      title={t('structure.title')}
      action={<ViewToggle showTable={showTable} onToggle={() => setShowTable((v) => !v)} controls={regionId} />}
    >
      <div className="pim-structure__bar">
        <label className="pim-graphs__toggle">
          <input type="checkbox" checked={onlyFindings} onChange={(e) => setOnlyFindings(e.target.checked)} />
          {t('structure.onlyFindings', { count: model.withFindings })}
        </label>
        <span className="pim-note" role="status">
          {t('structure.shown', { shown: fmt.number(model.nodes.length), total: fmt.number(model.total) })}
        </span>
      </div>
      {onlyFindings && model.withFindings === 0 && model.total > 0 && <p className="pim-note">{t('structure.noFindings')}</p>}
      {model.nodes.length > LARGE_GRAPH && !showTable && <p className="pim-note">{t('structure.large')}</p>}
      <div id={regionId}>
        {model.nodes.length === 0 ? (
          <p className="pim-note">{t('structure.empty')}</p>
        ) : showTable ? (
          <NodeTable nodes={model.nodes} />
        ) : (
          <GraphCanvas
            label={t('structure.graphLabel', { nodes: model.nodes.length, edges: model.edges.length })}
            elements={elements}
            stylesheet={structureStyle}
            layout={layout}
          />
        )}
      </div>
      <GraphLegend
        items={[
          { mark: 'component', label: t('structure.kind.component') },
          { mark: 'entrypoint', label: t('structure.kind.entrypoint') },
          { mark: 'direct', label: t('structure.kind.direct') },
          { mark: 'transitive', label: t('structure.kind.transitive') },
          { mark: 'dev', label: t('structure.legend.dev') },
          { severity: 'critical', label: t('severity.critical') },
          { severity: 'high', label: t('severity.high') },
          { severity: 'medium', label: t('severity.medium') },
          { severity: 'low', label: t('severity.low') },
        ]}
        note={t('structure.legend.note')}
      />
    </Card>
  );
}

function NodeTable({ nodes }: { nodes: StructureNode[] }) {
  const { t } = useI18n();
  const columns: Column<StructureNode>[] = [
    { key: 'name', header: t('structure.table.name'), render: (n) => <span className="pim-mono">{n.label}</span> },
    { key: 'version', header: t('structure.table.version'), render: (n) => n.version || '—' },
    { key: 'kind', header: t('structure.table.kind'), render: (n) => t(`structure.kind.${n.kind}`) },
    {
      key: 'scope',
      header: t('structure.table.scope'),
      render: (n) => (n.kind === 'direct' || n.kind === 'transitive' ? t(n.dev ? 'structure.scope.dev' : 'structure.scope.prod') : '—'),
    },
    {
      key: 'severity',
      header: t('structure.table.severity'),
      render: (n) => (n.severity ? <SeverityBadge severity={n.severity} /> : '—'),
    },
    { key: 'findings', header: t('structure.table.findings'), align: 'right', render: (n) => n.findings },
  ];
  return <Table caption={t('structure.table.caption')} columns={columns} rows={nodes} rowKey={(n) => n.id} minWidth={680} />;
}
