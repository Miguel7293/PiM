import { useId, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import type { Finding, Scan } from '../../api/types';
import { Button, buttonClass } from '../../design/components/Button';
import { Card } from '../../design/components/Card';
import { EmptyState } from '../../design/components/EmptyState';
import { SeverityBadge } from '../../design/components/SeverityBadge';
import { Table, type Column } from '../../design/components/Table';
import { useI18n } from '../../i18n/useI18n';
import { stateName, tacticName } from '../dashboard/labels';
import { SELECTED_PARAM } from '../findings/FindingsView';
import { attackElements, attackLayout, attackStyle } from './elements';
import { GraphCanvas } from './GraphCanvas';
import { GraphLegend } from './GraphLegend';
import {
  attackModel,
  findingIndex,
  initialPath,
  moveSteps,
  type AttackMove,
  type AttackStep,
  type RankedPath,
} from './model';

/** Steps listed in the detail panel before "show all". */
const PANEL_STEPS = 8;

/** Chains listed before "show more", so 20+ paths stay readable. */
export const CHAIN_PAGE = 10;

type Mode = 'chains' | 'graph' | 'table';

interface Selection {
  moveId: string;
  /** The step picked in the chains or the table, listed first. */
  stepId?: string;
}

export function AttackView({ scan }: { scan: Scan }) {
  const { t } = useI18n();
  const [params] = useSearchParams();
  const model = useMemo(() => attackModel(scan), [scan]);
  const findings = useMemo(() => findingIndex(scan), [scan]);
  const elements = useMemo(() => attackElements(model, t), [model, t]);
  const layout = useMemo(() => attackLayout(model), [model]);
  const [pathId, setPathId] = useState(() => initialPath(model.paths, params.get(SELECTED_PARAM))?.id ?? null);
  const [selection, setSelection] = useState<Selection | null>(null);
  const [mode, setMode] = useState<Mode>('chains');
  const regionId = useId();

  const path = model.paths.find((p) => p.id === pathId);
  const highlight = useMemo(() => (path ? [...path.states, ...path.moveIds] : null), [path]);
  const move = model.moves.find((m) => m.id === selection?.moveId);
  const pickStep = (step: AttackStep) => setSelection({ moveId: step.moveId, stepId: step.id });

  const views: { id: Mode; label: string }[] = [
    { id: 'chains', label: t('paths.view.chains') },
    { id: 'graph', label: t('paths.view.graph') },
    { id: 'table', label: t('chart.viewTable') },
  ];

  return (
    <div className="pim-paths">
      <div className="pim-paths__bar" role="group" aria-label={t('paths.view.label')}>
        {views.map((v) => (
          <button
            key={v.id}
            type="button"
            className={buttonClass('ghost', 'pim-paths__view')}
            aria-pressed={mode === v.id}
            aria-controls={regionId}
            onClick={() => setMode(v.id)}
          >
            {v.label}
          </button>
        ))}
      </div>
      <div className="pim-graphs">
        <div id={regionId} className="pim-graphs__main">
          {mode === 'chains' ? (
            <ChainList
              paths={model.paths}
              steps={model.steps}
              findings={findings}
              pathId={pathId}
              stepId={selection?.stepId}
              onPick={(p, step) => {
                setPathId(p.id);
                pickStep(step);
              }}
            />
          ) : (
            <Card title={mode === 'graph' ? t('paths.graphTitle') : t('paths.table.caption')}>
              {model.steps.length === 0 ? (
                <p className="pim-note">{t('paths.noSteps')}</p>
              ) : mode === 'table' ? (
                <StepTable steps={model.steps} findings={findings} onShow={pickStep} />
              ) : (
                <>
                  <GraphCanvas
                    label={t('paths.graphLabel', { states: model.states.length, steps: model.steps.length })}
                    elements={elements}
                    stylesheet={attackStyle}
                    layout={layout}
                    highlight={highlight}
                    selected={selection?.moveId ?? null}
                    onTapEdge={(id) => setSelection(id ? { moveId: id } : null)}
                  />
                  <GraphLegend
                    items={[
                      { mark: 'start', label: t('paths.legend.start') },
                      { mark: 'state', label: t('paths.legend.state') },
                      { mark: 'goal', label: t('paths.legend.goal') },
                      { mark: 'selected', label: t('paths.legend.selected') },
                      { mark: 'dashed', label: t('paths.legend.exposed') },
                    ]}
                    note={t('paths.legend.labels')}
                  />
                  <p className="pim-note">{t('paths.tapHint')}</p>
                </>
              )}
            </Card>
          )}
        </div>

        {(move || mode === 'graph') && (
          <div className="pim-graphs__side">
            {move && (
              <MovePanel
                key={`${move.id}:${selection?.stepId ?? ''}`}
                move={move}
                steps={moveSteps(model, move.id, findings, path)}
                first={selection?.stepId}
                path={path}
                findings={findings}
                onClose={() => setSelection(null)}
              />
            )}
            {mode === 'graph' && (
              <section className="pim-graphs__paths" aria-labelledby={`${regionId}-paths`}>
                <h2 id={`${regionId}-paths`} className="pim-card__title">
                  {t('paths.list')}
                </h2>
                {model.paths.length === 0 ? (
                  <NoPaths />
                ) : (
                  <ol className="pim-path-list" aria-label={t('paths.list')}>
                    {model.paths.map((p) => (
                      <li key={p.id}>
                        <PathButton path={p} selected={p.id === pathId} onSelect={() => setPathId(p.id)} />
                      </li>
                    ))}
                  </ol>
                )}
                <p className="pim-note">{t('paths.hypothesis')}</p>
              </section>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function ChainList({
  paths,
  steps,
  findings,
  pathId,
  stepId,
  onPick,
}: {
  paths: RankedPath[];
  steps: AttackStep[];
  findings: Map<string, Finding>;
  pathId: string | null;
  stepId?: string;
  onPick: (path: RankedPath, step: AttackStep) => void;
}) {
  const { t } = useI18n();
  // A path opened from a finding (?f=) must be on the first page.
  const [limit, setLimit] = useState(() => {
    const rank = paths.find((p) => p.id === pathId)?.rank ?? 0;
    return Math.max(CHAIN_PAGE, rank);
  });
  const byId = useMemo(() => new Map(steps.map((s) => [s.id, s])), [steps]);
  if (paths.length === 0) {
    return (
      <div className="pim-chains">
        <NoPaths />
      </div>
    );
  }
  const shown = paths.slice(0, limit);
  const rest = paths.length - shown.length;
  return (
    <div className="pim-chains">
      <ol className="pim-chains__list" aria-label={t('paths.list')}>
        {shown.map((p) => (
          <li key={p.id}>
            <Chain
              path={p}
              steps={p.stepIds.map((id) => byId.get(id)).filter((s): s is AttackStep => s !== undefined)}
              findings={findings}
              current={p.id === pathId}
              stepId={p.id === pathId ? stepId : undefined}
              onPick={(step) => onPick(p, step)}
            />
          </li>
        ))}
      </ol>
      {rest > 0 && (
        <Button variant="ghost" className="pim-chains__more" onClick={() => setLimit((n) => n + CHAIN_PAGE)}>
          {t('paths.chain.more', { count: Math.min(rest, CHAIN_PAGE), total: paths.length })}
        </Button>
      )}
      <p className="pim-note">{t('paths.chain.hint')}</p>
      <p className="pim-note">{t('paths.hypothesis')}</p>
    </div>
  );
}

function Chain({
  path,
  steps,
  findings,
  current,
  stepId,
  onPick,
}: {
  path: RankedPath;
  steps: AttackStep[];
  findings: Map<string, Finding>;
  current: boolean;
  stepId?: string;
  onPick: (step: AttackStep) => void;
}) {
  const { t } = useI18n();
  const headingId = useId();
  const origin = path.states[0];
  return (
    <section className={current ? 'pim-chain pim-chain--current' : 'pim-chain'} aria-labelledby={headingId}>
      <div className="pim-chain__head">
        <h3 id={headingId} className="pim-chain__title">
          {t('paths.chain.title', { n: path.rank })}
          <span className="pim-chain__priority"> · {t('paths.priority', { value: path.priority.toFixed(1) })}</span>
        </h3>
        <span className="pim-chain__hops pim-mono">
          {t(steps.length === 1 ? 'paths.chain.hop' : 'paths.chain.hops', { count: steps.length })}
        </span>
      </div>
      <ol className="pim-chain__steps" aria-label={t('paths.chain.steps', { n: path.rank })}>
        {origin && (
          <li className="pim-chain__item">
            <div className="pim-chain__box pim-chain__box--origin">
              <span className="pim-chain__label">{t('paths.chain.origin')}</span>
              <span className="pim-chain__name">{stateName(t, origin)}</span>
            </div>
          </li>
        )}
        {steps.map((step, i) => (
          <li key={`${step.id}-${i}`} className="pim-chain__item">
            <span className="pim-chain__arrow" aria-hidden="true">
              →
            </span>
            <ChainStep step={step} finding={findings.get(step.findingId)} selected={step.id === stepId} onPick={() => onPick(step)} />
          </li>
        ))}
      </ol>
    </section>
  );
}

function ChainStep({
  step,
  finding,
  selected,
  onPick,
}: {
  step: AttackStep;
  finding: Finding | undefined;
  selected: boolean;
  onPick: () => void;
}) {
  const { t } = useI18n();
  const name = step.tactic ? tacticName(t, step.tactic, step.tactic) : stateName(t, step.to);
  const target = finding ? (finding.package ? `${finding.package}@${finding.version ?? ''}` : finding.vuln_id) : step.findingId || '—';
  return (
    <button type="button" className="pim-chain__box pim-chain__step" aria-pressed={selected} onClick={onPick}>
      <span className="pim-chain__top">
        <SeverityBadge severity={finding?.severity ?? 'unknown'} />
        <span className="pim-chain__technique pim-mono">{step.technique || '—'}</span>
      </span>
      <span className="pim-chain__name">{name}</span>
      <span className="pim-chain__target pim-mono">{target}</span>
    </button>
  );
}

function PathButton({ path, selected, onSelect }: { path: RankedPath; selected: boolean; onSelect: () => void }) {
  const { t } = useI18n();
  return (
    <button type="button" className="pim-path" aria-pressed={selected} onClick={onSelect}>
      <span className="pim-path__head">
        <span className="pim-path__title">{t('paths.pathTitle', { n: path.rank })}</span>
        <SeverityBadge severity={path.risk ?? 'unknown'} />
      </span>
      <span className="pim-path__states">{path.states.map((s) => stateName(t, s)).join(' → ')}</span>
      <span className="pim-path__chain pim-mono">{path.techniques.join(' → ')}</span>
      <span className="pim-path__meta">{t('paths.priority', { value: path.priority.toFixed(1) })}</span>
    </button>
  );
}

function NoPaths() {
  const { t } = useI18n();
  return (
    <div className="pim-path-empty">
      <EmptyState title={t('paths.empty.title')} description={t('paths.empty.description')} />
      <ul className="pim-path-empty__reasons">
        <li>{t('paths.empty.noEvidence')}</li>
        <li>{t('paths.empty.noEntry')}</li>
        <li>{t('paths.empty.devOnly')}</li>
      </ul>
      <p className="pim-note">{t('paths.empty.note')}</p>
    </div>
  );
}

function techniqueName(finding: Finding | undefined, id: string): string | undefined {
  return finding?.techniques?.find((x) => x.framework === 'ATTACK' && x.id === id)?.name;
}

const findingHref = (f: Finding) => `/findings?${SELECTED_PARAM}=${encodeURIComponent(f.id)}`;

function MovePanel({
  move,
  steps,
  first,
  path,
  findings,
  onClose,
}: {
  move: AttackMove;
  steps: AttackStep[];
  first?: string;
  path?: RankedPath;
  findings: Map<string, Finding>;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const headingId = useId();
  const [showAll, setShowAll] = useState(false);
  const ordered = first ? [...steps.filter((s) => s.id === first), ...steps.filter((s) => s.id !== first)] : steps;
  const shown = showAll ? ordered : ordered.slice(0, PANEL_STEPS);
  const onPath = new Set(path?.stepIds ?? []);

  return (
    <aside className="pim-step" aria-labelledby={headingId}>
      <div className="pim-step__head">
        <h2 id={headingId} className="pim-card__title">
          {t('paths.step.title')}
        </h2>
        <Button variant="ghost" className="pim-step__close" aria-label={t('paths.step.close')} onClick={onClose}>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
            <path d="M6 6l12 12M18 6L6 18" />
          </svg>
        </Button>
      </div>
      <p className="pim-step__transition">
        {t('paths.step.transition', { from: stateName(t, move.from), to: stateName(t, move.to) })}
      </p>
      <p className="pim-note">{t('paths.step.count', { count: steps.length })}</p>
      {steps.some((s) => s.exposed) && <p className="pim-note">{t('paths.step.exposed')}</p>}
      <ul className="pim-step__list">
        {shown.map((step) => (
          <StepItem key={step.id} step={step} finding={findings.get(step.findingId)} inPath={onPath.has(step.id)} />
        ))}
      </ul>
      {ordered.length > shown.length && (
        <Button variant="ghost" onClick={() => setShowAll(true)}>
          {t('paths.step.showAll', { count: ordered.length })}
        </Button>
      )}
    </aside>
  );
}

function StepItem({ step, finding, inPath }: { step: AttackStep; finding: Finding | undefined; inPath: boolean }) {
  const { t } = useI18n();
  const name = techniqueName(finding, step.technique);
  return (
    <li className={inPath ? 'pim-step__item pim-step__item--path' : 'pim-step__item'}>
      {inPath && <span className="pim-step__tag">{t('paths.step.inPath')}</span>}
      <dl className="pim-step__facts">
        <dt>{t('paths.step.technique')}</dt>
        <dd>
          <span className="pim-mono">{step.technique || '—'}</span>
          {name && ` · ${name}`}
        </dd>
        <dt>{t('paths.step.tactic')}</dt>
        <dd>{step.tactic ? `${tacticName(t, step.tactic, step.tactic)} (${step.tactic})` : '—'}</dd>
        <dt>{t('paths.step.finding')}</dt>
        <dd>
          {finding ? (
            <span className="pim-step__finding">
              <span className="pim-mono">
                {finding.package ? `${finding.package}@${finding.version ?? ''} · ` : ''}
                {finding.vuln_id}
              </span>
              <SeverityBadge severity={finding.severity} />
              <Link to={findingHref(finding)}>{t('paths.step.openFinding')}</Link>
            </span>
          ) : (
            t('paths.step.noFinding')
          )}
        </dd>
        <dt>{t('paths.step.basis')}</dt>
        <dd>
          {step.exposed
            ? t('paths.table.basisExposed')
            : step.capec
              ? t('paths.step.derived', { capec: step.capec })
              : t('paths.table.basisCwe')}
        </dd>
      </dl>
    </li>
  );
}

function StepTable({
  steps,
  findings,
  onShow,
}: {
  steps: AttackStep[];
  findings: Map<string, Finding>;
  onShow: (step: AttackStep) => void;
}) {
  const { t } = useI18n();
  const columns: Column<AttackStep>[] = [
    { key: 'from', header: t('paths.table.from'), render: (s) => stateName(t, s.from) },
    { key: 'to', header: t('paths.table.to'), render: (s) => stateName(t, s.to) },
    { key: 'technique', header: t('paths.table.technique'), render: (s) => <span className="pim-mono">{s.technique}</span> },
    { key: 'tactic', header: t('paths.table.tactic'), render: (s) => (s.tactic ? tacticName(t, s.tactic, s.tactic) : '—') },
    {
      key: 'finding',
      header: t('paths.table.finding'),
      render: (s) => {
        const f = findings.get(s.findingId);
        return f ? <Link to={findingHref(f)}>{f.package ? `${f.package}@${f.version ?? ''}` : f.vuln_id}</Link> : s.findingId || '—';
      },
    },
    {
      key: 'basis',
      header: t('paths.table.basis'),
      render: (s) => (s.exposed ? t('paths.table.basisExposed') : t('paths.table.basisCwe')),
    },
    {
      key: 'detail',
      header: t('paths.table.detail'),
      hideHeader: true,
      render: (s) => (
        <button
          type="button"
          className="pim-graphs__link"
          aria-label={t('paths.table.showStep', { technique: s.technique, from: stateName(t, s.from), to: stateName(t, s.to) })}
          onClick={() => onShow(s)}
        >
          {t('paths.table.show')}
        </button>
      ),
    },
  ];
  return <Table caption={t('paths.table.caption')} columns={columns} rows={steps} rowKey={(s) => s.id} minWidth={760} />;
}
