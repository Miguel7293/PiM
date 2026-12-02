import type { Core, ElementDefinition, LayoutOptions, StylesheetJson } from 'cytoscape';
import { useEffect, useRef, useState } from 'react';
import { useI18n } from '../../i18n/useI18n';
import { useTheme } from '../../theme/useTheme';
import { readColors, type GraphColors } from './colors';

export interface GraphCanvasProps {
  /** Accessible name of the drawing; the table view carries the details. */
  label: string;
  elements: ElementDefinition[];
  stylesheet: (colors: GraphColors) => StylesheetJson;
  layout: LayoutOptions;
  /** Element ids to emphasise; everything else is dimmed. Null: no emphasis. */
  highlight?: readonly string[] | null;
  /** The element shown in the detail panel. */
  selected?: string | null;
  onTapEdge?: (id: string | null) => void;
}

const ZOOM_STEP = 1.25;
const FIT_PADDING = 24;

/**
 * Cytoscape in a React component. The library is loaded on demand, so pages
 * without graphs do not pay for it, and the layout runs after the first
 * paint so the page stays responsive while large graphs are placed.
 */
export function GraphCanvas({ label, elements, stylesheet, layout, highlight, selected, onTapEdge }: GraphCanvasProps) {
  const { t } = useI18n();
  const { theme } = useTheme();
  const container = useRef<HTMLDivElement>(null);
  const [cy, setCy] = useState<Core | null>(null);
  // The element set whose layout has finished; any other one is in progress.
  const [laidOut, setLaidOut] = useState<ElementDefinition[] | null>(null);
  const busy = laidOut !== elements;
  const [failed, setFailed] = useState(false);
  const onTap = useRef(onTapEdge);
  const styleOf = useRef(stylesheet);
  useEffect(() => {
    onTap.current = onTapEdge;
    styleOf.current = stylesheet;
  });

  useEffect(() => {
    let instance: Core | null = null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let cancelled = false;
    import('cytoscape')
      .then(({ default: cytoscape }) => {
        if (cancelled || !container.current) return;
        instance = cytoscape({
          container: container.current,
          elements,
          style: styleOf.current(readColors()),
          layout: { name: 'preset' },
          autounselectify: true,
          boxSelectionEnabled: false,
          minZoom: 0.05,
          maxZoom: 4,
          // Large graphs: draw a cached bitmap while panning and zooming.
          textureOnViewport: elements.length > 600,
          hideEdgesOnViewport: elements.length > 1500,
        });
        instance.on('tap', 'edge', (event) => onTap.current?.(event.target.id()));
        instance.on('tap', (event) => {
          if (event.target === instance) onTap.current?.(null);
        });
        const ready = instance;
        setCy(ready);
        timer = setTimeout(() => {
          const run = ready.layout({ ...layout, animate: false, fit: true, padding: FIT_PADDING } as LayoutOptions);
          run.one('layoutstop', () => setLaidOut(elements));
          run.run();
        }, 0);
      })
      .catch(() => {
        if (!cancelled) setFailed(true);
      });
    return () => {
      cancelled = true;
      clearTimeout(timer);
      instance?.destroy();
      setCy(null);
    };
  }, [elements, layout]);

  // The theme attribute is set by the provider's effect, which runs after
  // ours: read the new token values on the next frame.
  useEffect(() => {
    if (!cy) return;
    const frame = requestAnimationFrame(() => cy.style(styleOf.current(readColors())));
    return () => cancelAnimationFrame(frame);
  }, [cy, theme, stylesheet]);

  useEffect(() => {
    if (!cy) return;
    cy.batch(() => {
      const all = cy.elements();
      all.removeClass('on dim picked');
      if (highlight) {
        all.addClass('dim');
        for (const id of highlight) cy.getElementById(id).removeClass('dim').addClass('on');
      }
      if (selected) cy.getElementById(selected).removeClass('dim').addClass('picked');
    });
  }, [cy, highlight, selected]);

  const zoom = (factor: number) => {
    if (!cy) return;
    cy.zoom({ level: cy.zoom() * factor, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
  };

  return (
    <div className="pim-graph">
      <div className="pim-graph__toolbar" role="toolbar" aria-label={t('graphs.controls')}>
        <button type="button" className="pim-graph__tool" aria-label={t('graphs.zoomIn')} title={t('graphs.zoomIn')} disabled={!cy} onClick={() => zoom(ZOOM_STEP)}>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
            <path d="M12 5v14M5 12h14" />
          </svg>
        </button>
        <button type="button" className="pim-graph__tool" aria-label={t('graphs.zoomOut')} title={t('graphs.zoomOut')} disabled={!cy} onClick={() => zoom(1 / ZOOM_STEP)}>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
            <path d="M5 12h14" />
          </svg>
        </button>
        <button type="button" className="pim-graph__tool" aria-label={t('graphs.fit')} title={t('graphs.fit')} disabled={!cy} onClick={() => cy?.fit(undefined, FIT_PADDING)}>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
            <path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5" />
          </svg>
        </button>
        {busy && !failed && (
          <span className="pim-graph__status" role="status">
            {t('graphs.layingOut')}
          </span>
        )}
      </div>
      {failed ? (
        <p className="pim-note" role="alert">
          {t('graphs.drawError')}
        </p>
      ) : (
        <div ref={container} className="pim-graph__canvas" role="img" aria-label={label} data-testid="graph-canvas" />
      )}
    </div>
  );
}
