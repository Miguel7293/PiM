// A stand-in for Cytoscape in jsdom (which has no canvas). It keeps the
// elements and their classes, runs layouts at once and lets tests tap edges.
// Use with: vi.mock('cytoscape', () => import('./fakeCytoscape')).
import type { CytoscapeOptions, ElementDefinition } from 'cytoscape';

type Handler = (event: { target: unknown }) => void;

export class FakeElement {
  readonly classes = new Set<string>();
  constructor(readonly def: ElementDefinition) {
    for (const c of String(def.classes ?? '').split(/\s+/)) if (c) this.classes.add(c);
  }
  id(): string {
    return String(this.def.data.id);
  }
  isEdge(): boolean {
    return this.def.data.source !== undefined;
  }
  hasClass(name: string): boolean {
    return this.classes.has(name);
  }
}

class FakeCollection {
  constructor(private readonly items: FakeElement[]) {}
  addClass(names: string) {
    for (const el of this.items) for (const n of names.split(' ')) el.classes.add(n);
    return this;
  }
  removeClass(names: string) {
    for (const el of this.items) for (const n of names.split(' ')) el.classes.delete(n);
    return this;
  }
}

export class FakeCore {
  readonly elements_: FakeElement[];
  readonly handlers: { event: string; selector?: string; handler: Handler }[] = [];
  layouts: unknown[] = [];
  styles: unknown[] = [];
  zoomLevel = 1;
  fits = 0;
  destroyed = false;

  constructor(readonly options: CytoscapeOptions) {
    this.elements_ = ((options.elements as ElementDefinition[] | undefined) ?? []).map((d) => new FakeElement(d));
    this.styles.push(options.style);
  }

  element(id: string): FakeElement | undefined {
    return this.elements_.find((e) => e.id() === id);
  }

  /** Ids of the elements that carry a class. */
  withClass(name: string): string[] {
    return this.elements_.filter((e) => e.hasClass(name)).map((e) => e.id());
  }

  /** Simulates a click on an edge, or on the background with null. */
  tap(id: string | null) {
    const target = id === null ? this : this.element(id);
    for (const h of this.handlers) {
      if (h.event !== 'tap') continue;
      if (h.selector === 'edge' && !(target instanceof FakeElement && target.isEdge())) continue;
      h.handler({ target: target instanceof FakeElement ? { id: () => target.id() } : target });
    }
  }

  on(event: string, selectorOrHandler: string | Handler, handler?: Handler) {
    if (typeof selectorOrHandler === 'string') this.handlers.push({ event, selector: selectorOrHandler, handler: handler as Handler });
    else this.handlers.push({ event, handler: selectorOrHandler });
    return this;
  }
  elements() {
    return new FakeCollection(this.elements_);
  }
  getElementById(id: string) {
    const el = this.element(id);
    return new FakeCollection(el ? [el] : []);
  }
  batch(fn: () => void) {
    fn();
  }
  layout(options: unknown) {
    this.layouts.push(options);
    const stops: (() => void)[] = [];
    return {
      one: (_event: string, fn: () => void) => stops.push(fn),
      run: () => stops.forEach((fn) => fn()),
    };
  }
  style(sheet: unknown) {
    this.styles.push(sheet);
  }
  fit() {
    this.fits += 1;
  }
  zoom(arg?: { level: number }) {
    if (arg) this.zoomLevel = arg.level;
    return this.zoomLevel;
  }
  width() {
    return 800;
  }
  height() {
    return 520;
  }
  destroy() {
    this.destroyed = true;
  }
}

export const instances: FakeCore[] = [];

/** The graph currently on screen. */
export function liveGraph(): FakeCore {
  const live = instances.filter((c) => !c.destroyed);
  const last = live[live.length - 1];
  if (!last) throw new Error('no cytoscape instance on screen');
  return last;
}

export default function cytoscape(options: CytoscapeOptions): FakeCore {
  const core = new FakeCore(options);
  instances.push(core);
  return core;
}
