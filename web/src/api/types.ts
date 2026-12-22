// TypeScript mirrors of PiM's Go JSON contract. Keep in step with
// internal/findings, internal/graph and internal/orchestrator.

/** findings.Severity: CVSS v3 qualitative rating. */
export type Severity = 'unknown' | 'none' | 'low' | 'medium' | 'high' | 'critical';

/** findings.Status: whether a verifier confirmed the collector's evidence. */
export type FindingStatus = 'candidate' | 'supported' | 'unsupported';

/** findings.EvidenceKind. */
export type EvidenceKind = 'manifest' | 'advisory' | 'version_range' | 'reachability' | 'model';

/** findings.Framework. */
export type Framework = 'CWE' | 'CAPEC' | 'ATTACK' | 'OWASP';

export interface Evidence {
  kind: EvidenceKind;
  source: string;
  detail: string;
  location: string;
}

export interface Technique {
  framework: Framework;
  id: string;
  name: string;
}

/** findings.Score: absent fields mean unknown (Go omits zero values). */
export interface Score {
  cvss?: number;
  cvss_vector?: string;
  epss?: number;
  kev?: boolean;
  priority?: number;
}

/** findings.UsageState. 'not_found' does not mean "not vulnerable". */
export type UsageState = 'function_used' | 'package_used' | 'via_dependency' | 'not_found' | 'unknown';

/** findings.UsageLocation: file is relative to the target, separated by "/". */
export interface UsageLocation {
  file: string;
  line: number;
}

/** findings.Usage: whether the project uses the vulnerable package or function. */
export interface Usage {
  state: UsageState;
  function?: string;
  via?: string;
  locations?: UsageLocation[];
  /** Locations found, present only when `locations` was cut. */
  locations_total?: number;
  /** Short stable code to translate, not a sentence. */
  reason?: string;
}

/** findings.ValidationResult. 'refuted' does not mean "safe": only the tested conditions. */
export type ValidationResult = 'confirmed' | 'refuted' | 'inconclusive';

/** findings.Validation: outcome of checking the finding on a copy of the application. */
export interface Validation {
  result: ValidationResult;
  /** Short stable code to translate, not a sentence. Always set when inconclusive. */
  reason?: string;
  /** Identifier of the catalog check. */
  check?: string;
  /** "sha256:..." digest of the tested image. */
  image_digest?: string;
  authorized_by?: string;
  /** RFC 3339. */
  at?: string;
  /** HTTP codes and whether the marker appeared; never response contents. */
  detail?: string;
}

export interface Finding {
  id: string;
  component_id: string;
  ecosystem?: string;
  package?: string;
  version?: string;
  vuln_id: string;
  aliases?: string[];
  summary?: string;
  severity: Severity;
  score: Score;
  techniques?: Technique[];
  evidence: Evidence[];
  status: FindingStatus;
  agent: string;
  usage?: Usage;
  validation?: Validation;
}

/** findings.Gap: a component an agent could not assess. */
export interface Gap {
  component_id: string;
  agent: string;
  reason: string;
}

export interface FindingSet {
  findings: Finding[];
  gaps?: Gap[];
}

export type NodeKind = 'component' | 'dependency' | 'entrypoint' | 'attack_state';
export type EdgeKind = 'depends_on' | 'exposes' | 'attack_step';

export interface GraphNode {
  id: string;
  kind: NodeKind;
  label: string;
  attrs?: Record<string, string>;
}

export interface GraphEdge {
  from: string;
  to: string;
  kind: EdgeKind;
  attrs?: Record<string, string>;
}

export interface Graph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

/** graph.AttackPath: steps carry Attrs "technique" and "finding". */
export interface AttackPath {
  states: string[];
  steps: GraphEdge[];
  priority: number;
}

export interface TacticCoverage {
  id: string;
  name: string;
  reviewed: boolean;
  findings: number;
}

export interface Coverage {
  tactics: TacticCoverage[];
}

/** orchestrator.Scan. */
export interface Scan {
  id: string;
  target: string;
  scope: string;
  started_at: string;
  structure: Graph | null;
  attack?: Graph;
  paths?: AttackPath[];
  coverage?: Coverage;
  findings: FindingSet | null;
}

export interface Health {
  status: string;
}

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'none', 'unknown'];
