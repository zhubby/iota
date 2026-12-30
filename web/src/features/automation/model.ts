export interface Workbench {
  actor_id: string;
  run_published: boolean;
  devices: {
    device_id: string;
    confirmed: boolean;
    points: { id: string; kind: string; writable: boolean; unit: string | null }[];
  }[];
  flows: {
    release: { site_id: string; flow_id: string; revision: number };
    paused: boolean;
  }[];
}

export interface CoolingSettings {
  flow_id: string;
  sensor: string;
  fan: string;
  above: number;
  reset_below: number;
  hold_ms: number;
  max_gap_ms: number;
  timeout_ms: number;
  rpm: number;
  alert_only: boolean;
}

export interface Draft {
  site_id: string;
  draft_id: string;
  draft_revision: number;
  flow_id: string;
}

export interface ReviewReference {
  draft_id: string;
  revision: number;
  report_id?: string;
}

export interface Step {
  at_ms: number;
  node_id: string;
  port: string;
  reason: string;
}

export interface Run {
  site_id: string;
  flow_id: string;
  revision: number;
  run_id: string;
  state: string;
  started_at_ms: number;
  trigger_event_id: number | null;
  last_event_id: number;
  path: Step[];
  command_ids: string[];
}

export interface Trial {
  name: string;
  status: string;
  at_ms: number;
  actions: number;
  path: Step[];
}

export interface Candidate {
  draft: Draft & { flow: unknown; simulation: { report_id: string } };
  review: {
    report_id: string;
    reads: string[];
    writes: string[];
    changes: string[];
    cases: Trial[];
    baseline: Trial[];
    eligible: boolean;
    diagnostics: string[];
  };
}

export interface Notice {
  text: string;
  tone: 'success' | 'error';
}

export function validId(value: unknown): value is string {
  return typeof value === 'string' && !!value.trim() && value !== '.' && value !== '..';
}

export function readReference(text: string): ReviewReference | null {
  try {
    const { draft_id, revision, report_id } = JSON.parse(text);
    if (validId(draft_id) && Number.isSafeInteger(revision) && revision > 0
        && typeof report_id === 'string' && report_id.trim()) {
      return { draft_id, revision, report_id };
    }
  } catch {
    // The form shows the same error for malformed and incomplete references.
  }
  return null;
}
