import { get, post } from './common';
import type { PolicyReviewResponse } from './policy-review';

export type AutomationMode = 'off' | 'observe' | 'dry_run' | 'manual' | 'auto';
export interface AutomationGroup {
  mode: AutomationMode; allow_exclude: boolean; allow_add: boolean; allow_move: boolean; notify: boolean;
  min_observations: number; interval_minutes: number; window_minutes: number; valid_minutes: number;
  cooldown_minutes: number; temporary_minutes: number; hourly_limit: number; active_limit: number; post_check_minutes: number;
}
export interface AutomationConfig { version: number; emergency: boolean; global_hourly_limit: number; scan_minutes: number; default: AutomationGroup; groups: Record<string, AutomationGroup> }
export interface AutomationRecord {
  id: string; domain: string; state: string; action: string; reason: string; confidence: string; revision: string;
  actor: string; operation_id: string; rollback_id: string; client_hash: string; version: number; config_version: number;
  group_id: number; node_id: number; target_group_id: number; first_seen: number; last_seen: number; created_at: number;
  updated_at: number; valid_until: number; applied_at: number; expires_at: number; retry_at: number; checked_at: number;
  notified_at: number; notify_at: number; observations: number; attempts: number; notify_attempts: number;
  auto_eligible: boolean; owned: boolean; evidence: unknown; preview: unknown; result: unknown;
}
export interface AutomationStatus { last_evaluation: number; evaluations: number; recommendations: number; suppressed: number; rejected: number; pending: number; active: number; applied: number; partial: number; failed: number; rollbacks: number; expired: number; retries: number; healthy: boolean }
export interface AutomationQuery { kind?: string; domain?: string; state?: string; group_id?: number; node_id?: number; limit?: number; offset?: number }
export interface AutomationResponse { config: AutomationConfig | null; status: AutomationStatus | null; record: AutomationRecord | null; preview: PolicyReviewResponse | null; items: AutomationRecord[] | null; total: number }
export interface AutomationAction { id: string; version: number; operation_id?: string; expected_revision?: string }
export type AutomationCommand = 'preview' | 'approve' | 'reject' | 'dismiss' | 'restore' | 'retry' | 'rollback';
export const automation = {
  config: () => get<AutomationResponse>('automation/config'),
  status: () => get<AutomationResponse>('automation/status'),
  detail: (id: string) => get<AutomationResponse>('automation/detail?' + new URLSearchParams({ id })),
  list: (kind: 'recommendations' | 'active' | 'history', query: AutomationQuery) => {
    const params = new URLSearchParams();
    Object.entries(query).forEach(([k, v]) => { if (v !== undefined && v !== '') params.set(k, String(v)); });
    return get<AutomationResponse>('automation/' + kind + '?' + params);
  },
  configure: (config: AutomationConfig) => post<AutomationResponse>('automation/configure', { config }),
  disable: () => post<AutomationResponse>('automation/disable', {}),
  evaluate: (query: AutomationQuery) => post<AutomationResponse>('automation/evaluate', { query }),
  action: (command: AutomationCommand, body: AutomationAction) => post<AutomationResponse>('automation/' + command, body),
};
