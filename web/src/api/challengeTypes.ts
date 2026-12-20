export type ChallengeLevel =
  | 'none'
  | 'non_interactive'
  | 'managed'
  | 'interactive'

export const CHALLENGE_LEVELS: ChallengeLevel[] = [
  'none',
  'non_interactive',
  'managed',
  'interactive',
]

export interface UrlCcBurst {
  requests: number
  window_secs: number
  cooldown_secs: number
}

export interface UrlCcErrors {
  status_codes: number[]
  threshold: number
  window_secs: number
  cooldown_secs: number
  include_basic_auth: boolean
}

export interface UrlCcWaitingRoom {
  active_ips: number
  idle_secs: number
  queue_size: number
}

export interface UrlCcRule {
  ip_burst?: UrlCcBurst
  error_limit?: UrlCcErrors
  waiting_room?: UrlCcWaitingRoom
  name: string
  enabled: boolean
  method: string
  path: string
  match_type: 'exact' | 'prefix'
  mode: 'monitor' | 'throttle' | 'challenge'
  ip_rpm: number
  max_rps: number
  max_inflight: number
  min_rps: number
}

export interface UrlCcReport {
  admission_supported?: boolean
  agent_id: string
  reported_at: string
  items: Array<{
    rule_index: number
    revision: number
    rule_id: string
    name: string
    path: string
    method: string
    match_type: string
    last_hit_at: number
    sample: AdaptiveReport['sample']
    signals: string[]
    last_signals?: string[]
    ip_hits: number
    rate_hits: number
    inflight_hits: number
    adaptive_hits: number
    burst_hits?: number
    cooldown_hits?: number
    error_hits?: number
    origin_errors?: number
    basic_auth_failures?: number
    error_cooldowns?: number
    active_ips?: number
    waiting_ips?: number
    waiting_hits?: number
    queue_full_hits?: number
    admitted_from_queue?: number
  }>
}

export interface HotPath {
  method: string
  path: string
  hits: number
  ips: number
  peak_rps: number
  latency_ms: number | null
  filtered: number
  errors: number
  rejected: number
}

export interface AdaptiveReport {
  signals?: string[]
  last_signals?: string[]
  agent_id: string
  reported_at: string
  sample: {
    level: number
    requests_per_second: number
    baseline_rps: number
    origin_latency_ms: number
    baseline_latency_ms: number
    hot_route_percent: number
    origin_samples: number
    seeded_from_logs: boolean
    origin_error_percent: number
    active_requests: number
    mitigated: number
    healthy_windows: number
    observed?: number
    extra_signals_observe?: boolean
    last_pressure_at?: number
    last_pressure_level?: number
    slow_percent?: number
    missing_percent?: number
    auth_error_percent?: number
    upstream_throttle_percent?: number
    source_buckets?: number
    query_buckets?: number
    path_buckets?: number
    suspicious_percent: number
    observe: boolean
  }
}

export interface ChallengeConfig {
  url_cc_rules: UrlCcRule[]
  updated_at?: string
  adaptive_enabled: boolean
  adaptive_enforce_extra_signals: boolean
  adaptive_min_rps: number
  adaptive_latency_ms: number
  adaptive_error_percent: number
  enabled: boolean
  under_attack_mode: boolean
  default_level: ChallengeLevel | string
  /** Seconds a solved challenge stays valid for a client (60..86400). */
  clearance_duration_secs: number
  /** Requests/minute per IP before a challenge is issued (1..10000000). */
  rate_threshold: number
  exempt_paths: string[]
  browser_integrity_check: boolean
  tls_fingerprint_check: boolean
  /**
   * Proof-of-work difficulty (leading zero bits) a normal visitor solves.
   * Default 20; the adaptive step starts here.
   */
  base_difficulty: number
  /** Ceiling the difficulty may rise to under request/failure pressure. */
  max_difficulty: number
  /** Challenge pages issued per IP per 60-second window (over it: 429). */
  issue_limit_per_min: number
  /** Solution submissions accepted per IP per 60-second window. */
  verify_limit_per_min: number
}

/** Patch semantics: omitted fields keep their current value (mirrors the server). */
export type UpdateChallengeRequest = Partial<Omit<ChallengeConfig, 'updated_at'>> & { url_cc_if_updated_at?: string }
