import type { WafMode } from './types'

export interface RandomPathConfig {
  mode: WafMode
  min_rps: number
  new_percent: number
  min_sources: number
  max_rps: number
  max_inflight: number
  latency_ms: number
  challenge_browsers: boolean
  normal_paths: string[]
}

export interface RandomPathStatus {
  revision: number
  observe: boolean
  level: number
  last_level: number
  last_pressure_at: number
  signal_flags: number
  last_signal_flags: number
  new_rps: number
  new_percent: number
  distinct_percent: number
  random_percent: number
  sources: number
  cache_miss_percent: number
  slow_percent: number
  error_percent: number
  missing_percent: number
  inflight: number
  known_paths: number
  attempts: number
  admitted: number
  challenged: number
  throttled: number
  observed: number
  cache_hits: number
  known_requests: number
  excluded: number
  baseline_rps: number
  cache_misses: number
  window_cache_lookups: number
  last_new_rps: number
  last_sources: number
  last_distinct_percent: number
}

export interface RandomPathReport {
  agent_id: string
  reported_at: string
  supported: boolean
  sample: RandomPathStatus | null
  signals: string[]
  last_signals: string[]
}
