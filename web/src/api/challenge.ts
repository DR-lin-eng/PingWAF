import { apiClient } from './client'
import type { RandomPathReport } from './randomPath'
import type { AdaptiveReport, ChallengeConfig, HotPath, UpdateChallengeRequest, UrlCcReport } from './types'

/**
 * CC protection / challenge — `/api/v1/sites/{siteId}/challenge`.
 *
 * A single per-site record: the master toggle, under-attack mode, the default
 * challenge level, clearance duration, the per-IP rate threshold, the path
 * exemptions, the adaptive proof-of-work range and the per-IP issuance /
 * verification limits. `GET` creates the row with defaults when absent.
 */
export const challengeApi = {
  get: (siteId: string) =>
    apiClient.get<ChallengeConfig>(`/sites/${siteId}/challenge`),

  status: (siteId: string) =>
    apiClient.get<AdaptiveReport[]>('/sites/' + siteId + '/challenge/status'),

  randomPathStatus: (siteId: string) =>
    apiClient.get<RandomPathReport[]>('/sites/' + siteId + '/challenge/random-path-status'),

  urlStatus: (siteId: string) =>
    apiClient.get<UrlCcReport[]>('/sites/' + siteId + '/challenge/url-status'),

  hotPaths: (siteId: string) =>
    apiClient.get<{ items: HotPath[]; truncated: boolean }>('/sites/' + siteId + '/challenge/hot-paths'),

  update: (siteId: string, data: UpdateChallengeRequest) =>
    apiClient.put<ChallengeConfig>(`/sites/${siteId}/challenge`, data),
}

/** Sensible defaults matching the server-side `find_or_create` row. */
export function defaultChallengeConfig(): ChallengeConfig {
  return {
    enabled: false,
    under_attack_mode: false,
    url_cc_rules: [],
    adaptive_enabled: false,
    adaptive_enforce_extra_signals: false,
    adaptive_min_rps: 30,
    adaptive_latency_ms: 800,
    adaptive_error_percent: 15,
    default_level: 'non_interactive',
    clearance_duration_secs: 1800,
    rate_threshold: 100,
    exempt_paths: [],
    browser_integrity_check: true,
    tls_fingerprint_check: false,
    base_difficulty: 20,
    max_difficulty: 24,
    issue_limit_per_min: 120,
    verify_limit_per_min: 300,
  }
}

export const challengeKeys = {
  all: (siteId: string) => ['sites', siteId, 'challenge'] as const,
  config: (siteId: string) => ['sites', siteId, 'challenge', 'config'] as const,
}

export default challengeApi
