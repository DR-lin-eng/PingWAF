import type { ChallengeConfig } from '@/api/types'

export const adaptiveFields = [
  ['adaptive_min_rps', 1, 10_000_000],
  ['adaptive_latency_ms', 20, 60_000],
  ['adaptive_error_percent', 1, 100],
] as const

export function validAdaptive(config: ChallengeConfig) {
  return adaptiveFields.every(([key, min, max]) =>
    Number.isInteger(config[key]) && config[key] >= min && config[key] <= max,
  )
}
