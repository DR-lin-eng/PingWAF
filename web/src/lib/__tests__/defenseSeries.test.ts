import { describe, expect, it } from 'vitest'
import { defenseWindow, expandSeries, totalTraffic, weekSeries, delta } from '../defenseSeries'
import { defaultChallengeConfig } from '@/api/challenge'
import { defaultBotConfig } from '@/api/bot'
import { validAdaptive } from '@/pages/sites/adaptive'

describe('defense time ranges', () => {
  it('compares today to the same elapsed period and rolls at local midnight', () => {
    const now = +new Date(2026, 11, 19, 11, 0)
    const current = defenseWindow('today', '', '', now)!
    const yesterday = defenseWindow('yesterday', '', '', now)!
    expect(current.from).toBe(yesterday.to)
    expect(current.compare_from).toBe(yesterday.from)
    expect(Date.parse(current.to) - Date.parse(current.from)).toBe(11 * 3600000)
  })
  it('rejects invalid, reversed, and unbounded time ranges', () => {
    expect(defenseWindow('custom', '', '', 0)).toBeNull()
    expect(defenseWindow('custom', '2026-12-31', '2026-01-01', 0)).toBeNull()
    expect(defenseWindow('custom', '2026-01-01', '2026-04-01', 0)).toBeNull()
    expect(delta(99, 0)).toBeNull()
    expect(delta(0, 0)).toBe(0)
    expect(delta(78, 100)).toBe(-22)
  })
  it('fills empty buckets and preserves exact numbers and units', () => {
    const data = {
      from: new Date(0).toISOString(), to: new Date(15000).toISOString(), events: [],
      points: [{ time: 5000, requests: 12, filtered: 3, challenged: 1, bytes: 1000, ips: 4 }],
    }
    const rows = expandSeries(data)
    expect(rows).toHaveLength(3)
    expect(rows.map(r => r.qps)).toEqual([0, 2.4, 0])
    expect(rows[1]).toMatchObject({ passed: 9, bps: 200, ips: 4 })
    expect(totalTraffic(rows)).toEqual({ requests: 12, filtered: 3, challenged: 1, bytes: 1000 })
    expect(weekSeries([], data.to)).toHaveLength(7)
  })
})

describe('opt-in protections', () => {
  it('requires explicit activation and validates the edge limits', () => {
    const config = defaultChallengeConfig()
    expect(config.adaptive_enabled).toBe(false)
    expect(config.adaptive_enforce_extra_signals).toBe(false)
    expect(config.url_cc_rules).toEqual([])
    expect(validAdaptive(config)).toBe(true)
    expect(validAdaptive({ ...config, adaptive_error_percent: 101 })).toBe(false)
    expect(validAdaptive({ ...config, adaptive_latency_ms: 0 })).toBe(false)
    expect(validAdaptive({ ...config, adaptive_min_rps: 1.2 })).toBe(false)
    expect(defaultBotConfig('site')).toMatchObject({
      enabled: false, js_detection: false, automation_exceptions: [], blocked_tls_fingerprints: [],
    })
  })
})
