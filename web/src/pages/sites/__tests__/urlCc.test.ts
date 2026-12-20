import { describe, expect, it } from 'vitest'
import type { AdaptiveReport, HotPath, UrlCcReport } from '@/api/types'
import { ccIncidents, newUrlRule, validateUrlRule } from '../urlCc'

const hot: HotPath = {
  method: 'POST', path: '/orders', hits: 7000, ips: 350, peak_rps: 1200, errors: 30,
  rejected: 10, latency_ms: 129, filtered: 8,
}
const rule = newUrlRule(hot)
const sample: AdaptiveReport['sample'] = {
  level: 0, requests_per_second: 3, baseline_rps: 4, baseline_latency_ms: 120,
  origin_latency_ms: 109, hot_route_percent: 100, origin_samples: 15, seeded_from_logs: true,
  origin_error_percent: 0, active_requests: 0, mitigated: 4, healthy_windows: 25,
  suspicious_percent: 0, observe: false,
}

describe('URL CC', () => {
  it('starts in monitor mode even for a busy endpoint and preserves method', () => {
    expect(rule).toMatchObject({ method: 'POST', path: '/orders', match_type: 'exact', mode: 'monitor' })
    expect(validateUrlRule(rule, [], -1)).toBeNull()
  })
  it('validates URL scopes and duplicate rules without widening them', () => {
    for (const path of ['', 'abc', '/a b', '/a?query', '/api/*', '/a%20b', '/a/../b', '/a//b', '/x#y', '/' + '中'.repeat(171)]) {
      expect(validateUrlRule({ ...rule, path }, [], -1), path).toBe('invalidPath')
    }
    expect(validateUrlRule({ ...rule, path: '/api/', match_type: 'prefix' }, [], -1)).toBe('invalidPath')
    expect(validateUrlRule(rule, [rule], -1)).toBe('duplicate')
    expect(validateUrlRule(rule, [rule], 0)).toBeNull()
    expect(validateUrlRule({ ...rule, method: 'GET' }, [rule], -1)).toBeNull()
    expect(validateUrlRule({ ...rule, name: '订'.repeat(34) }, [], -1)).toBe('invalidName')
  })
  it('allows zero only with at least one active limit', () => {
    expect(validateUrlRule({ ...rule, ip_rpm: 0 }, [], -1)).toBe('invalidBudget')
    expect(validateUrlRule({ ...rule, ip_rpm: 0, min_rps: 5 }, [], -1)).toBeNull()
    for (const limit of [-1, 0.01, NaN, 1_000_001]) {
      expect(validateUrlRule({ ...rule, max_inflight: limit }, [], -1)).toBe('invalidBudget')
    }
  })
  it('keeps recent matches, ranks active pressure first and omits stale entries', () => {
    const now = 1_800_000_000
    const reported_at = new Date(now * 1000).toISOString()
    const edge = { reported_at, agent_id: 'node' }
    const report: UrlCcReport = {
      ...edge,
      items: [now - 30, now - 901].map((last_hit_at, index) => ({
        ...rule, sample, last_hit_at, rule_id: 'url_cc:' + index, rule_index: index, revision: 2,
        ip_hits: 0, rate_hits: 1, inflight_hits: 0, adaptive_hits: 0, signals: [],
      })),
    }
    const site = { ...edge, sample: { ...sample, level: 3, last_pressure_at: now - 200 } }
    expect(ccIncidents([site], [report]).map(r => r.rule)).toEqual(['adaptive_cc', 'url_cc:0'])
    expect(ccIncidents([{ ...edge, sample }], [])).toHaveLength(0)
  })
})

describe('URL CC admission limits', () => {
  const alone = { ...rule, ip_rpm: 0 }
  const ip_burst = { requests: 5, window_secs: 2, cooldown_secs: 0 }
  const waiting_room = { active_ips: 4096, idle_secs: 30, queue_size: 8192 }
  const error_limit = { threshold: 2, window_secs: 10, cooldown_secs: 60, status_codes: [401, 403], include_basic_auth: true }
  it('accepts standalone limits without turning on other checks', () => {
    for (const options of [{ ip_burst }, { error_limit }, { waiting_room, method: 'GET' }]) {
      expect(validateUrlRule({ ...alone, ...options }, [], -1)).toBeNull()
    }
    expect(newUrlRule().ip_burst).toBeUndefined()
    expect(newUrlRule().waiting_room).toBeUndefined()
    expect(newUrlRule().error_limit).toBeUndefined()
  })
  it('checks integer bounds, error code selection and method restrictions', () => {
    for (const requests of [0, 0.1, 100_001, NaN, Infinity]) {
      expect(validateUrlRule({ ...rule, ip_burst: { ...ip_burst, requests } }, [], -1)).toBe('invalidBurst')
    }
    for (const status_codes of [[], [401, 401], [400], [401, 500], [401, 399]]) {
      expect(validateUrlRule({ ...rule, error_limit: { ...error_limit, status_codes } }, [], -1)).toBe('invalidCodes')
    }
    expect(validateUrlRule({ ...rule, error_limit: { ...error_limit, cooldown_secs: 0 } }, [], -1)).toBe('invalidErrors')
    expect(validateUrlRule({ ...rule, waiting_room }, [], -1)).toBe('roomMethod')
    const sale = { ...rule, method: 'GET', waiting_room }
    expect(validateUrlRule({ ...sale, waiting_room: { ...waiting_room, idle_secs: 4 } }, [], -1)).toBe('invalidRoom')
    expect(validateUrlRule({ ...sale, path: '/shop' }, [sale], -1)).toBe('tooManySlots')
    expect(validateUrlRule(sale, [sale], 0)).toBeNull()
  })
})
