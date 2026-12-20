import type { AdaptiveReport, HotPath, UrlCcReport, UrlCcRule } from '@/api/types'

export const MAX_URL_RULES = 32
export const methods = ['*', 'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']
export const budgets = ['ip_rpm', 'max_rps', 'max_inflight', 'min_rps'] as const
export const urlScope = (rule: UrlCcRule) => [rule.method, rule.match_type, rule.path].join(' ')
const bytes = (s: string) => new TextEncoder().encode(s).length

/** A suggestion never enables blocking. Operators choose hard ceilings explicitly. */
export function newUrlRule(row?: HotPath): UrlCcRule {
  const path = row?.path ?? ''
  const method = row && methods.includes(row.method) ? row.method : 'GET'
  const name = row ? method + ' ' + path : ''
  return {
    name: bytes(name) <= 100 ? name : '', enabled: true, method, path, match_type: 'exact',
    mode: 'monitor', ip_rpm: 120, max_rps: 0, max_inflight: 0, min_rps: 0,
  }
}

export function hasAdmission(rule: UrlCcRule) {
  return !!(rule.ip_burst || rule.error_limit || rule.waiting_room)
}

function inRange(n: number, min: number, max: number) {
  return Number.isInteger(n) && n >= min && n <= max
}

export function validateUrlRule(rule: UrlCcRule, rules: UrlCcRule[], index: number) {
  if (!rule.name.trim() || bytes(rule.name) > 100 || /\p{Cc}/u.test(rule.name)) return 'invalidName'
  const p = rule.path
  if (!p.startsWith('/') || bytes(p) > 512 || /[\s\p{Cc}?#*\\%]/u.test(p) ||
      p.includes('//') || p.includes('..;') || p.split('/').some(s => s === '.' || s === '..') ||
      (rule.match_type === 'prefix' && p !== '/' && p.endsWith('/'))) return 'invalidPath'
  if (!methods.includes(rule.method) || !['exact', 'prefix'].includes(rule.match_type) ||
      !['throttle', 'monitor', 'challenge'].includes(rule.mode)) return 'invalidRule'
  const { ip_burst: burst, error_limit: errors, waiting_room: room } = rule
  if (burst && (!inRange(burst.requests, 1, 100_000) || !inRange(burst.window_secs, 1, 60) ||
    !inRange(burst.cooldown_secs, 0, 3600))) return 'invalidBurst'
  if (errors) {
    const codes = errors.status_codes
    if (!inRange(codes.length, 1, 16) || codes.some(code => !inRange(code, 400, 499)) ||
      new Set(codes).size !== codes.length || (errors.include_basic_auth && !codes.includes(401))) return 'invalidCodes'
    if (!inRange(errors.threshold, 1, 100_000) || !inRange(errors.window_secs, 1, 600) ||
      !inRange(errors.cooldown_secs, 1, 3600)) return 'invalidErrors'
  }
  if (room) {
    if (rule.method !== 'GET') return 'roomMethod'
    if (!inRange(room.active_ips, 1, 4096) || !inRange(room.idle_secs, 5, 3600) ||
      !inRange(room.queue_size, 1, 8192)) return 'invalidRoom'
    const slots = rules.reduce((sum, r, i) => i === index || !r.waiting_room
      ? sum : sum + r.waiting_room.active_ips + r.waiting_room.queue_size, 0)
    if (slots + room.active_ips + room.queue_size > 16_384) return 'tooManySlots'
  }
  if ((!hasAdmission(rule) && budgets.every(key => rule[key] === 0)) || budgets.some(key =>
    !Number.isInteger(rule[key]) || rule[key] < 0 || rule[key] > (key === 'max_inflight' ? 1_000_000 : 10_000_000),
  )) return 'invalidBudget'
  if (rules.some((r, i) => i !== index && urlScope(r) === urlScope(rule))) return 'duplicate'
  if (index < 0 && rules.length >= MAX_URL_RULES) return 'full'
  return null
}

/** Rank a node's current state above a recently recovered rule. Compare
 * timestamps with the heartbeat clock so a paused view remains stable. */
export function ccIncidents(site: AdaptiveReport[], reports: UrlCcReport[]) {
  const rows = [
    ...site.map(r => ({
      key: r.agent_id, label: '', path: '', rule: 'adaptive_cc', edge: r.agent_id, time: r.reported_at,
      signals: r.signals ?? [], last: r.last_signals ?? [], sample: r.sample, lastHit: 0,
    })),
    ...reports.flatMap(r => r.items.map(item => ({
      key: r.agent_id + '/' + item.rule_index, label: item.name,
      path: item.method + ' ' + item.path, rule: item.rule_id, edge: r.agent_id, time: r.reported_at,
      signals: item.signals, last: item.last_signals ?? [], sample: item.sample, lastHit: item.last_hit_at ?? 0,
    }))),
  ]
  return rows.map(r => ({ ...r, latest: Math.max(r.lastHit, r.sample.last_pressure_at ?? 0) }))
    .filter(r => r.sample.level > 0 || (r.latest > 0 && Math.abs(Date.parse(r.time) / 1000 - r.latest) <= 900))
    .sort((a, b) => b.sample.level - a.sample.level || b.latest - a.latest)
}
