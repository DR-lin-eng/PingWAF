import type { HeaderRule, HttpDefense } from '@/api/httpDefense'
import type { WafSettings } from '@/api/types'
import { defaultWafAutoBan } from '@/api/wafSettings'

export function emptyHeader(): HeaderRule {
  return { name: '', operator: 'present', value: '' }
}

export function makeDraft(settings: WafSettings) {
  const saved = settings.http_defense ?? {}
  const requests = saved.requests
  const window = { mode: 'off' as const, window_secs: 60, duration_secs: 300 }
  return {
    updated: settings.updated_at,
    auto: settings.auto_ban ?? defaultWafAutoBan,
    requests: {
      mode: requests?.mode ?? 'off',
      method_policy: requests?.method_policy ?? 'deny',
      methods: requests?.methods.join(', ') ?? 'TRACE, TRACK, CONNECT',
      content_types: requests?.content_types.join(', ') ?? '',
    },
    headers: saved.headers ?? { mode: 'off' as const, rules: [] as HeaderRule[] },
    challenge: saved.challenge ?? { ...window, threshold: 5, unanswered_threshold: 0 },
    directory: {
      ...(saved.directory ?? { ...window, threshold: 30, distinct_paths: 15, ignore_static: true }),
      exclude_prefixes: saved.directory?.exclude_prefixes.join('\n') ?? '',
    },
    errors: saved.errors ?? { mode: 'off' as const, include_success: false },
  }
}

export type Draft = ReturnType<typeof makeDraft>

const token = /^[0-9A-Za-z!#$%&'*+.^_|~\x60-]+$/
const mediaType = /^[0-9A-Za-z!#$%&'+.^_|~\x60-]+\/[0-9A-Za-z!#$%&'+.^_|~\x60-]+$/
const split = (s: string) => s.trim().split(/[,，\s]+/).filter(Boolean)
const unique = (items: string[], max: number) =>
  items.length <= max && new Set(items.map(s => s.toLowerCase())).size === items.length

export function presenceOnly(name: string) {
  return ['authorization', 'proxy-authorization', 'cookie', 'x-api-key',
    'api-key', 'x-auth-token', 'x-access-token'].includes(name.trim().toLowerCase())
}

export const usesValue = (op: HeaderRule['operator']) => op !== 'present' && op !== 'missing'

export function withName(rule: HeaderRule, name: string): HeaderRule {
  if (presenceOnly(name) && usesValue(rule.operator)) return { name, operator: 'present', value: '' }
  return { ...rule, name }
}

const within = (n: number, min: number, max: number) => Number.isInteger(n) && n >= min && n <= max

// A missing module is off. Keeping the object for a configured disabled
// module preserves its settings when the operator turns it back on.
export function serialize(d: Draft, saved: HttpDefense = {}): HttpDefense {
  const result: HttpDefense = {}
  if (d.requests.mode !== 'off' || saved.requests) {
    result.requests = {
      ...d.requests, methods: split(d.requests.methods).map(s => s.toUpperCase()),
      content_types: split(d.requests.content_types).map(s => s.toLowerCase()),
    }
  }
  if (d.headers.mode !== 'off' || saved.headers) {
    result.headers = {
      mode: d.headers.mode,
      rules: d.headers.rules.map(r => ({ ...r, name: r.name.trim(), value: usesValue(r.operator) ? r.value : '' })),
    }
  }
  if (d.challenge.mode !== 'off' || saved.challenge) result.challenge = d.challenge
  if (d.directory.mode !== 'off' || saved.directory) {
    result.directory = {
      ...d.directory,
      exclude_prefixes: d.directory.exclude_prefixes.split('\n').map(p => p.trim()).filter(Boolean),
    }
  }
  if (d.errors.mode !== 'off' || saved.errors) result.errors = d.errors
  return result
}

export function issue(policy: HttpDefense, auto: Draft['auto']) {
  const { requests, headers, directory, challenge } = policy
  if (requests) {
    const { methods, content_types } = requests
    if (!unique(methods, 32) || methods.some(m => m.length > 32 || !token.test(m) || m.includes('*')) ||
        (requests.mode !== 'off' && !methods.length && (requests.method_policy === 'allow' || !content_types.length))) {
      return 'badMethods'
    }
    if (!unique(content_types, 24) || content_types.some(t => t.length > 127 || !mediaType.test(t))) return 'badTypes'
  }
  if (headers) {
    if ((headers.mode !== 'off' && !headers.rules.length) || headers.rules.length > 32 ||
        headers.rules.some(r => !token.test(r.name) || r.name.length > 96 ||
          (usesValue(r.operator) && (presenceOnly(r.name) || !r.value.trim() ||
            r.value.length > 256 || !/^[\x20-\x7e]+$/.test(r.value))))) return 'badHeaders'
  }
  for (const w of [auto, challenge, directory]) {
    if (!w) continue
    if (!within(w.threshold, w === directory ? 2 : 1, w === directory ? 256 : 100) ||
        !within(w.window_secs, 1, 600) || !within(w.duration_secs, 1, 86400)) return 'badWindow'
  }
  if (challenge && challenge.unanswered_threshold !== 0 &&
      (challenge.window_secs < 15 || !within(challenge.unanswered_threshold, 3, 200))) return 'badUnanswered'
  if (directory) {
    if (!within(directory.distinct_paths, 2, directory.threshold)) return 'badDistinct'
    const paths = directory.exclude_prefixes
    if (!unique(paths, 32) || paths.some(p => new TextEncoder().encode(p).length > 256 ||
        !p.startsWith('/') || /[?#\\*%\s]/.test(p) ||
        p.slice(1).split('/').some(part => !part || part === '.' || part === '..'))) return 'badPaths'
  }
  return null
}
