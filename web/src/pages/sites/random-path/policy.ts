import type { RandomPathConfig } from '@/api/randomPath'

export const limits = [
  ['min_rps', 1, 1_000_000],
  ['new_percent', 30, 100],
  ['min_sources', 2, 64],
  ['max_rps', 1, 1_000_000],
  ['max_inflight', 1, 100_000],
  ['latency_ms', 20, 60_000],
] as const

const segment = (s: string) => !!s && !['.', '..'].includes(s) && !s.includes('..;')

export function validTemplate(p: string) {
  if (p === '/') return true
  if (!p.startsWith('/') || p.endsWith('/') || /[?#\\%\s]/.test(p) ||
      new TextEncoder().encode(p).length > 256 || Array.from(p).some(ch => {
        const n = ch.charCodeAt(0)
        return n < 32 || (n >= 127 && n <= 159)
      })) return false
  if (p.endsWith('/*')) {
    const base = p.slice(0, -2)
    return !!base && !/[*{}]/.test(base) && base.slice(1).split('/').every(segment)
  }
  const parts = p.slice(1).split('/')
  return !p.includes('*') && parts.every((s, i) =>
    segment(s) && (!/[{}]/.test(s) || ['{id}', '{uuid}', '{hash}'].includes(s) ||
      (i === parts.length - 1 && /^[^{}]*\{hash\}[^{}]*$/.test(s))))
}

export function validate(config: RandomPathConfig) {
  for (const [key, min, max] of limits) {
    const n = config[key]
    if (!Number.isInteger(n) || n < min || n > max) return { key, min, max }
  }
  const paths = config.normal_paths
  if (paths.length > 32 || paths.length !== new Set(paths).size || !paths.every(validTemplate)) {
    return { key: 'normal_paths' as const }
  }
  return null
}

export function parsePaths(raw: string) {
  return raw.split('\n').map(line => line.trim()).filter(Boolean)
}
