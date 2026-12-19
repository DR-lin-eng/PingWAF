import type { DefenseBucket, DefenseRange, DefenseSeries, DefenseSource, LiveDefense } from '@/api/defenseAnalytics'

export type Period = 'today' | 'yesterday' | 'custom'

export function defenseWindow(period: Period, start: string, end: string, now: number): DefenseRange | null {
  const today = new Date(now)
  today.setHours(0, 0, 0, 0)
  const yesterday = new Date(today)
  yesterday.setDate(yesterday.getDate() - 1)
  const from = period === 'today' ? +today : period === 'yesterday' ? +yesterday : +new Date(start)
  const to = period === 'today' ? Math.max(now, from + 1000) : period === 'yesterday' ? +today : +new Date(end)
  if (!Number.isFinite(from) || !Number.isFinite(to) || to - from < 1000 || to - from > 31 * 86400000) return null
  const previous = period === 'today' ? +yesterday : from - (to - from)
  return { from: new Date(from).toISOString(), to: new Date(to).toISOString(), compare_from: new Date(previous).toISOString() }
}

export function expandSeries(data: DefenseSeries | LiveDefense) {
  const step = 'step' in data ? data.step : 5
  const start = Date.parse(data.from)
  const end = Date.parse(data.to)
  const buckets = new Map(data.points.map(point => [point.time, point]))
  const count = Math.max(0, Math.min(1441, Math.ceil((end - start) / (step * 1000))))
  return Array.from({ length: count }, (_, index) => {
    const time = start + index * step * 1000
    const point = buckets.get(time) ?? { time, requests: 0, filtered: 0, challenged: 0, ips: 0, bytes: 0 }
    const seconds = Math.max(1, Math.min(step, (end - time) / 1000))
    return { ...point, passed: Math.max(0, point.requests - point.filtered), qps: point.requests / seconds, bps: point.bytes / seconds }
  })
}

export function totalTraffic(points: DefenseBucket[]) {
  return points.reduce((total, row) => ({
    requests: total.requests + row.requests,
    filtered: total.filtered + row.filtered,
    challenged: total.challenged + row.challenged,
    bytes: total.bytes + row.bytes,
  }), { requests: 0, filtered: 0, challenged: 0, bytes: 0 })
}

export function weekSeries(sources: DefenseSource[], end: string) {
  const origin = Date.parse(end) - 7 * 86400000
  const days = sources.filter(r => r.kind === 'day')
  return Array.from({ length: 7 }, (_, i) => {
    const time = origin + i * 86400000
    return { time, count: days.find(d => Date.parse(d.label) === time)?.count ?? 0 }
  })
}

export function delta(value: number, before: number) {
  if (before <= 0) return value === 0 ? 0 : null
  return Math.round((value / before - 1) * 1000) / 10
}
