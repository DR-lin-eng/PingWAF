import { apiClient } from './client'

export interface DefenseBucket {
  time: number
  requests: number
  filtered: number
  challenged: number
  ips: number
  bytes: number
}
export interface DefenseRange { from: string; to: string; compare_from: string }
export interface DefenseSeries extends DefenseRange {
  step: number
  points: DefenseBucket[]
  previous: DefenseBucket
}
export interface DefenseSource {
  kind: 'country' | 'ip' | 'day' | 'kind'
  label: string
  country: string | null
  count: number
}
export interface DefenseEvent {
  time: string
  ip: string
  country: string | null
  host: string | null
  kind: string
  rule: string | null
  action: string
}
export interface LiveDefense {
  from: string
  to: string
  points: DefenseBucket[]
  events: DefenseEvent[]
}
export const defenseAnalytics = {
  series: (site_id: string, range: DefenseRange, signal: AbortSignal) =>
    apiClient.get<DefenseSeries>('/analytics/defense', { query: { ...range, site_id }, signal }),
  sources: (site_id: string, range: DefenseRange, signal: AbortSignal) =>
    apiClient.get<DefenseSource[]>('/analytics/defense/sources', { query: { ...range, site_id }, signal }),
  live: (site_id: string, signal: AbortSignal) =>
    apiClient.get<LiveDefense>('/analytics/defense/live', { query: { site_id }, signal }),
}
