import { apiClient } from './client'

export type DbKind = 'asn' | 'country'

export interface GeoDatabase {
  edges_online: number
  edges_synced: number
  active: boolean
  path: string
  path_from_env: boolean
  configured: boolean
  manual: boolean
  database_type: string | null
  build_time: string | null
  error: string | null
  sha256: string | null
  auto_update: boolean
  last_checked: string | null
  last_sync_error: string | null
}

export interface FeedPolicy {
  mode: 'off' | 'monitor' | 'block'
  auto_update: boolean
  interval_minutes: number
}

export interface NewFeed extends FeedPolicy {
  name: string
  kind: 'json' | 'crs'
  source_url?: string | null
}

export interface RuleFeed extends NewFeed {
  edges_online?: number
  edges_synced?: number
  id: string
  version: string | null
  checksum: string | null
  rule_count: number
  rules: { name: string; expression: string; action: string; severity: number }[]
  last_checked_at: string | null
  last_synced_at: string | null
  last_error: string | null
}

const dbPath = (kind: DbKind) => '/' + kind + '/database'
const feedsPath = (site: string) => '/sites/' + site + '/rule-subscriptions'

export const geoDbApi = {
  show: (kind: DbKind) => apiClient.get<GeoDatabase>(dbPath(kind)),
  configure: (kind: DbKind, auto_update: boolean) => apiClient.put<GeoDatabase>(dbPath(kind), { auto_update }),
  sync: (kind: DbKind) => apiClient.post<GeoDatabase>(dbPath(kind) + '/sync'),
  upload: (kind: DbKind, file: File) => {
    const body = new FormData()
    body.append('file', file)
    return apiClient.post<GeoDatabase>(dbPath(kind), body)
  },
  remove: (kind: DbKind) => apiClient.delete<GeoDatabase>(dbPath(kind)),
}

export const feedApi = {
  list: (site: string) => apiClient.get<RuleFeed[]>(feedsPath(site)),
  create: (site: string, feed: NewFeed) => apiClient.post<RuleFeed>(feedsPath(site), feed),
  update: (site: string, id: string, policy: FeedPolicy) =>
    apiClient.put<RuleFeed>(feedsPath(site) + '/' + id, policy),
  sync: (site: string, id: string) => apiClient.post<RuleFeed>(feedsPath(site) + '/' + id + '/sync'),
  remove: (site: string, id: string) => apiClient.delete(feedsPath(site) + '/' + id),
}
