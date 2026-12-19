import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { Link, useNavigate } from 'react-router-dom'
import {
  AreaChart,
  Area,
  LineChart,
  Line,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from 'recharts'
import {
  Globe,
  Desktop,
  ArrowsDownUp,
  ShieldSlash,
  Gauge,
  Database,
  ArrowRight,
  Lightning,
  Clock,
  UploadSimple,
  Cpu,
  Info,
  Users,
} from '@phosphor-icons/react'
import { PageHeader } from '@/components/PageHeader'
import { TopIpsTable, TopRulesTable } from '@/components/waf/TopRankingTables'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Select } from '@/components/ui/Select'
import { EmptyState } from '@/components/ui/EmptyState'
import { Tooltip as InfoTooltip } from '@/components/ui/Tooltip'
import { Table, type Column } from '@/components/ui/Table'
import { ErrorState } from '@/components/ErrorState'
import { DonutChart } from '@/components/charts/DonutChart'
import { Skeleton, SkeletonRows } from '@/components/ui/Skeleton'
import { analyticsApi, analyticsKeys } from '@/api/analytics'
import { groupStatusCodes } from '@/api/traffic'
import { agentsApi, agentKeys } from '@/api/agents'
import { fetchSystemMetrics, debugKeys } from '@/api/debug'
import { useAuthStore } from '@/stores/authStore'
import { useSitesList } from '@/hooks'
import { buildLogsDrillDownUrl } from '@/lib/logDrillDown'
import { cn } from '@/lib/utils'
import {
  failureReference,
  useRetryBackoff,
} from '@/lib/errorMessages'
import {
  displayTimeZone,
  formatBitrate,
  formatBucket,
  formatCompactNumber,
  formatLatency,
  formatNumber,
  formatPercent,
  formatRawValue,
  formatSize,
  formatTime,
} from '@/lib/format'
import type { RangeQuery, TopPath, TrafficRange } from '@/api/types'

/** Preset windows, in hours. The API caps a single range at 31 days. */
const RANGE_OPTIONS = [
  { value: '1', label: '1h' },
  { value: '6', label: '6h' },
  { value: '24', label: '24h' },
  { value: '72', label: '3d' },
  { value: '168', label: '7d' },
  { value: '720', label: '30d' },
]

/** 60s polling cadence — keep dashboard refresh light; staleTime is half the period. */
const REFRESH_MS = 60_000
const REFRESH_STALE_MS = REFRESH_MS / 2

/** Stroke palette for the per-site traffic lines (capped at 8 sites server-side). */
const SITE_LINE_COLORS = [
  '#f6821f',
  '#18794e',
  '#2f6fed',
  '#e54d2a',
  '#8b5cf6',
  '#0891b2',
  '#ca8a04',
  '#db2777',
]

/**
 * Slice palette of the status-code pie — the same four the traffic page uses
 * (`web/src/pages/sites/TrafficPage.tsx`), one per response family, so the two
 * pages cannot colour 4xx differently.
 */
const STATUS_PIE_COLORS = ['#18794e', '#0051c3', '#ffb224', '#e54d2a']

/** Shared recharts tooltip styling: the traffic page's, verbatim. */
const CHART_TOOLTIP_STYLE = {
  background: 'var(--color-bg-elevated)',
  border: '1px solid var(--color-border-line)',
  borderRadius: 8,
  fontSize: 12,
  color: 'var(--color-text-default)',
}

/** Badge tone matching the HTTP class of a status code. */
function statusCodeTone(code: number): 'success' | 'info' | 'warning' | 'danger' {
  if (code < 300) return 'success'
  if (code < 400) return 'info'
  if (code < 500) return 'warning'
  return 'danger'
}

function intervalFor(hours: number): 'minute' | 'hour' | 'day' {
  if (hours <= 2) return 'minute'
  if (hours <= 96) return 'hour'
  return 'day'
}

/** Bucket width for the egress chart: fine 5s steps for short windows only. */
function trafficStepFor(hours: number): number {
  if (hours <= 2) return 5
  if (hours <= 6) return 30
  if (hours <= 24) return 300
  if (hours <= 168) return 900
  return 3600
}

/** Preset dashboard window → traffic range label used by `/analytics/client-types`. */
function trafficRangeFor(hours: number): TrafficRange {
  if (hours <= 1) return '1h'
  if (hours <= 6) return '6h'
  if (hours <= 24) return '24h'
  if (hours <= 168) return '7d'
  return '30d'
}

export function DashboardPage() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [hours, setHours] = useState(24)
  const [siteId, setSiteId] = useState<string>('')
  const isAdmin = useAuthStore((s) => s.user?.role) === 'admin'

  const { data: sites } = useSitesList()

  // Recomputed only when the window or the site filter changes, so the 30s
  // refetch keeps a stable query key and does not invalidate the cache each tick.
  const range = useMemo<RangeQuery>(() => {
    const to = new Date()
    const from = new Date(to.getTime() - hours * 3600_000)
    return {
      from: from.toISOString(),
      to: to.toISOString(),
      interval: intervalFor(hours),
      ...(siteId ? { site_id: siteId } : {}),
    }
  }, [hours, siteId])

  const rankingLogUrl = (tab: 'access' | 'security', q: string) =>
    buildLogsDrillDownUrl({ tab, q, hours, siteId, range })
  const drillDown = (tab: 'access' | 'security', q: string) =>
    navigate(rankingLogUrl(tab, q))

  const summary = useQuery({
    queryKey: analyticsKeys.summary(range),
    queryFn: () => analyticsApi.summary(range),
    refetchInterval: REFRESH_MS,
    staleTime: REFRESH_STALE_MS,
  })

  const traffic = useQuery({
    queryKey: analyticsKeys.traffic(range),
    queryFn: () => analyticsApi.requestsOverTime(range),
    refetchInterval: REFRESH_MS,
    staleTime: REFRESH_STALE_MS,
  })

  const bandwidth = useQuery({
    queryKey: analyticsKeys.bandwidth({ ...range, step: trafficStepFor(hours) }),
    queryFn: () => analyticsApi.traffic({ ...range, step: trafficStepFor(hours) }),
    refetchInterval: REFRESH_MS,
    staleTime: REFRESH_STALE_MS,
  })

  const topIps = useQuery({
    queryKey: analyticsKeys.topIps({ ...range, blocked_only: true }),
    queryFn: () => analyticsApi.topIps({ ...range, limit: 8, blocked_only: true }),
    refetchInterval: REFRESH_MS,
    staleTime: REFRESH_STALE_MS,
  })

  const topRules = useQuery({
    queryKey: analyticsKeys.topRules(range),
    queryFn: () => analyticsApi.topRules({ ...range, limit: 6 }),
    refetchInterval: REFRESH_MS,
    staleTime: REFRESH_STALE_MS,
  })

  // Per-site series only make sense across sites, so the chart is hidden
  // while a single site is selected.
  const siteTraffic = useQuery({
    queryKey: analyticsKeys.sitesOverTime(range),
    queryFn: () => analyticsApi.sitesOverTime(range),
    refetchInterval: REFRESH_MS,
    staleTime: REFRESH_STALE_MS,
    enabled: !siteId,
  })

  const topPaths = useQuery({
    queryKey: analyticsKeys.topPaths(range),
    queryFn: () => analyticsApi.topPaths({ ...range, limit: 8 }),
    refetchInterval: REFRESH_MS,
    staleTime: REFRESH_STALE_MS,
  })

  const statusCodes = useQuery({
    queryKey: analyticsKeys.statusCodes(range),
    queryFn: () => analyticsApi.statusCodes(range),
    refetchInterval: REFRESH_MS,
    staleTime: REFRESH_STALE_MS,
  })

  const activeVisitors = useQuery({
    queryKey: analyticsKeys.activeVisitors({
      ...(siteId ? { siteId } : {}),
      minutes: 5,
    }),
    queryFn: () =>
      analyticsApi.activeVisitors({ ...(siteId ? { siteId } : {}), minutes: 5 }),
    refetchInterval: REFRESH_MS,
    staleTime: REFRESH_STALE_MS,
  })

  const clientTypes = useQuery({
    queryKey: analyticsKeys.clientTypes({
      ...(siteId ? { siteId } : {}),
      range: trafficRangeFor(hours),
    }),
    queryFn: () =>
      analyticsApi.clientTypes({
        ...(siteId ? { siteId } : {}),
        range: trafficRangeFor(hours),
      }),
    refetchInterval: REFRESH_MS,
    staleTime: REFRESH_STALE_MS,
  })

  const agents = useQuery({
    queryKey: agentKeys.list(),
    queryFn: () => agentsApi.list(),
    select: (page) => page.items,
    refetchInterval: REFRESH_MS,
    staleTime: REFRESH_STALE_MS,
  })

  const siteOptions = useMemo(
    () => [
      { value: '', label: t('pages.dashboard.allSites') },
      ...(sites ?? []).map((s) => ({ value: s.id, label: s.domain })),
    ],
    [sites, t],
  )

  const spanMs = hours * 3600_000
  const chartData = useMemo(
    () =>
      (traffic.data ?? []).map((b) => ({
        label: formatBucket(b.bucket, spanMs),
        requests: b.requests,
        blocked: b.blocked,
        cache_hits: b.cache_hits,
        errors: b.client_errors + b.server_errors,
      })),
    [traffic.data, spanMs],
  )

  // The API returns one row per (bucket, site); pivot into one object per
  // bucket with a column per site so recharts can draw one line per site.
  const siteTrafficData = useMemo(() => {
    const domains: string[] = []
    const names = new Map<string, string>()
    const buckets = new Map<string, Record<string, string | number>>()
    for (const point of siteTraffic.data ?? []) {
      if (!names.has(point.site_domain)) {
        names.set(point.site_domain, point.site_name || point.site_domain)
        domains.push(point.site_domain)
      }
      let bucket = buckets.get(point.bucket)
      if (!bucket) {
        bucket = { bucket: point.bucket }
        buckets.set(point.bucket, bucket)
      }
      bucket[point.site_domain] = point.requests
    }
    const data = [...buckets.values()]
      .sort((a, b) => String(a.bucket).localeCompare(String(b.bucket)))
      .map((bucket) => ({ ...bucket, label: formatBucket(bucket.bucket, spanMs) }))
    return { data, domains, names }
  }, [siteTraffic.data, spanMs])

  const statusRows = useMemo(() => statusCodes.data ?? [], [statusCodes.data])
  const statusTotal = statusRows.reduce((sum, row) => sum + row.requests, 0)
  // The card keeps the pie for the family split and only the seven busiest
  // exact codes beside it; the full list lives on the traffic page.
  const topStatusRows = useMemo(
    () => [...statusRows].sort((a, b) => b.requests - a.requests).slice(0, 7),
    [statusRows],
  )

  // The pie groups the codes into response families (2xx/3xx/4xx/5xx) exactly
  // as the traffic page does — individual codes stay listed underneath, so the
  // per-status numbers the dashboard always showed are not lost.
  const statusFamilies = useMemo(
    () => groupStatusCodes(statusCodes.data ?? []),
    [statusCodes.data],
  )

  const siteCount = sites?.length
  const activeSiteCount = sites?.filter((site) => site.status === 'active').length

  const s = summary.data
  const onlineAgents = (agents.data ?? []).filter((a) => a.status === 'online').length
  const totalAgents = agents.data?.length ?? 0
  const egress = bandwidth.data
  const egressAvg =
    egress && spanMs > 0 ? (egress.total_bytes * 8) / (spanMs / 1000) : undefined

  /** Multi-line tooltip body for a KPI: definition, window and sample size (UX-20). */
  const metricHelp = (key: string, sampleCount: number) => (
    <span className="flex max-w-64 flex-col gap-0.5 whitespace-normal text-left">
      <span className="font-medium text-fg">
        {t(`pages.dashboard.metricHelp.${key}`)}
      </span>
      <span>{t('pages.dashboard.metricWindow', { hours })}</span>
      <span>
        {t('pages.dashboard.metricSample', {
          count: formatNumber(sampleCount),
        })}
      </span>
      <span>{t('format.timezone', { zone: displayTimeZone() })}</span>
    </span>
  )

  const stats = [
    {
      key: 'requests',
      label: t('pages.dashboard.requestsWindow'),
      // A zero in the selected window is "no data", not a value (UX-20).
      value: s && s.requests > 0 ? formatCompactNumber(s.requests) : undefined,
      empty: s?.requests === 0,
      raw: s ? formatRawValue(s.requests) : null,
      help: metricHelp('requests', s?.requests ?? 0),
      sub: s
        ? t('pages.dashboard.uniqueIps', { count: formatCompactNumber(s.unique_ips) })
        : undefined,
      icon: ArrowsDownUp,
      tone: 'text-link bg-focus/10',
      detailsTo: '/traffic',
    },
    {
      key: 'visitors',
      label: t('pages.dashboard.activeVisitors'),
      value: activeVisitors.data
        ? formatNumber(activeVisitors.data.active_visitors)
        : undefined,
      empty: false,
      raw: activeVisitors.data
        ? formatRawValue(activeVisitors.data.active_visitors)
        : null,
      help: metricHelp('visitors', activeVisitors.data?.active_visitors ?? 0),
      sub: activeVisitors.data?.as_of
        ? `${t('pages.dashboard.asOf')} ${formatTime(activeVisitors.data.as_of)}`
        : undefined,
      icon: Users,
      tone: 'text-brand bg-brand-soft',
      detailsTo: '/traffic',
    },
    {
      key: 'egress',
      label: t('pages.dashboard.egressWindow'),
      value:
        egress && egress.total_bytes > 0
          ? formatSize(egress.total_bytes)
          : undefined,
      empty: egress?.total_bytes === 0,
      raw: egress ? `${formatRawValue(egress.total_bytes)} B` : null,
      help: metricHelp('egress', egress?.buckets.length ?? 0),
      sub:
        egressAvg !== undefined
          ? `${t('pages.traffic.avgBitrate')}: ${formatBitrate(egressAvg)}`
          : undefined,
      icon: UploadSimple,
      tone: 'text-link bg-focus/10',
    },
    {
      key: 'blocked',
      label: t('pages.dashboard.blockedWindow'),
      value:
        s && s.blocked_requests > 0
          ? formatCompactNumber(s.blocked_requests)
          : undefined,
      empty: s?.blocked_requests === 0,
      raw: s ? formatRawValue(s.blocked_requests) : null,
      help: metricHelp('blocked', s?.blocked_requests ?? 0),
      sub: s
        ? t('pages.dashboard.attackers', {
            count: formatCompactNumber(s.distinct_attackers),
          })
        : undefined,
      icon: ShieldSlash,
      tone: 'text-fg-danger bg-danger/12',
      detailsTo: '/logs?tab=security',
    },
    {
      key: 'security',
      label: t('pages.dashboard.securityEvents'),
      value:
        s && s.security_events > 0
          ? formatCompactNumber(s.security_events)
          : undefined,
      empty: s?.security_events === 0,
      raw: s ? formatRawValue(s.security_events) : null,
      help: metricHelp('security', s?.security_events ?? 0),
      sub: s
        ? t('pages.dashboard.rulesTriggered', {
            count: formatCompactNumber(s.rules_triggered),
          })
        : undefined,
      icon: Lightning,
      tone: 'text-brand bg-brand-soft',
      detailsTo: '/logs?tab=security',
    },
    {
      key: 'agents',
      label: t('pages.dashboard.activeAgents'),
      value: agents.data ? `${onlineAgents}/${totalAgents}` : undefined,
      empty: false,
      raw: agents.data ? `${onlineAgents} / ${totalAgents}` : null,
      help: metricHelp('agents', totalAgents),
      sub: agents.data
        ? t('pages.dashboard.agentsOnline', { count: onlineAgents })
        : undefined,
      icon: Desktop,
      tone: 'text-fg-success bg-success/12',
      detailsTo: '/agents',
    },
    {
      key: 'sites',
      label: t('pages.dashboard.totalSites'),
      value: siteCount === undefined ? undefined : formatNumber(siteCount),
      empty: false,
      raw: siteCount === undefined ? null : String(siteCount),
      help: metricHelp('sites', siteCount ?? 0),
      sub:
        activeSiteCount === undefined
          ? undefined
          : t('pages.dashboard.sitesActive', { count: activeSiteCount }),
      icon: Globe,
      tone: 'text-fg bg-recessed',
      detailsTo: '/sites',
    },
    {
      key: 'cache',
      label: t('pages.dashboard.cacheHitRate'),
      value:
        s && s.requests > 0 ? formatPercent(s.cache_hit_rate) : undefined,
      empty: s?.requests === 0,
      raw: s ? formatPercent(s.cache_hit_rate) : null,
      help: metricHelp('cache', s?.requests ?? 0),
      sub: s
        ? `${formatCompactNumber(s.cache_hits)} ${t('nav.caching')}`
        : undefined,
      icon: Database,
      tone: 'text-fg-success bg-success/12',
    },
    {
      key: 'latency',
      label: t('pages.dashboard.avgLatency'),
      value:
        s && s.requests > 0 ? formatLatency(s.avg_latency_ms) : undefined,
      empty: s?.requests === 0,
      raw: s ? `${formatRawValue(s.avg_latency_ms)} ms` : null,
      help: metricHelp('latency', s?.requests ?? 0),
      sub: s
        ? `${t('pages.dashboard.errors')}: ${formatCompactNumber(
            s.client_errors + s.server_errors,
          )}`
        : undefined,
      icon: Gauge,
      tone: 'text-fg bg-recessed',
      detailsTo: '/traffic',
    },
  ]

  // UX-10: a stable support reference per failure, plus a backoff-gated retry.
  const summaryReference = useMemo(
    () => (summary.error ? failureReference(summary.error) : null),
    [summary.error],
  )
  const retrySummary = useRetryBackoff(() => void summary.refetch())

  const pathColumns: Column<TopPath>[] = [
    {
      key: 'path',
      header: t('pages.dashboard.path'),
      accessor: (r) => r.path,
      cell: (r) => <span className="pw-mono block truncate text-[13px] text-fg">{r.path}</span>,
    },
    {
      key: 'requests',
      header: t('pages.dashboard.hits'),
      accessor: (r) => r.requests,
      align: 'right',
      sortable: true,
      cell: (r) => <span className="tabular-nums">{formatNumber(r.requests)}</span>,
    },
    {
      key: 'cache_hits',
      header: t('pages.dashboard.cacheHits'),
      accessor: (r) => r.cache_hits,
      align: 'right',
      cell: (r) => <span className="tabular-nums text-fg-subtle">{formatNumber(r.cache_hits)}</span>,
    },
    {
      key: 'avg_latency_ms',
      header: t('pages.dashboard.avgLatency'),
      accessor: (r) => r.avg_latency_ms,
      align: 'right',
      cell: (r) => <span className="tabular-nums">{formatLatency(r.avg_latency_ms)}</span>,
    },
  ]

  return (
    <div className="animate-slide-up">
      <PageHeader
        title={t('pages.dashboard.title')}
        description={t('pages.dashboard.description')}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Link className="inline-flex items-center gap-1 text-[13px] font-medium text-fg-brand-strong hover:underline"
              to={'/defense?view=wall' + (siteId ? '&site=' + siteId : '')}><Desktop />{t('wall.wall')}</Link>
            <span className="hidden items-center gap-1.5 text-xs text-fg-subtle sm:inline-flex">
              <Clock weight="duotone" className="h-3.5 w-3.5" />
              {t('pages.dashboard.autoRefresh')}
            </span>
            <Select
              aria-label={t('pages.dashboard.siteFilter')}
              className="h-9 w-44"
              value={siteId}
              options={siteOptions}
              onChange={(e) => setSiteId(e.target.value)}
            />
            <Select
              aria-label={t('pages.dashboard.timeRange')}
              className="h-9 w-24"
              value={String(hours)}
              options={RANGE_OPTIONS}
              onChange={(e) => setHours(Number(e.target.value))}
            />
            <Button
              variant="secondary"
              size="md"
              loading={summary.isFetching}
              onClick={() => {
                void summary.refetch()
                void traffic.refetch()
                void topIps.refetch()
                void topRules.refetch()
                void topPaths.refetch()
                void statusCodes.refetch()
                if (!siteId) void siteTraffic.refetch()
              }}
            >
              {t('common.refresh')}
            </Button>
          </div>
        }
      />

      {/* Stat cards */}
      {summary.isError && !summary.data ? (
        <ErrorState
          error={summary.error}
          reference={summaryReference}
          onRetry={retrySummary.run}
          retrying={summary.isFetching || retrySummary.waiting}
          action={
            retrySummary.waiting ? (
              <span className="text-xs text-fg-subtle">
                {t('errors.retryIn', { seconds: retrySummary.waitSeconds })}
              </span>
            ) : undefined
          }
        />
      ) : (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-6">
          {stats.map((stat) => {
            const Icon = stat.icon
            return (
              <Card key={stat.key} className="p-4">
                <div className="flex items-start justify-between">
                  <span className={cn('flex h-9 w-9 items-center justify-center rounded-lg', stat.tone)}>
                    <Icon weight="duotone" className="h-[18px] w-[18px]" />
                  </span>
                  <InfoTooltip content={stat.help}>
                    <button
                      type="button"
                      aria-label={t('pages.dashboard.metricHelpLabel', { metric: stat.label })}
                      className="rounded-full p-0.5 text-fg-subtle transition-colors hover:bg-recessed hover:text-fg"
                    >
                      <Info weight="duotone" className="h-4 w-4" />
                    </button>
                  </InfoTooltip>
                </div>
                {stat.value === undefined && !stat.empty ? (
                  <div className="mt-3">
                    <Skeleton className="h-7 w-20" />
                    <Skeleton className="mt-2 h-3 w-24" />
                  </div>
                ) : (
                  <>
                    {stat.empty ? (
                      // UX-20: an empty window is not "0" — say so explicitly.
                      <p className="mt-3 text-sm font-medium text-fg-subtle">
                        {t('pages.dashboard.noDataInWindow')}
                      </p>
                    ) : (
                      <p
                        // UX-12: compact KPIs keep the exact figure one hover away.
                        title={
                          stat.raw
                            ? t('format.rawValue', { value: stat.raw })
                            : undefined
                        }
                        className="mt-3 text-2xl font-semibold tracking-tight text-fg-strong tabular-nums"
                      >
                        {stat.value}
                      </p>
                    )}
                    <p className="mt-0.5 text-[13px] text-fg-subtle">{stat.label}</p>
                    {stat.sub && !stat.empty && (
                      <p className="mt-1 text-xs text-fg-subtle tabular-nums">{stat.sub}</p>
                    )}
                    {'detailsTo' in stat && stat.detailsTo && !stat.empty && (
                      <Link
                        to={stat.detailsTo}
                        className="mt-1 inline-block text-xs font-medium text-link hover:underline"
                      >
                        {t('pages.dashboard.viewDetails')}
                      </Link>
                    )}
                  </>
                )}
              </Card>
            )
          })}
          {isAdmin && <SystemCpuCard />}
        </div>
      )}

      {/* Distributions: response status and client mix. Live visitors moved into
          the KPI row above, where it renders as the same compact card. */}
      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader
            title={t('pages.dashboard.statusCodes')}
            description={t('pages.dashboard.statusCodesDescription')}
            action={
              statusTotal > 0 ? (
                <span className="text-xs text-fg-subtle tabular-nums">
                  {formatNumber(statusTotal)} {t('pages.traffic.requests')}
                </span>
              ) : undefined
            }
          />
          <CardBody>
            {statusCodes.isPending ? (
              <Skeleton className="h-64 w-full" />
            ) : statusCodes.isError ? (
              <ErrorState
                variant="inline"
                error={statusCodes.error}
                onRetry={() => statusCodes.refetch()}
                retrying={statusCodes.isFetching}
              />
            ) : statusFamilies.length === 0 ? (
              <EmptyState
                className="py-10"
                icon={<Gauge weight="duotone" className="h-7 w-7" />}
                title={t('pages.dashboard.noTraffic')}
                description={t('pages.dashboard.noTrafficDescription')}
              />
            ) : (
              <>
                <div className="flex h-[168px] items-center gap-4">
                  <div className="h-full w-1/2 min-w-0">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={statusFamilies}
                          dataKey="requests"
                          nameKey="family"
                          cx="50%"
                          cy="50%"
                          innerRadius={42}
                          outerRadius={70}
                          paddingAngle={2}
                        >
                          {statusFamilies.map((entry, i) => (
                            <Cell
                              key={entry.family}
                              fill={STATUS_PIE_COLORS[i % STATUS_PIE_COLORS.length]}
                            />
                          ))}
                        </Pie>
                        <Tooltip
                          contentStyle={CHART_TOOLTIP_STYLE}
                          formatter={(value) => formatNumber(Number(value ?? 0))}
                        />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                  {/* Only the seven busiest codes sit beside the pie. The
                      list's height matches the Client Types donut card. */}
                  <div className="flex min-w-0 flex-1 flex-col justify-center gap-1.5">
                    {topStatusRows.map((row) => (
                      <div
                        key={row.status_code}
                        className="flex items-center gap-2 text-xs"
                      >
                        <Badge
                          size="sm"
                          tone={statusCodeTone(row.status_code)}
                          className="w-12 justify-center"
                        >
                          {row.status_code}
                        </Badge>
                        <span className="tabular-nums text-fg">
                          {formatCompactNumber(row.requests)}
                        </span>
                        <span className="ml-auto tabular-nums text-fg-subtle">
                          {statusTotal > 0
                            ? formatPercent(row.requests / statusTotal)
                            : '—'}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </>
            )}
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title={t('pages.dashboard.clientTypes')}
            description={t('pages.dashboard.clientTypesHint')}
            action={<Desktop weight="duotone" className="h-4 w-4 text-fg-subtle" />}
          />
          <CardBody>
            {clientTypes.isPending ? (
              <Skeleton className="h-40 w-full" />
            ) : clientTypes.isError ? (
              <p
                className="text-xs text-fg-subtle"
                title={
                  clientTypes.error instanceof Error
                    ? clientTypes.error.message
                    : undefined
                }
              >
                —
              </p>
            ) : (
              <DonutChart
                height={168}
                centerValue={formatNumber(clientTypes.data?.total ?? 0)}
                centerLabel={t('pages.dashboard.clientTypes')}
                data={[
                  {
                    name: t('pages.dashboard.desktop'),
                    value: clientTypes.data?.desktop ?? 0,
                    color: '#0051c3',
                  },
                  {
                    name: t('pages.dashboard.mobile'),
                    value: clientTypes.data?.mobile ?? 0,
                    color: '#18794e',
                  },
                  {
                    name: t('pages.dashboard.aiBots'),
                    value: clientTypes.data?.ai_bots ?? 0,
                    color: '#8b5cf6',
                  },
                  {
                    name: t('pages.dashboard.other'),
                    value: clientTypes.data?.other ?? 0,
                    color: '#ffb224',
                  },
                ]}
              />
            )}
          </CardBody>
        </Card>
      </div>

      {/* Traffic chart */}
      <Card className="mt-4">
        <CardHeader
          title={t('pages.dashboard.trafficOverview')}
          description={t('pages.dashboard.trafficOverviewDescription', { hours })}
          action={
            summary.data ? (
              <span className="text-xs text-fg-subtle tabular-nums">
                {formatNumber(summary.data.requests)} {t('pages.traffic.requests')}
              </span>
            ) : undefined
          }
        />
        <CardBody>
          {traffic.isPending ? (
            <div className="flex h-72 items-end gap-1.5">
              {Array.from({ length: 24 }).map((_, i) => (
                <Skeleton
                  key={i}
                  className="flex-1"
                  style={{ height: `${28 + ((i * 37) % 60)}%` }}
                />
              ))}
            </div>
          ) : traffic.isError ? (
            <ErrorState
              variant="inline"
              error={traffic.error}
              onRetry={() => traffic.refetch()}
              retrying={traffic.isFetching}
            />
          ) : chartData.length === 0 ? (
            <EmptyState
              icon={<ArrowsDownUp weight="duotone" className="h-8 w-8" />}
              title={t('pages.dashboard.noTraffic')}
              description={t('pages.dashboard.noTrafficDescription')}
              className="py-10"
            />
          ) : (
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                  <defs>
                    <linearGradient id="reqFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#f6821f" stopOpacity={0.35} />
                      <stop offset="100%" stopColor="#f6821f" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="blockFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#e54d2a" stopOpacity={0.3} />
                      <stop offset="100%" stopColor="#e54d2a" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--color-border-line)" vertical={false} />
                  <XAxis
                    dataKey="label"
                    tick={{ fontSize: 11, fill: 'var(--color-text-subtle)' }}
                    tickLine={false}
                    axisLine={{ stroke: 'var(--color-border-line)' }}
                    minTickGap={24}
                  />
                  <YAxis
                    tick={{ fontSize: 11, fill: 'var(--color-text-subtle)' }}
                    tickLine={false}
                    axisLine={false}
                    tickFormatter={(v: number) => formatCompactNumber(v)}
                  />
                  <Tooltip
                    contentStyle={{
                      background: 'var(--color-bg-elevated)',
                      border: '1px solid var(--color-border-line)',
                      borderRadius: 8,
                      fontSize: 12,
                      color: 'var(--color-text-default)',
                    }}
                    formatter={(value) => formatNumber(Number(value ?? 0))}
                  />
                  <Legend wrapperStyle={{ fontSize: 12 }} iconType="circle" />
                  <Area
                    type="monotone"
                    dataKey="requests"
                    name={t('pages.traffic.requests')}
                    stroke="#f6821f"
                    strokeWidth={2}
                    fill="url(#reqFill)"
                  />
                  <Area
                    type="monotone"
                    dataKey="blocked"
                    name={t('pages.dashboard.blockedShort')}
                    stroke="#e54d2a"
                    strokeWidth={2}
                    fill="url(#blockFill)"
                  />
                  <Area
                    type="monotone"
                    dataKey="cache_hits"
                    name={t('nav.caching')}
                    stroke="#18794e"
                    strokeWidth={2}
                    fill="transparent"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </CardBody>
      </Card>

      {/* Per-site traffic */}
      {!siteId && (
        <Card className="mt-4">
          <CardHeader
            title={t('pages.dashboard.sitesTraffic')}
            description={t('pages.dashboard.sitesTrafficDescription')}
            action={
              siteTraffic.data ? (
                <span className="text-xs text-fg-subtle tabular-nums">
                  {t('pages.dashboard.sitesTracked', { count: siteTrafficData.domains.length })}
                </span>
              ) : undefined
            }
          />
          <CardBody>
            {siteTraffic.isPending ? (
              <Skeleton className="h-72 w-full" />
            ) : siteTraffic.isError ? (
              <ErrorState
                variant="inline"
                error={siteTraffic.error}
                onRetry={() => siteTraffic.refetch()}
                retrying={siteTraffic.isFetching}
              />
            ) : siteTrafficData.data.length === 0 ? (
              <EmptyState
                icon={<Globe weight="duotone" className="h-8 w-8" />}
                title={t('pages.dashboard.noSiteTraffic')}
                description={t('pages.dashboard.noSiteTrafficDescription')}
                className="py-10"
              />
            ) : (
              <div className="h-72 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={siteTrafficData.data} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--color-border-line)" vertical={false} />
                    <XAxis
                      dataKey="label"
                      tick={{ fontSize: 11, fill: 'var(--color-text-subtle)' }}
                      tickLine={false}
                      axisLine={{ stroke: 'var(--color-border-line)' }}
                      minTickGap={24}
                    />
                    <YAxis
                      tick={{ fontSize: 11, fill: 'var(--color-text-subtle)' }}
                      tickLine={false}
                      axisLine={false}
                      tickFormatter={(v: number) => formatCompactNumber(v)}
                    />
                    <Tooltip
                      contentStyle={{
                        background: 'var(--color-bg-elevated)',
                        border: '1px solid var(--color-border-line)',
                        borderRadius: 8,
                        fontSize: 12,
                        color: 'var(--color-text-default)',
                      }}
                      formatter={(value) => formatNumber(Number(value ?? 0))}
                    />
                    <Legend wrapperStyle={{ fontSize: 12 }} iconType="circle" />
                    {siteTrafficData.domains.map((domain, index) => (
                      <Line
                        key={domain}
                        type="monotone"
                        dataKey={domain}
                        name={siteTrafficData.names.get(domain)}
                        stroke={SITE_LINE_COLORS[index % SITE_LINE_COLORS.length]}
                        strokeWidth={2}
                        dot={false}
                        activeDot={{ r: 3 }}
                        connectNulls
                      />
                    ))}
                  </LineChart>
                </ResponsiveContainer>
              </div>
            )}
          </CardBody>
        </Card>
      )}

      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Top threat IPs — the same table the site traffic page renders. */}
        <Card>
          <CardHeader
            title={t('pages.dashboard.topThreatIps')}
            description={t('pages.dashboard.topThreatIpsDescription')}
            action={
              <Link to={rankingLogUrl('security', 'action:block')}>
                <Button variant="ghost" size="sm" icon={<ArrowRight weight="bold" className="h-3.5 w-3.5" />}>
                  {t('common.viewAll')}
                </Button>
              </Link>
            }
          />
          <CardBody className="px-0 py-0">
            <TopIpsTable
              rows={topIps.data}
              loading={topIps.isPending}
              error={topIps.error}
              onRetry={() => void topIps.refetch()}
              siteIdFor={(r) => r.top_site_id ?? null}
              onRowClick={(r) => drillDown('security', `client_ip:${r.client_ip} action:block`)}
              showAsn
              emptyTitle={t('pages.dashboard.noThreats')}
              emptyDescription={t('pages.dashboard.noThreatsDescription')}
            />
          </CardBody>
        </Card>

        {/* Top triggered rules */}
        <Card>
          <CardHeader
            title={t('pages.dashboard.topRules')}
            description={t('pages.dashboard.topRulesDescription')}
          />
          <CardBody className="px-0 py-0">
            <TopRulesTable
              rows={topRules.data}
              loading={topRules.isPending}
              error={topRules.error}
              onRetry={() => void topRules.refetch()}
              onRowClick={(r) => drillDown('security', `rule:${r.rule_id}`)}
              emptyTitle={t('pages.dashboard.noRulesTriggered')}
              emptyDescription={t('pages.dashboard.noRulesTriggeredDescription')}
            />
          </CardBody>
        </Card>
      </div>

      {/* Top paths — full width: its former half-row partner (status codes) is
          now a distribution chart next to client types, and a path ranking
          reads better wide. */}
      <Card className="mt-4">
        <CardHeader
          title={t('pages.dashboard.topPaths')}
          description={t('pages.dashboard.topPathsDescription')}
        />
        <CardBody className="px-0 py-0">
          {topPaths.isPending ? (
            <SkeletonRows rows={5} columns={4} />
          ) : topPaths.isError ? (
            <div className="p-4">
              <ErrorState variant="inline" error={topPaths.error} onRetry={() => topPaths.refetch()} />
            </div>
          ) : (topPaths.data ?? []).length === 0 ? (
            <EmptyState
              className="py-10"
              icon={<ArrowsDownUp weight="duotone" className="h-7 w-7" />}
              title={t('pages.dashboard.noTraffic')}
              description={t('pages.dashboard.noTrafficDescription')}
            />
          ) : (
            <Table columns={pathColumns} data={topPaths.data ?? []} rowKey={(r) => r.path} dense />
          )}
        </CardBody>
      </Card>
    </div>
  )
}

/**
 * Admin-only「System 观测」CPU 卡片，数据来自 `/api/v1/system/metrics`（30s 轮询，
 * 静默失败）。大字显示进程 CPU%，辅以主机 CPU%、cores 与 RSS 小字。
 */
function SystemCpuCard() {
  const { t } = useTranslation()
  const metrics = useQuery({
    queryKey: debugKeys.metrics(),
    queryFn: fetchSystemMetrics,
    refetchInterval: 30_000,
    staleTime: 15_000,
    retry: false,
  })

  if (metrics.isError) {
    return <ErrorState variant="inline" error={metrics.error} onRetry={() => metrics.refetch()} retrying={metrics.isFetching} />
  }

  const snap = metrics.data
  return (
    <Card className="group relative overflow-hidden p-4 transition-shadow group-hover:shadow-md">
      <div className="flex items-start justify-between">
        <span className="flex h-9 w-9 items-center justify-center rounded-lg text-success bg-success/10">
          <Cpu weight="duotone" className="h-[18px] w-[18px]" />
        </span>
        <Info
          weight="regular"
          className="h-4 w-4 text-fg-subtle/50 transition-colors group-hover:text-fg-subtle"
          aria-hidden
        />
      </div>
      {snap === undefined ? (
        <div className="mt-3">
          <Skeleton className="h-7 w-20" />
          <Skeleton className="mt-2 h-3 w-24" />
        </div>
      ) : (
        <>
          <p className="mt-3 text-2xl font-semibold tracking-tight text-fg-strong tabular-nums">
            {snap.cpu.process_cpu_percent.toFixed(1)}%
          </p>
          <p className="mt-0.5 text-[13px] text-fg-subtle">{t('pages.dashboard.cpuCard.processCpu')}</p>
          <p className="mt-1 text-xs text-fg-subtle tabular-nums">
            {t('pages.dashboard.cpuCard.hostCpu')}:{' '}
            <span className="font-medium text-fg">{snap.cpu.host_cpu_percent.toFixed(1)}%</span>
            <span className="mx-2 text-fg-subtle/40">·</span>
            {t('pages.dashboard.cpuCard.cores')}: {snap.cpu.cores}
          </p>
          <p className="mt-0.5 text-xs text-fg-subtle tabular-nums">
            {t('pages.dashboard.cpuCard.rss')}: {snap.memory.rss}
          </p>
        </>
      )}
    </Card>
  )
}
