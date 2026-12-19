import './traffic-origins.css'
import { useMemo, useState, type ReactNode } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Area,
  BarChart,
  Bar,
  ComposedChart,
  PieChart,
  Pie,
  Cell,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from 'recharts'
import {
  ChartLine,
  ArrowClockwise,
  Globe,
  Buildings,
  Users,
  ShieldSlash,
  Timer,
  UploadSimple,
  Gauge,
  Lightning,
  Robot,
  Desktop,
} from '@phosphor-icons/react'
import { PageHeader } from '@/components/PageHeader'
import {
  TopAsnsTable,
  TopIpsTable,
  TopRulesTable,
} from '@/components/waf/TopRankingTables'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { ConfirmDialog } from '@/components/ui/ConfirmDialog'
import { useToast } from '@/components/ui/Toast'
import { useCanWrite } from '@/hooks'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { Table, type Column } from '@/components/ui/Table'
import { EmptyState } from '@/components/ui/EmptyState'
import { SkeletonStat } from '@/components/ui/Skeleton'
import { ErrorState } from '@/components/ErrorState'
import { trafficApi, trafficKeys, RANGE_HOURS, groupStatusCodes } from '@/api/traffic'
import { aiCrawlApi, aiCrawlKeys } from '@/api/aiCrawl'
import { analyticsApi, analyticsKeys } from '@/api/analytics'
import { DonutChart } from '@/components/charts/DonutChart'
import { GlobeChart } from '@/components/charts/GlobeChart'
import { CountryTrafficList } from '@/components/charts/CountryTrafficList'
import { geoApi, geoKeys } from '@/api/geo'
import {
  countryTrafficRows,
  mergeTrafficSeries,
  requestBucketMs,
} from '@/lib/trafficSeries'
import { buildLogsDrillDownUrl } from '@/lib/logDrillDown'
import { withBlockedBotPolicy } from '@/lib/aiBots'
import { cn } from '@/lib/utils'
import {
  formatBitrate,
  formatBucket,
  formatDateTime,
  formatCompactNumber,
  formatLatency,
  formatNumber,
  formatPercent,
  formatSize,
} from '@/lib/format'
import {
  TRAFFIC_RANGES,
  type AiCrawlerRow,
  type GeoCountryStat,
  type TrafficRange,
} from '@/api/types'

const PIE_COLORS = ['#18794e', '#0051c3', '#ffb224', '#e54d2a']

/** Stable empty array so the geo memos keep their identity while loading. */
const NO_GEO_STATS: GeoCountryStat[] = []

const tooltipStyle = {
  background: 'var(--color-bg-elevated)',
  border: '1px solid var(--color-border-line)',
  borderRadius: 8,
  fontSize: 12,
  color: 'var(--color-text-default)',
}

/**
 * Every traffic widget, for one site or for the whole fleet.
 *
 * Passing `siteId` scopes the query to that site; omitting it asks the control
 * plane for the aggregate across every site the caller may see, which is what
 * the global traffic page renders.
 */
export function TrafficPanels({ siteId }: { siteId?: string }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const canManageDatabases = useCanWrite()
  const [range, setRange] = useState<TrafficRange>('24h')

  const scoped = siteId !== undefined

  // Top IPs and top rules double as entry points into the matching log rows.
  // The window travels with the link — see `buildLogsDrillDownUrl`. `hours`
  // defaults to the selected range but is overridden by widgets whose data
  // covers a different window (the site-scoped geo stats are fixed at 24 h).
  const drillDown = (
    tab: 'access' | 'security',
    q: string,
    hours: number = RANGE_HOURS[range],
  ) => {
    navigate(
      buildLogsDrillDownUrl({
        tab,
        q,
        hours,
        siteId: siteId || null,
      }),
    )
  }

  const overviewQuery = useQuery({
    queryKey: trafficKeys.overview(siteId, range),
    queryFn: () => trafficApi.overview(siteId, range),
    enabled: scoped ? Boolean(siteId) : true,
    refetchInterval: 60_000,
  })

  const data = overviewQuery.data
  const spanMs = RANGE_HOURS[range] * 3600_000

  // Per-country requests for the world map. The site-scoped endpoint keeps a
  // fixed 24h window; the aggregate endpoint follows the selected range.
  const geoStatsQuery = useQuery({
    queryKey: scoped
      ? geoKeys.stats(siteId as string)
      : geoKeys.globalStats(RANGE_HOURS[range]),
    queryFn: () =>
      scoped
        ? geoApi.stats(siteId as string)
        : geoApi.globalStats({ hours: RANGE_HOURS[range], limit: 250 }),
    enabled: scoped ? Boolean(siteId) : true,
    refetchInterval: 60_000,
  })
  const geoStats = geoStatsQuery.data ?? NO_GEO_STATS
  // The site-scoped endpoint always covers the trailing 24 h; the fleet-wide
  // one follows the range selector.
  const geoHours = scoped ? 24 : RANGE_HOURS[range]
  const countryRows = useMemo(() => countryTrafficRows(geoStats), [geoStats])

  // Live visitors (trailing 5 minutes) and the client-type breakdown, both
  // scoped to the site when `siteId` is set and fleet-wide otherwise.
  const activeVisitorsQuery = useQuery({
    queryKey: analyticsKeys.activeVisitors({ ...(siteId ? { siteId } : {}), minutes: 5 }),
    queryFn: () => analyticsApi.activeVisitors({ ...(siteId ? { siteId } : {}), minutes: 5 }),
    enabled: scoped ? Boolean(siteId) : true,
    refetchInterval: 60_000,
  })

  const clientTypesQuery = useQuery({
    queryKey: analyticsKeys.clientTypes({ ...(siteId ? { siteId } : {}), range }),
    queryFn: () => analyticsApi.clientTypes({ ...(siteId ? { siteId } : {}), range }),
    enabled: scoped ? Boolean(siteId) : true,
    refetchInterval: 60_000,
  })
  const clientTypes = clientTypesQuery.data

  const seriesData = useMemo(
    () =>
      (data?.series ?? []).map((b) => ({
        label: formatBucket(b.bucket, spanMs),
        requests: b.requests,
        passed: Math.max(0, b.requests - b.blocked),
        blocked: b.blocked,
        // The latency chart plots the three percentiles side by side: a mean
        // hides the tail users actually feel, and p50 alone hides the spikes.
        p50: b.p50_latency_ms,
        p90: b.p90_latency_ms,
        p99: b.p99_latency_ms,
      })),
    [data, spanMs],
  )

  // Requests and egress arrive as two differently-bucketed series; the merge
  // puts them on one grid (egress bytes summed into the request buckets and
  // converted to a mean bit rate) so a single composed chart can plot both.
  const egress = data?.egress
  const bucketMs = requestBucketMs(RANGE_HOURS[range])
  const mergedData = useMemo(
    () =>
      mergeTrafficSeries(data?.series ?? [], egress, bucketMs).map((point) => ({
        ...point,
        label: formatBucket(point.bucket, spanMs),
      })),
    [data, egress, bucketMs, spanMs],
  )
  const avgBitrate =
    egress && spanMs > 0 ? (egress.total_bytes * 8) / (spanMs / 1000) : 0

  const pathData = useMemo(
    () => (data?.topPaths ?? []).map((p) => ({ path: p.path, requests: p.requests })),
    [data],
  )

  const statusData = useMemo(
    () => groupStatusCodes(data?.statusCodes ?? []),
    [data],
  )

  const summary = data?.summary
  const blockRate =
    summary && summary.requests > 0 ? summary.blocked_requests / summary.requests : 0

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="flex items-center gap-1 rounded-lg bg-recessed p-1">
          {TRAFFIC_RANGES.map((r) => (
            <button
              key={r}
              type="button"
              onClick={() => setRange(r)}
              aria-pressed={range === r}
              className={cn(
                'rounded-md px-2.5 py-1 text-xs font-medium transition-colors',
                range === r
                  ? 'bg-elevated text-fg-strong shadow-sm'
                  : 'text-fg-subtle hover:text-fg',
              )}
            >
              {r}
            </button>
          ))}
        </div>
        <Button
          className="ml-auto"
          variant="secondary"
          loading={overviewQuery.isFetching}
          onClick={() => overviewQuery.refetch()}
          icon={<ArrowClockwise weight="duotone" className="h-4 w-4" />}
        >
          {t('common.refresh')}
        </Button>
      </div>

      {/* Summary */}
      <div className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-5">
        {overviewQuery.isPending && !data ? (
          <>
            <SkeletonStat />
            <SkeletonStat />
            <SkeletonStat />
            <SkeletonStat />
            <SkeletonStat />
          </>
        ) : (
          <>
            <SummaryCard
              icon={<ChartLine weight="duotone" className="h-4 w-4" />}
              label={t('pages.traffic.totalRequests')}
              value={formatCompactNumber(summary?.requests ?? 0)}
            />
            <SummaryCard
              icon={<UploadSimple weight="duotone" className="h-4 w-4" />}
              label={t('pages.traffic.totalEgress')}
              value={formatSize(egress?.total_bytes ?? 0)}
            />
            <SummaryCard
              icon={<Users weight="duotone" className="h-4 w-4" />}
              label={t('pages.traffic.uniqueIps')}
              value={formatCompactNumber(summary?.unique_ips ?? 0)}
            />
            <SummaryCard
              icon={<ShieldSlash weight="duotone" className="h-4 w-4" />}
              label={t('pages.traffic.blockRate')}
              value={formatPercent(blockRate)}
              tone="danger"
            />
            <SummaryCard
              icon={<Timer weight="duotone" className="h-4 w-4" />}
              label={t('pages.traffic.avgLatency')}
              value={formatLatency(summary?.avg_latency_ms ?? 0)}
            />
            <SummaryCard
              icon={<Gauge weight="duotone" className="h-4 w-4" />}
              label={t('pages.traffic.cacheHitRate')}
              value={formatPercent(summary?.cache_hit_rate ?? 0)}
              tone="success"
              hint={t('pages.traffic.cacheHitRateHint')}
            />
            <SummaryCard
              icon={<Lightning weight="duotone" className="h-4 w-4" />}
              label={t('pages.traffic.cacheSavedBytes')}
              value={formatSize(summary?.cache_saved_bytes ?? 0)}
              tone="success"
              hint={t('pages.traffic.cacheSavedHint')}
            />
          </>
        )}
      </div>

      {/* Live visitors & client types */}
      <div className="mb-6 grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader
            title={t('pages.dashboard.activeVisitors')}
            description={t('pages.dashboard.activeVisitorsHint')}
            action={<Users weight="duotone" className="h-4 w-4 text-fg-subtle" />}
          />
          <CardBody>
            {activeVisitorsQuery.isPending ? (
              <div className="h-9 w-full animate-pulse rounded-lg bg-recessed" />
            ) : activeVisitorsQuery.isError ? (
              // Fleet-wide view needs the admin role; a non-admin owning
              // several sites gets a 404. Degrade quietly instead of parking an
              // error card on the traffic page.
              <p
                className="text-xs text-fg-subtle"
                title={
                  activeVisitorsQuery.error instanceof Error
                    ? activeVisitorsQuery.error.message
                    : undefined
                }
              >
                —
              </p>
            ) : (
              <div className="flex flex-wrap items-end justify-between gap-2">
                <div>
                  <p className="text-3xl font-semibold tracking-tight text-fg-strong tabular-nums">
                    {formatNumber(activeVisitorsQuery.data?.active_visitors ?? 0)}
                  </p>
                  <p className="mt-1 text-xs text-fg-subtle">
                    {t('pages.dashboard.activeVisitorsHint')}
                  </p>
                </div>
                {activeVisitorsQuery.data?.as_of && (
                  <span className="text-xs text-fg-subtle tabular-nums">
                    {t('pages.dashboard.asOf')}{' '}
                    {new Date(activeVisitorsQuery.data.as_of).toLocaleTimeString([], {
                      hour: '2-digit',
                      minute: '2-digit',
                    })}
                  </span>
                )}
              </div>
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
            {clientTypesQuery.isPending ? (
              <div className="h-40 w-full animate-pulse rounded-lg bg-recessed" />
            ) : clientTypesQuery.isError ? (
              <p
                className="text-xs text-fg-subtle"
                title={
                  clientTypesQuery.error instanceof Error
                    ? clientTypesQuery.error.message
                    : undefined
                }
              >
                —
              </p>
            ) : (
              <DonutChart
                height={150}
                centerValue={formatNumber(clientTypes?.total ?? 0)}
                centerLabel={t('pages.dashboard.clientTypes')}
                data={[
                  {
                    name: t('pages.dashboard.desktop'),
                    value: clientTypes?.desktop ?? 0,
                    color: '#0051c3',
                  },
                  {
                    name: t('pages.dashboard.mobile'),
                    value: clientTypes?.mobile ?? 0,
                    color: '#18794e',
                  },
                  {
                    name: t('pages.dashboard.aiBots'),
                    value: clientTypes?.ai_bots ?? 0,
                    color: '#8b5cf6',
                  },
                  {
                    name: t('pages.dashboard.other'),
                    value: clientTypes?.other ?? 0,
                    color: '#ffb224',
                  },
                ]}
              />
            )}
          </CardBody>
        </Card>
      </div>

      {overviewQuery.isError && !data ? (
        <ErrorState
          error={overviewQuery.error}
          onRetry={() => overviewQuery.refetch()}
          retrying={overviewQuery.isFetching}
        />
      ) : (
        <div className="flex flex-col gap-6">
          {/* Requests + bandwidth over time, on one aligned bucket grid */}
          <Card>
            <CardHeader
              title={t('pages.traffic.requestsAndBandwidth')}
              description={t('pages.traffic.requestsAndBandwidthHint')}
            />
            <CardBody>
              {mergedData.length === 0 ? (
                <EmptyState
                  className="border-0 py-10"
                  icon={<ChartLine weight="duotone" className="h-8 w-8" />}
                  title={t('pages.traffic.noTraffic')}
                />
              ) : (
                <>
                  <div className="mb-4 flex flex-wrap gap-x-10 gap-y-3">
                    <div>
                      <p className="text-xs font-medium uppercase tracking-wide text-fg-subtle">
                        {t('pages.traffic.totalEgress')}
                      </p>
                      <p className="mt-1 text-xl font-semibold tabular-nums text-fg-strong">
                        {formatSize(egress?.total_bytes ?? 0)}
                      </p>
                    </div>
                    <div>
                      <p className="text-xs font-medium uppercase tracking-wide text-fg-subtle">
                        {t('pages.traffic.avgBitrate')}
                      </p>
                      <p className="mt-1 text-xl font-semibold tabular-nums text-fg-strong">
                        {formatBitrate(avgBitrate)}
                      </p>
                    </div>
                  </div>
                  <div className="h-80 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <ComposedChart
                        data={mergedData}
                        margin={{ top: 8, right: 4, left: -16, bottom: 0 }}
                      >
                        <defs>
                          <linearGradient id="trafficBandwidth" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor="#2f6fed" stopOpacity={0.25} />
                            <stop offset="100%" stopColor="#2f6fed" stopOpacity={0} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid
                          strokeDasharray="3 3"
                          stroke="var(--color-border-line)"
                          vertical={false}
                        />
                        <XAxis
                          dataKey="label"
                          tick={{ fontSize: 11, fill: 'var(--color-text-subtle)' }}
                          tickLine={false}
                          axisLine={{ stroke: 'var(--color-border-line)' }}
                          minTickGap={24}
                        />
                        {/* Left: request counts. Right: bit rate — the same
                            chart, two units, one shared time axis. */}
                        <YAxis
                          yAxisId="requests"
                          tick={{ fontSize: 11, fill: 'var(--color-text-subtle)' }}
                          tickLine={false}
                          axisLine={false}
                          tickFormatter={(value: number) => formatCompactNumber(value)}
                        />
                        <YAxis
                          yAxisId="bitrate"
                          orientation="right"
                          width={68}
                          tick={{ fontSize: 11, fill: 'var(--color-text-subtle)' }}
                          tickLine={false}
                          axisLine={false}
                          tickFormatter={(value: number) => formatBitrate(value)}
                        />
                        <Tooltip
                          contentStyle={tooltipStyle}
                          formatter={(value, name) =>
                            name === t('pages.traffic.bandwidth')
                              ? formatBitrate(Number(value ?? 0))
                              : formatNumber(Number(value ?? 0))
                          }
                        />
                        <Legend wrapperStyle={{ fontSize: 12 }} iconType="circle" />
                        <Bar
                          yAxisId="requests"
                          dataKey="requests"
                          name={t('pages.traffic.requests')}
                          fill="#f6821f"
                          fillOpacity={0.85}
                          radius={[2, 2, 0, 0]}
                          maxBarSize={22}
                        />
                        <Line
                          yAxisId="requests"
                          type="monotone"
                          dataKey="passed"
                          name={t('pages.traffic.passed')}
                          stroke="#18794e"
                          strokeWidth={2}
                          dot={false}
                        />
                        <Line
                          yAxisId="requests"
                          type="monotone"
                          dataKey="blocked"
                          name={t('pages.traffic.blocked')}
                          stroke="#e54d2a"
                          strokeWidth={2}
                          dot={false}
                        />
                        <Area
                          yAxisId="bitrate"
                          type="monotone"
                          dataKey="bps"
                          name={t('pages.traffic.bandwidth')}
                          stroke="#2f6fed"
                          strokeWidth={2}
                          fill="url(#trafficBandwidth)"
                        />
                      </ComposedChart>
                    </ResponsiveContainer>
                  </div>
                </>
              )}
            </CardBody>
          </Card>

          {/* Use the available panel width, including the sidebar and zoom. */}
          <section className="traffic-origins min-w-0">
            <div className="traffic-origin-panels">
              <Card className="traffic-geography min-w-0">
                <CardHeader
                  title={t('pages.traffic.geoMap.title')}
                  description={
                    scoped
                      ? t('pages.traffic.geoMap.hintSite')
                      : t('pages.traffic.geoMap.hint')
                  }
                  action={<Globe weight="duotone" className="h-4 w-4 text-fg-subtle" />}
                />
                <CardBody>
                  {geoStatsQuery.isPending && !geoStatsQuery.data ? (
                    <div className="h-64 animate-pulse rounded-lg bg-recessed" />
                  ) : geoStatsQuery.isError ? (
                    <ErrorState
                      error={geoStatsQuery.error}
                      onRetry={() => geoStatsQuery.refetch()}
                      retrying={geoStatsQuery.isFetching}
                    />
                  ) : countryRows.length === 0 ? (
                    <EmptyState
                      className="border-0 py-10"
                      icon={<Globe weight="duotone" className="h-8 w-8" />}
                      title={t('common.noData')}
                    />
                  ) : (
                    <div className="traffic-geo-grid">
                      <GlobeChart data={geoStats} />
                      <CountryTrafficList
                        rows={countryRows}
                        onSelect={(code) =>
                          drillDown('access', `country:${code}`, geoHours)
                        }
                      />
                    </div>
                  )}
                </CardBody>
              </Card>

              <Card className="traffic-asns min-w-0">
                <CardHeader className="flex-col gap-1">
                  <div className="w-full">
                    <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
                      <h3 className="text-[15px] font-semibold text-fg-strong">{t('pages.traffic.topAsns')}</h3>
                      {canManageDatabases ? (
                        <Link to="/settings#geo-databases" className="inline-flex items-center gap-1 text-sm font-medium text-brand hover:underline">
                          <Buildings weight="duotone" className="h-4 w-4 shrink-0" />
                          {t('geoDb.title')} ↗
                        </Link>
                      ) : <Buildings weight="duotone" className="h-4 w-4 text-fg-subtle" />}
                    </div>
                    <p className="mt-0.5 text-[13px] leading-relaxed text-fg-subtle">{t('pages.traffic.topAsnsHint')}</p>
                  </div>
                </CardHeader>
                <div className="traffic-asn-body">
                  <TopAsnsTable
                    rows={data?.topAsns}
                    totalRequests={summary?.requests}
                    // `!data` rather than `isPending`: the card renders before the
                    // first response arrives, so it shows the skeleton then and
                    // keeps the rows on every later background refetch.
                    loading={!data}
                    error={overviewQuery.error}
                    onRetry={() => void overviewQuery.refetch()}
                    emptyTitle={t('common.noData')}
                    emptyDescription={t('pages.traffic.topAsnsEmpty')}
                  />
                </div>
              </Card>
            </div>
          </section>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            {/* Top paths */}
            <Card>
              <CardHeader title={t('pages.traffic.topPaths')} action={siteId && (
                <Link to={`/sites/${siteId}/security/protection?tab=cc&urls=hot`}
                  className="text-[13px] font-medium text-brand hover:underline">{t('urlCc.title')} ↗</Link>
              )} />
              <CardBody>
                {pathData.length === 0 ? (
                  <EmptyState className="border-0 py-8" title={t('common.noData')} />
                ) : (
                  <div className="h-72 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={pathData} layout="vertical" margin={{ top: 4, right: 16, left: 8, bottom: 0 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="var(--color-border-line)" horizontal={false} />
                        <XAxis type="number" tick={{ fontSize: 11, fill: 'var(--color-text-subtle)' }} tickLine={false} axisLine={false} tickFormatter={(v: number) => formatCompactNumber(v)} />
                        <YAxis type="category" dataKey="path" width={120} tick={{ fontSize: 11, fill: 'var(--color-text-subtle)' }} tickLine={false} axisLine={false} />
                        <Tooltip contentStyle={tooltipStyle} formatter={(v) => formatNumber(Number(v ?? 0))} cursor={{ fill: 'var(--color-bg-recessed)' }} />
                        <Bar dataKey="requests" name={t('pages.traffic.requests')} fill="#f6821f" radius={[0, 4, 4, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                )}
              </CardBody>
            </Card>

            {/* Status codes */}
            <Card>
              <CardHeader title={t('pages.traffic.statusCodes')} />
              <CardBody>
                {statusData.length === 0 ? (
                  <EmptyState className="border-0 py-8" title={t('common.noData')} />
                ) : (
                  <div className="h-72 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={statusData}
                          dataKey="requests"
                          nameKey="family"
                          cx="50%"
                          cy="50%"
                          innerRadius={55}
                          outerRadius={90}
                          paddingAngle={2}
                        >
                          {statusData.map((entry, i) => (
                            <Cell key={entry.family} fill={PIE_COLORS[i % PIE_COLORS.length]} />
                          ))}
                        </Pie>
                        <Tooltip contentStyle={tooltipStyle} formatter={(v) => formatNumber(Number(v ?? 0))} />
                        <Legend wrapperStyle={{ fontSize: 12 }} iconType="circle" />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                )}
              </CardBody>
            </Card>
          </div>

          {/* Latency over time */}
          <Card>
            <CardHeader title={t('pages.traffic.latency')} description={t('pages.traffic.latencyHint')} />
            <CardBody>
              {seriesData.length === 0 ? (
                <EmptyState className="border-0 py-8" title={t('common.noData')} />
              ) : (
                <div className="h-56 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={seriesData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="var(--color-border-line)" vertical={false} />
                      <XAxis dataKey="label" tick={{ fontSize: 11, fill: 'var(--color-text-subtle)' }} tickLine={false} axisLine={{ stroke: 'var(--color-border-line)' }} minTickGap={24} />
                      <YAxis tick={{ fontSize: 11, fill: 'var(--color-text-subtle)' }} tickLine={false} axisLine={false} tickFormatter={(v) => formatLatency(Number(v))} />
                      <Tooltip contentStyle={tooltipStyle} formatter={(v) => formatLatency(Number(v ?? 0))} />
                      <Legend wrapperStyle={{ fontSize: 12 }} iconType="circle" />
                      <Line type="monotone" dataKey="p50" name="p50" stroke="#18794e" strokeWidth={2} dot={false} />
                      <Line type="monotone" dataKey="p90" name="p90" stroke="#f6821f" strokeWidth={2} dot={false} />
                      <Line type="monotone" dataKey="p99" name="p99" stroke="#e54d2a" strokeWidth={2} dot={false} />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              )}
            </CardBody>
          </Card>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            {/* Top IPs — the same table the dashboard renders, see TopRankingTables. */}
            <Card>
              <CardHeader
                title={t('pages.traffic.topIps')}
                action={<Globe weight="duotone" className="h-4 w-4 text-fg-subtle" />}
              />
              <CardBody className="p-0">
                <TopIpsTable
                  rows={data?.topIps}
                  // `!data` rather than `isPending`: the card renders before the
                  // first response arrives, so it must show the skeleton then and
                  // keep the rows on every later background refetch.
                  loading={!data}
                  error={overviewQuery.error}
                  onRetry={() => void overviewQuery.refetch()}
                  // The fleet view has no site of its own, so fall back to the
                  // site the IP most recently hit — otherwise every quick action
                  // would be disabled on `/traffic`.
                  siteIdFor={(r) => siteId || r.top_site_id || null}
                  onRowClick={(r) => drillDown('access', `client_ip:${r.client_ip}`)}
                  emptyTitle={t('common.noData')}
                />
              </CardBody>
            </Card>

            {/* Top rules */}
            <Card>
              <CardHeader title={t('pages.traffic.topRules')} />
              <CardBody className="p-0">
                <TopRulesTable
                  rows={data?.topRules}
                  loading={!data}
                  error={overviewQuery.error}
                  onRetry={() => void overviewQuery.refetch()}
                  onRowClick={(r) => drillDown('security', `rule:${r.rule_id}`)}
                  emptyTitle={t('common.noData')}
                />
              </CardBody>
            </Card>
          </div>

          {/* AI crawler traffic */}
          <AiBotsPanel siteId={siteId} range={range} />
        </div>
      )}
    </>
  )
}

const AI_CATEGORY_TONES: Record<string, 'brand' | 'info' | 'warning' | 'neutral'> = {
  training: 'warning',
  search: 'brand',
  agent: 'info',
  other: 'neutral',
}

/**
 * AI crawler traffic panel — the `/analytics/ai-crawlers` overview plus the
 * family ranking table. Scopes to one site when `siteId` is given; the
 * aggregate endpoint spans every visible site otherwise. Follows the same
 * time-range selector as the rest of the page (narrower presets widen to 24h,
 * the smallest window the endpoint keeps).
 */
export function AiBotsPanel({
  siteId,
  range = '24h',
}: {
  siteId?: string
  range?: TrafficRange
}) {
  const { t } = useTranslation()
  const overviewQuery = useQuery({
    queryKey: aiCrawlKeys.aiBots(siteId, range),
    queryFn: () => aiCrawlApi.aiCrawlerOverview(siteId, range),
    enabled: siteId === undefined || Boolean(siteId),
    refetchInterval: 60_000,
  })
  const overview = overviewQuery.data
  const rows = useMemo(
    () => [...(overview?.rows ?? [])].sort((a, b) => b.requests - a.requests),
    [overview],
  )
  const canWrite = useCanWrite()
  const toast = useToast()
  const queryClient = useQueryClient()
  const [pendingBlock, setPendingBlock] = useState<AiCrawlerRow | null>(null)

  // The quick-block action writes one per-family override; the server replaces
  // the whole policy list, so read the current posture first and keep the
  // other families untouched.
  const settingsQuery = useQuery({
    queryKey: aiCrawlKeys.settings(siteId ?? ''),
    queryFn: () => aiCrawlApi.get(siteId as string),
    enabled: Boolean(siteId),
  })
  const blockMutation = useMutation({
    mutationFn: async (row: AiCrawlerRow) => {
      if (!siteId) throw new Error('a site is required to block a bot')
      const current = settingsQuery.data ?? (await aiCrawlApi.get(siteId))
      return aiCrawlApi.update(siteId, {
        policies: withBlockedBotPolicy(current.policies, row.bot_id),
      })
    },
    onSuccess: (_saved, row) => {
      toast.success(
        t('pages.traffic.aiBots.blockedToast', { name: row.name }),
      )
      setPendingBlock(null)
      if (siteId) {
        void queryClient.invalidateQueries({
          queryKey: aiCrawlKeys.settings(siteId),
        })
        void queryClient.invalidateQueries({
          queryKey: aiCrawlKeys.aiBots(siteId, range),
        })
      }
    },
    onError: (error) => {
      toast.error(
        t('pages.traffic.aiBots.blockFailed'),
        error instanceof Error ? error.message : undefined,
      )
    },
  })
  const isBlocked = (row: AiCrawlerRow) =>
    settingsQuery.data?.policies?.some(
      (policy) => policy.bot_id === row.bot_id && policy.action === 'block',
    ) ?? false

  const columns: Column<AiCrawlerRow>[] = [
    {
      key: 'name',
      header: t('pages.traffic.aiBots.colBot'),
      accessor: (r) => r.name,
      width: '30%',
      cell: (r) => (
        <div className="flex min-w-0 items-center gap-2">
          <span className="truncate text-[13px] font-medium text-fg-strong">{r.name}</span>
          <Badge size="sm" tone={AI_CATEGORY_TONES[r.category] ?? 'neutral'} className="shrink-0">
            {t(`pages.bots.aiCrawl.category.${r.category}`, r.category)}
          </Badge>
        </div>
      ),
    },
    {
      key: 'requests',
      header: t('pages.traffic.aiBots.colRequests'),
      accessor: (r) => r.requests,
      align: 'right',
      sortable: true,
      width: '1%',
      cell: (r) => (
        <span className="tabular-nums text-[13px] text-fg">{formatNumber(r.requests)}</span>
      ),
    },
    {
      key: 'blocked',
      header: t('pages.traffic.aiBots.colBlocked'),
      accessor: (r) => r.blocked,
      align: 'right',
      width: '1%',
      cell: (r) =>
        r.blocked > 0 ? (
          <Badge tone="danger" size="sm">
            {formatNumber(r.blocked)}
          </Badge>
        ) : (
          <span className="text-[13px] text-fg-subtle">0</span>
        ),
    },
    {
      key: 'block_rate',
      header: t('pages.traffic.aiBots.colBlockRate'),
      accessor: (r) => (r.requests > 0 ? r.blocked / r.requests : 0),
      align: 'right',
      width: '1%',
      cell: (r) => (
        <span className="tabular-nums text-[13px] text-fg-subtle">
          {formatPercent(r.requests > 0 ? r.blocked / r.requests : 0)}
        </span>
      ),
    },
    {
      key: 'last_seen',
      header: t('pages.traffic.aiBots.colLastSeen'),
      accessor: (r) => r.last_seen ?? '',
      align: 'right',
      width: '1%',
      cell: (r) =>
        r.last_seen ? (
          <span className="whitespace-nowrap tabular-nums text-[13px] text-fg-subtle">
            {formatDateTime(r.last_seen)}
          </span>
        ) : (
          <span className="text-[13px] text-fg-subtle">—</span>
        ),
    },
    {
      key: 'actions',
      header: t('pages.traffic.aiBots.colActions'),
      align: 'right',
      width: '1%',
      cell: (r) => {
        if (!siteId || !canWrite) return null
        if (isBlocked(r)) {
          return (
            <Badge tone="danger" size="sm">
              {t('pages.traffic.aiBots.alreadyBlocked')}
            </Badge>
          )
        }
        return (
          <Button
            size="sm"
            variant="secondary"
            onClick={() => setPendingBlock(r)}
          >
            {t('pages.traffic.aiBots.block')}
          </Button>
        )
      },
    },
  ]

  return (
    <Card>
      <CardHeader
        title={t('pages.traffic.aiBots.title')}
        description={t('pages.traffic.aiBots.description')}
        action={<Robot weight="duotone" className="h-4 w-4 text-fg-subtle" />}
      />
      <CardBody className="flex flex-col gap-4">
        {overviewQuery.isPending && !overview ? (
          <div className="h-24 animate-pulse rounded-lg bg-recessed" />
        ) : overviewQuery.isError ? (
          <ErrorState
            error={overviewQuery.error}
            onRetry={() => overviewQuery.refetch()}
            retrying={overviewQuery.isFetching}
          />
        ) : (
          <>
            <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
              <SummaryCard
                icon={<Robot weight="duotone" className="h-4 w-4" />}
                label={t('pages.traffic.aiBots.requests')}
                value={formatCompactNumber(overview?.requests ?? 0)}
              />
              <SummaryCard
                icon={<ShieldSlash weight="duotone" className="h-4 w-4" />}
                label={t('pages.traffic.aiBots.blocked')}
                value={formatCompactNumber(overview?.blocked ?? 0)}
                tone="danger"
              />
              <SummaryCard
                icon={<ChartLine weight="duotone" className="h-4 w-4" />}
                label={t('pages.traffic.aiBots.share')}
                value={formatPercent(overview?.share ?? 0)}
              />
              <SummaryCard
                icon={<Users weight="duotone" className="h-4 w-4" />}
                label={t('pages.traffic.aiBots.families')}
                value={formatNumber(overview?.families ?? 0)}
              />
            </div>
            <div>
              <Table
                columns={columns}
                data={rows}
                rowKey={(r) => r.bot_id}
                dense
                empty={
                  <EmptyState
                    className="border-0 py-8"
                    icon={<Robot weight="duotone" className="h-8 w-8" />}
                    title={t('pages.traffic.aiBots.empty')}
                  />
                }
              />
            </div>
          </>
        )}
        <ConfirmDialog
          open={pendingBlock !== null}
          onClose={() => setPendingBlock(null)}
          onConfirm={() => pendingBlock && blockMutation.mutate(pendingBlock)}
          title={t('pages.traffic.aiBots.blockConfirmTitle', {
            name: pendingBlock?.name ?? '',
          })}
          description={t('pages.traffic.aiBots.blockConfirmDescription')}
          confirmLabel={t('pages.traffic.aiBots.block')}
          loading={blockMutation.isPending}
        />
      </CardBody>
    </Card>
  )
}

/** One site's traffic — the panels scoped to the `:siteId` route param. */
export function TrafficPage() {
  const { t } = useTranslation()
  const { siteId = '' } = useParams<{ siteId: string }>()

  return (
    <div className="animate-slide-up">
      <PageHeader
        title={t('pages.traffic.title')}
        description={t('pages.traffic.description')}
      />
      <TrafficPanels siteId={siteId} />
    </div>
  )
}

function SummaryCard({
  icon,
  label,
  value,
  tone = 'brand',
  hint,
}: {
  icon: ReactNode
  label: string
  value: string
  tone?: 'brand' | 'danger' | 'success'
  hint?: string
}) {
  const toneClass =
    tone === 'danger'
      ? 'bg-danger/12 text-fg-danger'
      : tone === 'success'
        ? 'bg-success/12 text-fg-success'
        : 'bg-brand-soft text-fg-brand-strong'
  return (
    <Card padded>
      <div className="flex items-center justify-between gap-3" title={hint}>
        <div className="min-w-0">
          <p className="text-xs font-medium uppercase tracking-wide text-fg-subtle">{label}</p>
          <p className="mt-1.5 text-2xl font-semibold tabular-nums text-fg-strong">{value}</p>
        </div>
        <span className={cn('flex h-9 w-9 shrink-0 items-center justify-center rounded-lg', toneClass)}>
          {icon}
        </span>
      </div>
    </Card>
  )
}

export default TrafficPage
