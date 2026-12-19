import { useMemo, useRef, useState, useEffect } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import {
  ArrowClockwise, ArrowsIn, ArrowsOut, ChartLine, DesktopTower, Gauge, GlobeHemisphereWest,
  Pause, Play, ShieldCheck, ShieldWarning, Broadcast, Funnel, Lightning, Network,
} from '@phosphor-icons/react'
import { defenseAnalytics, type DefenseSource, type DefenseEvent } from '@/api/defenseAnalytics'
import { PageHeader } from '@/components/PageHeader'
import { Button } from '@/components/ui/Button'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { Input } from '@/components/ui/Input'
import { Select } from '@/components/ui/Select'
import { Tabs } from '@/components/ui/Tabs'
import { SkeletonCard } from '@/components/ui/Skeleton'
import { ErrorState } from '@/components/ErrorState'
import { DefenseMap } from '@/components/charts/DefenseMap'
import { FilterTrend, PulseChart } from '@/components/charts/DefenseTrends'
import { useNow, useSitesList } from '@/hooks'
import { countryName } from '@/lib/countryNames'
import { buildLogsDrillDownUrl } from '@/lib/logDrillDown'
import { defenseWindow, delta, expandSeries, totalTraffic, weekSeries, type Period } from '@/lib/defenseSeries'
import { formatDateTime, formatNumber, formatSize, toLocalInputValue } from '@/lib/format'
import { DefenseCc } from './sites/DefenseCc'
import './defense.css'

const emptySources: DefenseSource[] = []
const periods: Period[] = ['yesterday', 'today', 'custom']

export function DefensePage() {
  const { t } = useTranslation()
  const [params, setParams] = useSearchParams()
  const siteId = params.get('site') ?? ''
  const wall = params.get('view') === 'wall'
  const sites = useSitesList()
  const [period, setPeriod] = useState<Period>('today')
  const [initial] = useState(() => Date.now())
  const [start, setStart] = useState(() => toLocalInputValue(new Date(initial - 86400000)))
  const [end, setEnd] = useState(() => toLocalInputValue(new Date(initial)))
  const [paused, setPaused] = useState(false)
  const clock = useNow(60_000)
  const [stopped, setStopped] = useState(initial)
  const [manual, setManual] = useState(initial)
  const time = paused ? stopped : Math.max(manual, clock)
  const ref = useRef<HTMLDivElement>(null)
  const [full, setFull] = useState(false)
  useEffect(() => {
    const sync = () => setFull(document.fullscreenElement === ref.current && !!ref.current)
    document.addEventListener('fullscreenchange', sync)
    return () => document.removeEventListener('fullscreenchange', sync)
  }, [])
  const change = (key: string, value: string) => {
    const next = new URLSearchParams(params)
    if (value) next.set(key, value)
    else next.delete(key)
    setParams(next, { replace: true })
  }
  const range = useMemo(() => defenseWindow(period, start, end, time), [period, start, end, time])
  const history = useQuery({
    queryKey: ['defense', siteId, range],
    queryFn: ({ signal }) => defenseAnalytics.series(siteId, range!, signal),
    enabled: !!range,
    placeholderData: (prev, prevQuery) => prevQuery?.queryKey[1] === siteId && period === 'today' && prev && range && Date.parse(prev.from) === Date.parse(range.from) ? prev : undefined,
    gcTime: 120_000,
    staleTime: 45_000,
    refetchOnWindowFocus: !paused,
  })
  const live = useQuery({
    queryKey: ['defense-live', siteId],
    queryFn: ({ signal }) => defenseAnalytics.live(siteId, signal),
    enabled: !paused,
    refetchInterval: paused ? false : 5000,
    refetchOnWindowFocus: !paused,
  })
  const sources = useQuery({
    queryKey: ['defense-sources', siteId, range],
    queryFn: ({ signal }) => defenseAnalytics.sources(siteId, range!, signal),
    enabled: wall && !!range,
    placeholderData: (prev, prevQuery) => prevQuery?.queryKey[1] === siteId && (prevQuery.queryKey[2] as typeof range)?.from === range?.from ? prev : undefined,
    gcTime: 120_000,
    staleTime: 45_000,
    refetchOnWindowFocus: !paused,
  })

  const historyPoints = useMemo(() => history.data ? expandSeries(history.data) : [], [history.data])
  const samples = useMemo(() => live.data ? expandSeries(live.data) : [], [live.data])
  const points = sources.data ?? emptySources
  const last = samples.at(-1)
  const total = useMemo(() => totalTraffic(history.data?.points ?? []), [history.data])
  const previous = history.data?.previous
  const trend = useMemo(() => range ? weekSeries(points, range.to) : [], [points, range])
  const metrics = [
    { key: 'requests', icon: ChartLine, value: total.requests, before: previous?.requests, color: 'var(--color-fg-success)' },
    { key: 'filtered', icon: ShieldWarning, value: total.filtered, before: previous?.filtered, color: 'var(--color-fg-danger)' },
    { key: 'passed', icon: ShieldCheck, value: total.requests - total.filtered, before: previous && previous.requests - previous.filtered, color: '#3188cf' },
    { key: 'bytes', icon: Network, value: total.bytes, before: previous?.bytes, color: '#8592ec' },
  ]
  const liveMetrics = [
    { key: 'qps', icon: Gauge, value: last ? formatNumber(last.qps) + '/s' : '—' },
    { key: 'bps', icon: Lightning, value: last ? formatSize(last.bps) + '/s' : '—' },
  ] as const
  const refresh = () => {
    if (period === 'today' && !paused) setManual(Date.now())
    else if (range) {
      void history.refetch()
      if (wall) void sources.refetch()
    }
    void live.refetch()
  }
  const togglePause = () => {
    if (!paused) setStopped(time)
    else setManual(Date.now())
    setPaused(!paused)
  }
  const toggleFull = async () => {
    if (document.fullscreenElement) await document.exitFullscreen()
    else if (ref.current?.requestFullscreen) await ref.current.requestFullscreen()
  }
  const eventLink = (ip: string, recent = false) => buildLogsDrillDownUrl({
    tab: 'security', q: 'client_ip:' + ip, hours: 24, siteId: siteId || null,
    range: recent ? undefined : range ?? undefined,
  })
  const changeView = (v: string) => {
    change('view', v === 'wall' ? v : '')
    if (v !== 'wall') setPaused(false)
  }
  const currentSite = sites.data?.find(s => s.id === siteId)
  const hasErrors = history.isError || (wall && sources.isError) || live.isError
  const controls = (
    <div className="flex flex-wrap items-center gap-2">
      <Button variant="secondary" size="icon" aria-label={t(paused ? 'wall.resume' : 'wall.pause')} onClick={togglePause}>
        {paused ? <Play /> : <Pause />}
      </Button>
      <Button variant="secondary" size="icon" aria-label={t('common.refresh')} onClick={refresh}
        disabled={history.isFetching || sources.isFetching || live.isFetching}>
        <ArrowClockwise />
      </Button>
      {wall && document.fullscreenEnabled && <Button variant="secondary" size="icon"
        aria-label={t(full ? 'wall.exit' : 'wall.fullscreen')} onClick={() => void toggleFull()}>
        {full ? <ArrowsIn /> : <ArrowsOut />}
      </Button>}
    </div>
  )
  return (
    <div className="animate-slide-up min-w-0">
      <PageHeader title={t('nav.defense')} description={t('wall.hint')}
        actions={<Select aria-label={t('pages.sites.title')} className="h-9 max-w-60"
          options={[{ value: '', label: t('pages.traffic.allSites') }, ...(sites.data ?? []).map(s => ({ value: s.id, label: s.domain }))]}
          value={siteId} onChange={e => { setPaused(false); change('site', e.target.value) }} />} />
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <Tabs variant="pill" value={wall ? 'wall' : 'charts'} onChange={changeView}
          items={[{ value: 'charts', label: t('wall.charts'), icon: <ChartLine /> }, { value: 'wall', label: t('wall.wall'), icon: <DesktopTower /> }]} />
        <div className="flex flex-wrap items-center gap-2">
          <Tabs variant="pill" value={period} onChange={v => setPeriod(v as Period)}
            items={periods.map(value => ({ value, label: t('wall.' + value) }))} />
          {!wall && controls}
        </div>
      </div>
      {period === 'custom' && <div className="mb-4 flex flex-wrap items-center gap-3">
        <Input type="datetime-local" label={t('wall.from')} value={start} onChange={e => setStart(e.target.value)} />
        <Input type="datetime-local" label={t('wall.to')} value={end} onChange={e => setEnd(e.target.value)} />
      </div>}
      {!range ? <p role="alert" className="text-sm text-fg-danger">{t('wall.invalid')}</p>
        : history.isError && !history.data ? <ErrorState error={history.error} onRetry={refresh} />
        : history.isPending ? <SkeletonCard className="h-80" />
        : wall ? (
          <div ref={ref} className="defense-wall" data-paused={paused}>
            <header>
              <div className="flex min-w-0 items-center gap-3">
                <div className="defense-shield"><ShieldCheck weight="duotone" /></div>
                <div className="min-w-0">
                  <h2>PingWAF <span> / </span> {t('wall.wall')}</h2>
                  <div className="truncate text-xs">{currentSite?.domain ?? (siteId || t('pages.traffic.allSites'))} · {t('wall.' + period)}</div>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <small><Broadcast /> {paused ? t('wall.paused') : t('wall.asOf')} · {formatDateTime(live.data?.to)}</small>
                {controls}
              </div>
            </header>
            {hasErrors && <p role="alert" className="defense-error">{t('wall.stale')}</p>}
            <section className="defense-totals">
              {metrics.map(({ key, value, icon: Icon }) => (
                <div key={key}><Icon weight="duotone" /><div><span>{t('wall.' + key)}</span><strong>{key === 'bytes' ? formatSize(value) : formatNumber(value)}</strong></div></div>
              ))}
            </section>
            <div className="defense-grid">
              <section className="defense-panel defense-map">
                <h3><GlobeHemisphereWest />{t('wall.map')}</h3>
                <DefenseMap sources={points} paused={paused} />
              </section>
              <section className="defense-panel defense-rank">
                <h3>{t('wall.rank')}</h3>
                <Rankings rows={points} link={eventLink} />
              </section>
              <section className="defense-panel defense-week">
                <h3>{t('wall.week')}</h3>
                <PulseChart data={trend} metric="count" dark />
              </section>
              {liveMetrics.map(m => (
                <section className={'defense-panel defense-' + m.key} key={m.key}>
                  <h3><m.icon />{t('wall.' + m.key)}<b>{m.value}</b></h3>
                  <PulseChart data={samples} metric={m.key} dark />
                </section>
              ))}
              <section className="defense-panel defense-types">
                <h3>{t('wall.types')}</h3>
                <Breakdown sources={points} />
              </section>
              <section className="defense-panel defense-events">
                <h3><Broadcast />{t('wall.recent')}</h3>
                <Events events={live.data?.events ?? []} link={ip => eventLink(ip, true)} />
              </section>
            </div>
          </div>
        ) : (
          <div className="space-y-4">
            {hasErrors && <p role="alert" className="text-sm text-fg-danger">{t('wall.stale')}</p>}
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              {metrics.map(({ key, icon: Icon, value, before, color }) => {
                const diff = delta(value, before ?? 0)
                return (
                  <Card key={key} className="relative overflow-hidden p-5">
                    <div className="flex items-center justify-between text-[13px] font-medium text-fg-subtle">
                      {t('wall.' + key)}<Icon size={22} weight="duotone" style={{ color }} />
                    </div>
                    <div className="my-2 text-2xl font-semibold tracking-tight text-fg-strong tabular-nums">
                      {key === 'bytes' ? formatSize(value) : formatNumber(value)}
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-xs text-fg-subtle">
                      <span title={formatDateTime(range.compare_from)}>{t(period === 'today' ? 'wall.sameTime' : 'wall.before')} {key === 'bytes' ? formatSize(before) : formatNumber(before)}</span>
                      <span className="font-medium tabular-nums" style={{ color: key === 'filtered' && (diff ?? 0) > 0 ? 'var(--color-fg-danger)' : 'var(--color-fg-subtle)' }}>
                        {diff === null ? '—' : (diff > 0 ? '+' : '') + diff + '%'}
                      </span>
                    </div>
                  </Card>
                )
              })}
            </div>
            {siteId && <DefenseCc siteId={siteId} paused={paused} />}
            <Card>
              <CardHeader title={<span className="flex items-center gap-2"><Funnel />{t('wall.filterTrend')}</span>}
                description={t('wall.filteredDetail', { count: total.challenged, seconds: history.data.step })} />
              <CardBody><FilterTrend samples={historyPoints} /></CardBody>
            </Card>
            <div className="flex flex-wrap items-center gap-2 text-xs text-fg-subtle">
              <Broadcast className={paused ? '' : 'text-fg-success'} />
              {t(paused ? 'wall.paused' : 'wall.liveHint')} · {formatDateTime(live.data?.to)}
            </div>
            <div className="grid gap-4 lg:grid-cols-2">
              {liveMetrics.map(m => <Card key={m.key}>
                <CardHeader title={<span className="flex items-center gap-2"><m.icon />{t('wall.' + m.key)}</span>}
                  action={<strong className="tabular-nums text-fg-strong">{m.value}</strong>} />
                <CardBody><PulseChart data={samples} metric={m.key} /></CardBody>
              </Card>)}
            </div>
          </div>
        )}
    </div>
  )
}

interface EventsProps {
  events: DefenseEvent[]
  link: (ip: string) => string
}

function Rankings({ rows, link }: { rows: DefenseSource[]; link: EventsProps['link'] }) {
  const { i18n, t } = useTranslation()
  const ips = rows.filter(r => r.kind === 'ip')
  if (!ips.length) return <p>{t('wall.noEvents')}</p>
  return (
    <ol>
      {ips.map((ip, i) => <li key={ip.label}>
        <Link to={link(ip.label)} title={ip.label}>
          <span className="defense-index">{String(i + 1).padStart(2, '0')}</span>
          <span className="min-w-0"><strong className="block truncate">{ip.label}</strong>
            <span className="text-xs">{countryName(ip.country ?? '', i18n.language)}</span></span>
          <b>{formatNumber(ip.count)}</b>
        </Link>
      </li>)}
    </ol>
  )
}

function Events({ events, link }: EventsProps) {
  const { t, i18n } = useTranslation()
  if (!events.length) return <p>{t('wall.noEvents')}</p>
  return <ol>{events.map((event, i) => (
    <li key={event.time + i}>
      <Link title={[event.ip, event.host, event.rule].join(' · ')} to={link(event.ip)}>
        <time>{new Date(event.time).toLocaleTimeString(i18n.language, { hour12: false })}</time>
        <strong className="truncate">{event.ip}</strong>
        <span className="truncate">{event.host}</span>
        <span className="truncate">{event.rule || event.kind}</span>
        <b>{t('actions.' + event.action, event.action)}</b>
      </Link>
    </li>
  ))}</ol>
}

function Breakdown({ sources }: { sources: DefenseSource[] }) {
  const { t } = useTranslation()
  const kinds = sources.filter(s => s.kind === 'kind')
  const total = kinds.reduce((n, r) => n + r.count, 0)
  if (!kinds.length) return <p>{t('wall.noEvents')}</p>
  return <ul>{kinds.map(row => (
    <li key={row.label}>
      <div><span>{t('wall.typesList.' + row.label, row.label)}</span><strong>{formatNumber(row.count)}</strong></div>
      <div className="defense-bar"><div style={{ width: 100 * row.count / Math.max(1, total) + '%' }} /></div>
    </li>
  ))}</ul>
}

export default DefensePage
