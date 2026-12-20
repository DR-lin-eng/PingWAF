import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { ArrowClockwise } from '@phosphor-icons/react'
import { challengeApi } from '@/api/challenge'
import type { HotPath, UrlCcReport, UrlCcRule } from '@/api/types'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { formatDateTime, formatNumber } from '@/lib/format'
import { CcSignals } from './CcSignals'

export function HotPaths({ siteId, start }: { siteId: string; start?: (row: HotPath) => void }) {
  const { t } = useTranslation()
  const query = useQuery({
    queryKey: ['url-cc-hot-paths', siteId],
    queryFn: () => challengeApi.hotPaths(siteId),
    staleTime: 30_000,
  })
  return (
    <section className="rounded-lg border border-line bg-recessed/40 px-3.5">
      <div className="flex items-center justify-between gap-2 py-3">
        <div>
          <h4 className="text-sm font-semibold text-fg-strong">{t('urlCc.recent')}</h4>
          <p className="mt-0.5 text-xs text-fg-subtle">{t(query.data?.truncated ? 'urlCc.sampled' : 'urlCc.recentHint')}</p>
        </div>
        <Button size="icon" variant="ghost" aria-label={t('common.refresh')} loading={query.isFetching}
          onClick={() => void query.refetch()}><ArrowClockwise /></Button>
      </div>
      {query.isError && <p role="alert" className="pb-3 text-sm text-fg-danger">{query.error.message}</p>}
      {query.data?.items.length === 0 && <p className="pb-3 text-sm text-fg-subtle">{t('common.noData')}</p>}
      <ul className="max-h-80 divide-y divide-line overflow-y-auto overscroll-contain">
        {query.data?.items.map(row => (
          <li key={row.method + ' ' + row.path} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 py-3">
            <div className="min-w-0 flex-1 basis-60">
              <p className="break-all text-sm font-medium text-fg-strong">
                <span className="mr-2 text-xs text-fg-subtle">{row.method}</span>{row.path}
              </p>
              <p className="mt-1 text-xs leading-relaxed text-fg-subtle">
                {t('urlCc.counts', { hits: formatNumber(row.hits), ips: formatNumber(row.ips), peak: formatNumber(row.peak_rps) })}
                {' · '}{t('urlCc.filtered', { value: formatNumber(row.filtered) })}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
              <span className="text-xs text-fg-subtle">{t('urlCc.origin', { value: row.latency_ms ?? '—' })}</span>
              {row.errors > 0 && <Badge size="sm" tone="warning">{t('urlCc.overload', { value: row.errors })}</Badge>}
              {row.rejected > 0 && <Badge size="sm">{t('urlCc.rejected', { value: row.rejected })}</Badge>}
              {start && <Button size="sm" onClick={() => start(row)}>{t('urlCc.protect')}</Button>}
            </div>
          </li>
        ))}
      </ul>
    </section>
  )
}

export function RuleStats({ reports, index, rule }: { reports: UrlCcReport[]; index: number; rule: UrlCcRule }) {
  const { t } = useTranslation()
  return reports.map(({ agent_id, reported_at, items, admission_supported }) => {
    const item = items.find(row => row.rule_index === index && row.name === rule.name &&
      row.path === rule.path && row.method === rule.method && row.match_type === rule.match_type)
    if (!item) return null
    const { sample, signals } = item
    const counters = [
      'ip_hits', 'rate_hits', 'inflight_hits', 'adaptive_hits',
      ...(admission_supported && rule.ip_burst ? ['burst_hits', 'cooldown_hits'] as const : []),
      ...(admission_supported && rule.error_limit ? ['origin_errors', 'basic_auth_failures', 'error_cooldowns', 'error_hits'] as const : []),
      ...(admission_supported && rule.waiting_room ? ['waiting_hits', 'queue_full_hits', 'admitted_from_queue'] as const : []),
    ] as const
    return (
      <div className="mt-3 border-t border-line pt-3 text-xs text-fg-subtle" key={agent_id}>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
          <Badge size="sm" dot tone={sample.level > 1 ? 'danger' : sample.level ? 'warning' : 'success'}>
            {t('adaptive.level' + sample.level)}
          </Badge>
          {sample.observe && <Badge size="sm" tone="info">{t('adaptive.observe')}</Badge>}
          {sample.seeded_from_logs && <Badge size="sm" tone="info">{t('adaptive.seeded')}</Badge>}
          <span className="tabular-nums">{sample.requests_per_second.toFixed(1)} QPS · {t('urlCc.baseline', { value: sample.baseline_rps.toFixed(1) })}</span>
          <span>{t('adaptive.active')} {formatNumber(sample.active_requests)}</span>
          <span>{t('adaptive.mitigated')} {formatNumber(sample.mitigated)}</span>
          <span>{t('adaptive.observed')} {formatNumber(sample.observed ?? 0)}</span>
          <span className="ml-auto" title={agent_id}>{agent_id.slice(0, 8)} · {formatDateTime(reported_at)}</span>
        </div>
        {admission_supported && rule.waiting_room && (
          <div className="my-3 grid gap-2 sm:grid-cols-2">
            <Occupancy label={t('urlCc.seats')} value={item.active_ips ?? 0} total={rule.waiting_room.active_ips} />
            <Occupancy label={t('urlCc.waitingIps')} value={item.waiting_ips ?? 0} total={rule.waiting_room.queue_size} />
          </div>
        )}
        <CcSignals sample={sample} signals={signals} last={item.last_signals} />
        <details className="mt-2">
          <summary className="cursor-pointer hover:text-fg">{t('urlCc.breakdown')}</summary>
          <div className="mt-2 flex flex-wrap gap-x-5 gap-y-2">
            {counters.map(k =>
              <span key={k}>{t('urlCc.' + k)} <b className="font-medium text-fg">{formatNumber(item[k] ?? 0)}</b></span>,
            )}
            {item.last_hit_at > 0 && <span>{t('urlCc.lastMatch')} {formatDateTime(item.last_hit_at * 1000)}</span>}
            <span>{t('adaptive.errors')} {sample.origin_samples ? sample.origin_error_percent + '%' : '—'}</span>
            <span>{t('urlCc.slowShare')} {sample.origin_samples ? sample.slow_percent + '%' : '—'}</span>
          </div>
        </details>
      </div>
    )
  })
}

function Occupancy({ label, value, total }: { label: string; value: number; total: number }) {
  const ratio = Math.min(100, value * 100 / total)
  return (
    <div className="rounded-md bg-recessed px-3 py-2">
      <div className="mb-1.5 flex justify-between gap-2">
        <span>{label}</span>
        <span className="font-medium tabular-nums text-fg">{formatNumber(value)} / {formatNumber(total)}</span>
      </div>
      <div className="h-1 overflow-hidden rounded-full bg-fill">
        <div className={ratio < 90 ? 'h-full bg-brand' : 'h-full bg-warning'} style={{ width: ratio + '%' }} />
      </div>
    </div>
  )
}

export function RuleLimits({ rule }: { rule: UrlCcRule }) {
  const { t } = useTranslation()
  const { ip_burst: burst, error_limit: errors, waiting_room: room } = rule
  if (!burst && !errors && !room) return null
  return (
    <ul className="mt-2 flex flex-col gap-1 text-xs leading-relaxed text-fg-subtle">
      {burst && <li>{t('urlCc.burstSummary', { ...burst })}</li>}
      {errors && <li>
        {t('urlCc.errorSummary', { ...errors, codes: errors.status_codes.join(' / ') })}
        {errors.include_basic_auth && ' · ' + t('urlCc.basicErrors')}
      </li>}
      {room && <li>{t('urlCc.roomSummary', { ...room })}</li>}
    </ul>
  )
}
