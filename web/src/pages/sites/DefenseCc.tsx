import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { challengeApi, challengeKeys } from '@/api/challenge'
import { Badge } from '@/components/ui/Badge'
import { Card } from '@/components/ui/Card'
import { formatDateTime, formatNumber } from '@/lib/format'
import { buildLogsDrillDownUrl } from '@/lib/logDrillDown'
import { CcSignals } from './CcSignals'
import { ccIncidents } from './urlCc'

/** A single per-site view of recent edge pressure and URL limit decisions. */
export function DefenseCc({ siteId, paused }: { siteId: string; paused: boolean }) {
  const { t } = useTranslation()
  const options = { enabled: !paused, refetchInterval: paused ? false as const : 15_000 }
  const site = useQuery({
    ...options, queryKey: [...challengeKeys.all(siteId), 'status'],
    queryFn: () => challengeApi.status(siteId),
  })
  const paths = useQuery({
    ...options, queryKey: [...challengeKeys.all(siteId), 'urls', 'monitor'],
    queryFn: () => challengeApi.urlStatus(siteId),
  })
  const incidents = ccIncidents(site.data ?? [], paths.data ?? [])
  const ready = !site.isPending && !paths.isPending
  const hasReports = !!site.data?.length || !!paths.data?.length
  const info = site.error || paths.error ? 'wall.stale'
    : !ready ? paused ? 'wall.paused' : 'common.loading'
    : !hasReports ? 'urlCc.noReports'
    : incidents.length ? 'urlCc.summaryHint' : 'urlCc.noIncident'
  return (
    <Card className="min-w-0 px-5 py-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-[15px] font-semibold text-fg-strong">{t('urlCc.summary')}</h3>
          <p className="mt-1 text-xs text-fg-subtle">{t(info)}</p>
        </div>
        <Link className="text-[13px] font-medium text-brand hover:underline"
          to={`/sites/${siteId}/security/protection?tab=cc&urls=hot`}>{t('urlCc.title')} ↗</Link>
      </div>
      {incidents.length > 0 && <ul className="mt-3 max-h-80 divide-y divide-line overflow-y-auto overscroll-contain">
        {incidents.map(item => {
          const sample = item.sample
          return (
            <li key={item.key} className="py-3">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs text-fg-subtle">
                <Badge size="sm" dot tone={sample.level > 1 ? 'danger' : sample.level ? 'warning' : 'neutral'}>
                  {t(sample.level ? 'adaptive.level' + sample.level : 'urlCc.quiet')}
                </Badge>
                {sample.extra_signals_observe && <Badge size="sm">{t('adaptive.extraWatch')}</Badge>}
                {sample.observe && <Badge tone="info" size="sm">{t('adaptive.observe')}</Badge>}
                <span className="break-all text-sm font-semibold text-fg-strong">{item.label || t('adaptive.title')}</span>
                {item.path && <code className="break-all">{item.path}</code>}
                <span className="tabular-nums">{sample.requests_per_second.toFixed(1)} QPS</span>
                <span>{t(sample.observe ? 'adaptive.observed' : 'adaptive.mitigated')} {formatNumber(sample.observe ? sample.observed ?? 0 : sample.mitigated)}</span>
                <Link className="ml-auto text-brand hover:underline" to={buildLogsDrillDownUrl({
                  tab: 'security', q: 'rule:' + item.rule, hours: 1, siteId,
                })}>{t('urlCc.events')} ↗</Link>
              </div>
              <CcSignals sample={sample} signals={item.signals} last={item.last} />
              <p className="mt-1.5 text-xs text-fg-subtle">{item.edge.slice(0, 8)} · {t('adaptive.reported')} {formatDateTime(item.time)}
                {item.lastHit > 0 && <> · {t('urlCc.lastMatch')} {formatDateTime(item.lastHit * 1000)}</>}
              </p>
            </li>
          )
        })}
      </ul>}
    </Card>
  )
}
