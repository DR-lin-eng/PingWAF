import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { challengeApi, challengeKeys } from '@/api/challenge'
import type { ChallengeConfig } from '@/api/types'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { Input } from '@/components/ui/Input'
import { Switch } from '@/components/ui/Switch'
import { Badge } from '@/components/ui/Badge'
import { formatDateTime, formatNumber } from '@/lib/format'
import { CcSignals } from './CcSignals'
import { adaptiveFields } from './adaptive'

interface Props {
  siteId: string
  config: ChallengeConfig
  urlAdaptive?: boolean
  patch: (part: Partial<ChallengeConfig>) => void
  canWrite: boolean
}

export function AdaptiveCcPanel({ siteId, config, patch, canWrite, urlAdaptive }: Props) {
  const { t } = useTranslation()
  const enabled = config.enabled && config.adaptive_enabled
  const status = useQuery({
    queryKey: [...challengeKeys.all(siteId), 'status'],
    queryFn: () => challengeApi.status(siteId),
    enabled,
    refetchInterval: 15_000,
  })

  return (
    <Card>
      <CardHeader title={t('adaptive.title')} description={t('adaptive.description')} />
      <CardBody className="flex flex-col gap-4">
        <Switch label={t('adaptive.enable')} description={t('adaptive.hint')}
          checked={config.adaptive_enabled} disabled={!canWrite || !config.enabled}
          onCheckedChange={(adaptive_enabled) => patch({ adaptive_enabled })} />
        <Switch label={t('adaptive.extra')} description={t('adaptive.extraHint')}
          checked={config.adaptive_enforce_extra_signals} disabled={!canWrite || !enabled}
          onCheckedChange={(adaptive_enforce_extra_signals) => patch({ adaptive_enforce_extra_signals })} />
        <div className="grid gap-4 sm:grid-cols-3">
          {adaptiveFields.map(([key, min, max]) => (
            <Input key={key} type="number" min={min} max={max}
              label={t('adaptive.' + key)} value={config[key]}
              disabled={!canWrite || !config.enabled || (!enabled && (!urlAdaptive || key === 'adaptive_min_rps'))}
              error={Number.isInteger(config[key]) && config[key] >= min && config[key] <= max ? undefined : min + ' – ' + max}
              onChange={(e) => patch({ [key]: Number(e.target.value) })} />
          ))}
        </div>
        {urlAdaptive && <p className="text-xs text-fg-subtle">{t('urlCc.sharedHealth')}</p>}
        {enabled && !status.data?.length && (
          <p role="status" className="text-sm text-fg-subtle">{status.error?.message ?? t('adaptive.waiting')}</p>
        )}
        {enabled && status.data?.map(({ agent_id, reported_at, sample, signals, last_signals }) => (
          <section key={agent_id} className="rounded-lg border border-line bg-recessed/40 p-4">
            <div className="mb-3 flex flex-wrap items-center gap-2">
              <Badge dot tone={sample.level >= 2 ? 'danger' : sample.level ? 'warning' : 'success'}>
                {t('adaptive.level' + sample.level)}
              </Badge>
              {sample.extra_signals_observe && <Badge tone="neutral">{t('adaptive.extraWatch')}</Badge>}
              {sample.seeded_from_logs && <Badge tone="info">{t('adaptive.seeded')}</Badge>}
              {sample.observe && <Badge tone="info">{t('adaptive.observe')}</Badge>}
              <span title={agent_id} className="pw-mono text-xs">{agent_id.slice(0, 8)}</span>
              <span className="ml-auto text-xs text-fg-subtle">{t('adaptive.reported')} {formatDateTime(reported_at)}</span>
            </div>
            <dl className="grid grid-cols-2 gap-4 sm:grid-cols-3 xl:grid-cols-6">
              {[
                ['rps', sample.requests_per_second.toFixed(1) + ' / ' + sample.baseline_rps.toFixed(1)],
                ['latency', (sample.origin_samples ? sample.origin_latency_ms : '—') + ' / ' + sample.baseline_latency_ms + ' ms'],
                ['errors', sample.origin_samples ? sample.origin_error_percent + '%' : '—'],
                ['active', formatNumber(sample.active_requests)],
                ['suspicious', sample.suspicious_percent + '%'],
                ['mitigated', formatNumber(sample.mitigated)],
                ['observed', formatNumber(sample.observed ?? 0)],
              ].map(([key, value]) => (
                <div key={key}>
                  <dt className="text-xs text-fg-subtle">{t('adaptive.' + key)}</dt>
                  <dd className="mt-1 text-sm font-semibold text-fg-strong tabular-nums">{value}</dd>
                </div>
              ))}
            </dl>
            <CcSignals sample={sample} signals={signals ?? []} last={last_signals} />
            <p className="mt-3 text-xs text-fg-subtle">{t('adaptive.windows', { count: sample.healthy_windows })} · {t('adaptive.hot', { share: sample.hot_route_percent, count: sample.origin_samples })}</p>
          </section>
        ))}
      </CardBody>
    </Card>
  )
}
