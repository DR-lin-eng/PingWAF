import { useTranslation } from 'react-i18next'
import { formatDateTime } from '@/lib/format'
import { Badge } from '@/components/ui/Badge'
import type { AdaptiveReport } from '@/api/types'

/** Counts are conservative lower bounds from fixed-size edge sketches. */
export function CcSignals({ sample, signals, last = [] }: { sample: AdaptiveReport['sample']; signals: string[]; last?: string[] }) {
  const { t } = useTranslation()
  const detailed: Record<string, string> = {
    slow_tail: (sample.slow_percent ?? 0) + '%',
    path_scan: (sample.missing_percent ?? 0) + '%',
    auth_rejects: (sample.auth_error_percent ?? 0) + '%',
    upstream_limit: (sample.upstream_throttle_percent ?? 0) + '%',
    errors: sample.origin_error_percent + '%',
    distributed: '≥' + (sample.source_buckets ?? 0),
    query_churn: '≥' + (sample.query_buckets ?? 0),
    repeats: sample.suspicious_percent + '%',
    queued: String(sample.active_requests),
    slow: sample.origin_latency_ms + ' ms',
  }
  const previous = !signals.length && !!sample.last_pressure_at && last.length > 0
  if (!signals.length && !previous) return null
  return (
    <div className="mt-3 flex flex-wrap items-center gap-1.5 text-xs">
      <span className="text-fg-subtle">
        {previous ? t('urlCc.last', {
          time: formatDateTime((sample.last_pressure_at ?? 0) * 1000),
          level: t('adaptive.level' + sample.last_pressure_level),
        }) : t('urlCc.evidence')}
      </span>
      {(previous ? last : signals).map(signal => (
        <Badge key={signal} size="sm" tone={sample.level ? 'warning' : 'neutral'}>
          {t('urlCc.signals.' + signal, signal)}{!previous && detailed[signal] && ' ' + detailed[signal]}
        </Badge>
      ))}
    </div>
  )
}
