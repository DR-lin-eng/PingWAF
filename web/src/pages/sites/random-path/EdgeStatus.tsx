import { useTranslation } from 'react-i18next'
import type { RandomPathReport, RandomPathStatus } from '@/api/randomPath'
import { Badge } from '@/components/ui/Badge'
import { formatDateTime, formatNumber } from '@/lib/format'

interface Props {
  report: RandomPathReport
  revision: number
  active: boolean
}

const primary = ['new_rps', 'inflight', 'admitted', 'challenged', 'throttled', 'observed'] as const
const metrics = [
  'new_percent', 'distinct_percent', 'random_percent', 'sources', 'baseline_rps', 'known_paths',
  'missing_percent', 'error_percent', 'slow_percent', 'cache_miss_percent', 'cache_hits', 'cache_misses',
  'attempts', 'known_requests', 'excluded',
] as const

function Metric({ name, sample }: {
  name: typeof primary[number] | typeof metrics[number]
  sample: RandomPathStatus
}) {
  const { t } = useTranslation()
  const amount = sample[name]
  const text = name === 'cache_miss_percent' && !sample.window_cache_lookups
    ? '—' : formatNumber(amount) + (name.endsWith('_percent') ? '%' : name === 'sources' && amount === 64 ? '+' : '')
  return (
    <div className="min-w-0">
      <dt className="text-xs leading-snug text-fg-subtle">{t('randomPath.stats.' + name)}</dt>
      <dd className="mt-1 break-words text-sm font-semibold tabular-nums text-fg-strong">{text}</dd>
    </div>
  )
}

function Signals({ names }: { names: string[] }) {
  const { t } = useTranslation()
  return names.map(name => <Badge key={name} size="sm">{t('randomPath.signal.' + name, { defaultValue: name })}</Badge>)
}

export function EdgeStatus({ report, revision, active }: Props) {
  const { t } = useTranslation()
  const current = active && report.supported && report.sample?.revision === revision
    ? report.sample : null
  return (
    <article className="min-w-0 space-y-3 rounded-lg border border-line p-3.5">
      <header className="flex flex-wrap items-center gap-2">
        <code className="break-all text-xs font-medium text-fg" title={report.agent_id}>
          {t('randomPath.edge')} {report.agent_id.slice(0, 8)}
        </code>
        {current ? (
          <>
            <Badge dot tone={current.observe ? 'info' : current.level >= 3 ? 'danger' : current.level > 0 ? 'warning' : 'success'}>
              L{current.level} · {t('randomPath.level.' + current.level)}
            </Badge>
            {current.observe && <Badge size="sm" tone="info">{t('randomPath.simulated')}</Badge>}
          </>
        ) : (
          <span className="text-xs text-fg-warning">{t('randomPath.' +
            (!report.supported ? 'unsupported' : active ? 'pending' : 'inactive'))}</span>
        )}
        <time className="ml-auto text-xs tabular-nums text-fg-subtle" dateTime={report.reported_at}>
          {formatDateTime(report.reported_at)}
        </time>
      </header>
      {current && (
        <>
          <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
            {primary.map(name => <Metric key={name} name={name} sample={current} />)}
          </dl>
          {report.signals.length > 0 && <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-xs text-fg-subtle">{t('randomPath.signals')}</span>
            <Signals names={report.signals} />
          </div>}
          {current.last_pressure_at > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-xs text-fg-subtle">
              <span>{t('randomPath.last')} · L{current.last_level} · {formatDateTime(current.last_pressure_at * 1000)}</span>
              <span>{t('randomPath.lastMetrics', {
                rps: formatNumber(current.last_new_rps),
                percent: current.last_distinct_percent,
                sources: current.last_sources === 64 ? '64+' : current.last_sources,
              })}</span>
              <Signals names={report.last_signals} />
            </div>
          )}
          <details>
            <summary className="cursor-pointer text-[13px] font-medium text-link">{t('randomPath.details')}</summary>
            <dl className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-5">
              {metrics.map(name => <Metric key={name} name={name} sample={current} />)}
            </dl>
            <p className="mt-3 text-xs leading-relaxed text-fg-subtle">{t('randomPath.statsHint')}</p>
          </details>
        </>
      )}
    </article>
  )
}
