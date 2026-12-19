import { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowClockwise, ChartLineUp, PencilSimple, Plus, Trash } from '@phosphor-icons/react'
import { challengeApi, challengeKeys } from '@/api/challenge'
import type { ChallengeConfig, HotPath, UrlCcReport, UrlCcRule } from '@/api/types'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Card, CardBody } from '@/components/ui/Card'
import { ConfirmDialog } from '@/components/ui/ConfirmDialog'
import { Dialog } from '@/components/ui/Dialog'
import { Input } from '@/components/ui/Input'
import { Select } from '@/components/ui/Select'
import { Switch } from '@/components/ui/Switch'
import { useToast } from '@/components/ui/Toast'
import { useRegisterUnsaved } from '@/hooks/useUnsavedGuard'
import { formatDateTime, formatNumber } from '@/lib/format'
import { buildLogsDrillDownUrl } from '@/lib/logDrillDown'
import { budgets, MAX_URL_RULES, methods, newUrlRule, urlScope, validateUrlRule } from './urlCc'
import { CcSignals } from './CcSignals'

interface Editor {
  index: number
  draft: UrlCcRule
  original: UrlCcRule
  version?: string
}

function HotPaths({ siteId, start }: { siteId: string; start?: (row: HotPath) => void }) {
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

function RuleStats({ reports, index, rule }: { reports: UrlCcReport[]; index: number; rule: UrlCcRule }) {
  const { t } = useTranslation()
  return reports.map(({ agent_id, reported_at, items }) => {
    const item = items.find(row => row.rule_index === index && row.name === rule.name &&
      row.path === rule.path && row.method === rule.method && row.match_type === rule.match_type)
    if (!item) return null
    const { sample, signals } = item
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
        <CcSignals sample={sample} signals={signals} last={item.last_signals} />
        <details className="mt-2">
          <summary className="cursor-pointer hover:text-fg">{t('urlCc.breakdown')}</summary>
          <div className="mt-2 flex flex-wrap gap-x-5 gap-y-2">
            {(['ip_hits', 'rate_hits', 'inflight_hits', 'adaptive_hits'] as const).map(k =>
              <span key={k}>{t('urlCc.' + k)} <b className="font-medium text-fg">{formatNumber(item[k])}</b></span>,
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

interface PanelProps {
  siteId: string
  saved: ChallengeConfig
  canWrite: boolean
}

export function UrlCcPanel({ siteId, saved, canWrite }: PanelProps) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const toast = useToast()
  const [params] = useSearchParams()
  const showHot = params.get('urls') === 'hot'
  const section = useRef<HTMLDivElement>(null)
  const [hot, setHot] = useState(showHot)
  const [edit, setEdit] = useState<Editor | null>(null)
  const [remove, setRemove] = useState<{ rule: UrlCcRule; version?: string } | null>(null)
  const rules = saved.url_cc_rules ?? []
  const hasRules = saved.enabled && rules.some(rule => rule.enabled)
  const status = useQuery({
    queryKey: [...challengeKeys.all(siteId), 'urls', saved.updated_at],
    queryFn: () => challengeApi.urlStatus(siteId),
    enabled: hasRules,
    refetchInterval: 10_000,
    gcTime: 60_000,
  })
  useEffect(() => {
    if (showHot) section.current?.scrollIntoView({ block: 'start' })
  }, [showHot])
  useRegisterUnsaved(!!edit && JSON.stringify(edit.draft) !== JSON.stringify(edit.original))

  const save = useMutation({
    mutationFn: (next: UrlCcRule[]) =>
      challengeApi.update(siteId, { url_cc_rules: next, url_cc_if_updated_at: saved.updated_at }),
    onSuccess: (next) => {
      client.setQueryData(challengeKeys.config(siteId), next)
      setEdit(null)
      setRemove(null)
      void client.invalidateQueries({ queryKey: [...challengeKeys.all(siteId), 'urls'] })
      toast.success(t('urlCc.saved'))
    },
    onError: (error) => {
      toast.error(error.message)
      void client.invalidateQueries({ queryKey: challengeKeys.config(siteId) })
    },
  })
  function start(index: number, row?: HotPath) {
    const draft = rules[index] ?? newUrlRule(row)
    setEdit({ index, draft, original: draft, version: saved.updated_at })
  }
  function suggest(row: HotPath) {
    start(rules.findIndex(r => r.match_type === 'exact' && r.method === row.method && r.path === row.path), row)
  }
  const patch = (part: Partial<UrlCcRule>) => {
    if (edit) setEdit({ ...edit, draft: { ...edit.draft, ...part } })
  }
  const draft = edit?.draft
  const issue = edit && edit.version !== saved.updated_at ? 'changed'
    : edit ? validateUrlRule(edit.draft, rules, edit.index) : null
  function eventQuery(rule: UrlCcRule) {
    const match = status.data?.flatMap(report => report.items)
      .find(item => item.path === rule.path && item.method === rule.method && item.match_type === rule.match_type)
    return match?.rule_id ? 'rule:' + match.rule_id : 'type:rate_limit path:' + rule.path
  }
  const busy = save.isPending
  return (
    <div ref={section} className="min-w-0 scroll-mt-32" id="url-cc">
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4">
          <div className="min-w-0 flex-1 basis-64">
            <h3 className="flex items-center gap-2 text-[15px] font-semibold text-fg-strong">
              {t('urlCc.title')} <Badge size="sm">{rules.length} / {MAX_URL_RULES}</Badge>
            </h3>
            <p className="mt-1 text-[13px] leading-relaxed text-fg-subtle">{t('urlCc.description')}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" aria-expanded={hot} onClick={() => setHot(value => !value)} icon={<ChartLineUp />}>
              {t(hot ? 'urlCc.collapse' : 'urlCc.hot')}
            </Button>
            {canWrite && <Button size="sm" variant="primary" icon={<Plus />} disabled={busy || rules.length >= MAX_URL_RULES}
              onClick={() => start(-1)}>{t('urlCc.add')}</Button>}
          </div>
        </div>
        <CardBody className="flex flex-col gap-3">
          {!saved.enabled && <p role="status" className="text-[13px] text-fg-warning">{t('urlCc.inactive')}</p>}
          {hot && <HotPaths siteId={siteId} start={canWrite ? suggest : undefined} />}
          {rules.length === 0 && <p className="py-2 text-sm text-fg-subtle">{t('urlCc.empty')}</p>}
          {hasRules && status.isError && <p role="alert" className="text-xs text-fg-danger">{status.error.message}</p>}
          {hasRules && !status.isError && !status.data?.length && <p role="status" className="text-xs text-fg-subtle">{t('urlCc.waiting')}</p>}
          {rules.map((rule, index) => (
            <article key={urlScope(rule)} className="min-w-0 rounded-lg border border-line p-3.5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 flex-1 basis-60">
                  <div className="flex flex-wrap items-center gap-2">
                    <h4 className="break-all text-sm font-semibold text-fg-strong">{rule.name}</h4>
                    <Badge size="sm" tone={!rule.enabled ? 'neutral' : rule.mode === 'monitor' ? 'info' : 'warning'}>
                      {t('urlCc.' + (rule.enabled ? rule.mode : 'off'))}
                    </Badge>
                  </div>
                  <p className="mt-1 flex min-w-0 flex-wrap items-center gap-2 text-xs text-fg-subtle">
                    <span>{t('urlCc.' + rule.match_type)}</span><code className="break-all text-fg">{rule.method} {rule.path}</code>
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Link className="text-xs text-brand hover:underline" to={buildLogsDrillDownUrl({
                    tab: 'security', q: eventQuery(rule), hours: 24, siteId,
                  })}>{t('urlCc.events')} ↗</Link>
                  {canWrite && <>
                    <Switch size="sm" ariaLabel={t('urlCc.toggle', { name: rule.name })} checked={rule.enabled} disabled={busy}
                      onCheckedChange={enabled => save.mutate(rules.map(r => r === rule ? { ...rule, enabled } : r))} />
                    <Button size="icon" variant="ghost" aria-label={t('common.edit') + ' ' + rule.name} disabled={busy}
                      onClick={() => start(index)}><PencilSimple /></Button>
                    <Button size="icon" variant="ghost" aria-label={t('common.delete') + ' ' + rule.name} disabled={busy}
                      onClick={() => setRemove({ rule, version: saved.updated_at })}><Trash /></Button>
                  </>}
                </div>
              </div>
              <dl className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-xs">
                {budgets.filter(k => rule[k] > 0).map(k => <div className="flex gap-1.5" key={k}>
                  <dt className="text-fg-subtle">{t('urlCc.' + k)}</dt>
                  <dd className="font-medium tabular-nums">{formatNumber(rule[k])}</dd>
                </div>)}
              </dl>
              {saved.enabled && rule.enabled && <RuleStats reports={status.data ?? []} index={index} rule={rule} />}
            </article>
          ))}
        </CardBody>
      </Card>
      {edit && draft && canWrite && (
        <Dialog open size="lg" title={t(edit.index < 0 ? 'urlCc.add' : 'urlCc.edit')}
          description={t('urlCc.order')} dismissible={!busy} onClose={() => setEdit(null)}
          footer={<>
            <Button disabled={busy} onClick={() => setEdit(null)}>{t('common.cancel')}</Button>
            <Button variant="primary" disabled={!!issue} loading={busy} onClick={() => {
              if (!issue) save.mutate(edit.index < 0 ? [...rules, draft] : rules.map((r, i) => i === edit.index ? draft : r))
            }}>{t('common.save')}</Button>
          </>}>
          <div className="flex flex-col gap-4">
            <Input label={t('urlCc.name')} required value={draft.name} maxLength={100}
              placeholder={t('urlCc.example')} onChange={e => patch({ name: e.target.value })} />
            <div className="grid gap-3 sm:grid-cols-[7rem_8.5rem_minmax(0,1fr)]">
              <Select label={t('urlCc.method')} value={draft.method} onChange={e => patch({ method: e.target.value })}
                options={methods.map(value => ({ value, label: value === '*' ? t('urlCc.all') : value }))} />
              <Select label={t('urlCc.match')} value={draft.match_type}
                onChange={e => patch({ match_type: e.target.value as UrlCcRule['match_type'] })}
                options={['exact', 'prefix'].map(value => ({ value, label: t('urlCc.' + value) }))} />
              <Input label={t('urlCc.path')} value={draft.path} maxLength={512} placeholder="/api/search"
                onChange={e => patch({ path: e.target.value })} />
            </div>
            <p className="text-xs text-fg-subtle">{t(draft.path === '/' && draft.match_type === 'prefix' ? 'urlCc.entire' : 'urlCc.scopeHint')}</p>
            <fieldset className="rounded-lg border border-line p-4">
              <legend className="px-1 text-[13px] font-semibold">{t('urlCc.limits')}</legend>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                {budgets.map(key => (
                  <Input key={key} type="number" min={0} max={key === 'max_inflight' ? 1_000_000 : 10_000_000}
                    value={Number.isNaN(draft[key]) ? '' : draft[key]} label={t('urlCc.' + key)}
                    onChange={e => patch({ [key]: e.target.valueAsNumber })} />
                ))}
              </div>
              <p className="mt-3 text-xs leading-relaxed text-fg-subtle">{t('urlCc.limitHint')}</p>
            </fieldset>
            <Select label={t('urlCc.action')} value={draft.mode}
              hint={t('urlCc.' + draft.mode + 'Hint')}
              onChange={e => patch({ mode: e.target.value as UrlCcRule['mode'] })}
              options={['monitor', 'throttle', 'challenge'].map(value => ({ value, label: t('urlCc.' + value) }))} />
            <Switch label={t('urlCc.enable')} checked={draft.enabled} onCheckedChange={enabled => patch({ enabled })} />
            {issue && (issue !== 'invalidName' || draft.name.length > 0) && (
              <p role="alert" className="text-xs text-fg-danger">{t('urlCc.' + issue)}</p>
            )}
          </div>
        </Dialog>
      )}
      <ConfirmDialog open={!!remove} loading={busy} title={t('urlCc.remove')}
        description={remove && remove.version !== saved.updated_at ? t('urlCc.changed') : remove?.rule.name}
        disabled={!!remove && remove.version !== saved.updated_at}
        onClose={() => setRemove(null)}
        onConfirm={() => remove && save.mutate(rules.filter(r => urlScope(r) !== urlScope(remove.rule)))}
        confirmLabel={t('common.delete')} />
    </div>
  )
}
