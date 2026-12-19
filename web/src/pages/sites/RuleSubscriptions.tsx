import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowClockwise, Plus, ShieldCheck, Trash } from '@phosphor-icons/react'
import { feedApi, type RuleFeed, type FeedPolicy } from '@/api/defenseData'
import { Card, CardHeader, CardBody } from '@/components/ui/Card'
import { Dialog } from '@/components/ui/Dialog'
import { ConfirmDialog } from '@/components/ui/ConfirmDialog'
import { Badge } from '@/components/ui/Badge'
import { Input } from '@/components/ui/Input'
import { Switch } from '@/components/ui/Switch'
import { Select } from '@/components/ui/Select'
import { Button } from '@/components/ui/Button'
import { useToast } from '@/components/ui/Toast'
import { formatDateTime } from '@/lib/format'

export function RuleSubscriptions({ siteId, canWrite }: { siteId: string; canWrite: boolean }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const toast = useToast()
  const key = ['rule-subscriptions', siteId]
  const feeds = useQuery({ queryKey: key, queryFn: () => feedApi.list(siteId), refetchInterval: 30_000 })
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [source, setSource] = useState('')
  const [removing, setRemoving] = useState<RuleFeed | null>(null)
  const [editing, setEditing] = useState<RuleFeed | null>(null)
  const [policy, setPolicy] = useState<FeedPolicy>({ mode: 'monitor', auto_update: true, interval_minutes: 1440 })
  const action = useMutation({
    mutationFn: (run: () => Promise<unknown>) => run(),
    onSuccess: () => {
      setOpen(false)
      setRemoving(null)
      toast.success(t('feeds.saved'))
    },
    onError: (e) => toast.error(e.message),
    onSettled: () => { void client.invalidateQueries({ queryKey: key }) },
  })
  const crs = feeds.data?.find((f) => f.kind === 'crs')
  const start = (feed?: RuleFeed) => {
    setEditing(feed ?? null)
    setPolicy({
      mode: feed?.mode ?? 'monitor',
      auto_update: feed?.auto_update ?? true,
      interval_minutes: feed?.interval_minutes ?? 1440,
    })
    setName(feed?.name ?? '')
    setSource(feed?.source_url ?? '')
    setOpen(true)
  }
  const save = () => action.mutate(() => editing
    ? feedApi.update(siteId, editing.id, policy)
    : feedApi.create(siteId, { ...policy, kind: 'json', name: name.trim(), source_url: source.trim() }))
  const busy = action.isPending
  return (
    <Card className="mt-4">
      <CardHeader title={t('feeds.title')} description={t('feeds.hint')} className="flex-wrap"
        action={canWrite && <Button size="sm" onClick={() => start()} disabled={busy || !feeds.data || feeds.data.length >= 8}
          icon={<Plus />}>{t('feeds.add')}</Button>} />
      <CardBody className="space-y-4">
        {feeds.error && <p role="alert" className="text-sm text-fg-danger">{feeds.error.message}</p>}
        {!crs && feeds.data && (
          <div className="flex flex-wrap items-center gap-4 rounded-lg border border-line bg-recessed/40 p-4">
            <ShieldCheck weight="duotone" className="h-8 w-8 text-brand" />
            <div className="min-w-48 flex-1">
              <a href="https://github.com/coreruleset/coreruleset" target="_blank" rel="noreferrer"
                className="text-sm font-semibold text-fg-strong hover:underline">OWASP Core Rule Set ↗</a>
              <p className="mt-1 text-xs text-fg-subtle">{t('feeds.crsHint')}</p>
            </div>
            {canWrite && <Button size="sm" variant="primary" loading={busy} disabled={feeds.data.length >= 8}
              onClick={() => action.mutate(() => feedApi.create(siteId, { name: 'OWASP CRS', kind: 'crs', mode: 'monitor', auto_update: true, interval_minutes: 1440 }))}>
              {t('feeds.enableCrs')}
            </Button>}
          </div>
        )}
        {feeds.data?.map((feed) => (
          <article key={feed.id} className="rounded-lg border border-line p-4">
            <div className="flex flex-wrap items-center gap-2">
              <h4 className="break-all text-sm font-semibold text-fg-strong">{feed.name}</h4>
              <Badge tone={feed.mode === 'block' ? 'danger' : feed.mode === 'monitor' ? 'warning' : 'neutral'}>
                {t('pages.waf.mode_' + feed.mode)}
              </Badge>
              <span className="text-xs text-fg-subtle" title={feed.checksum ?? undefined}>
                {t('feeds.rules', { count: feed.rule_count })} · {feed.version ?? '—'}
                {feed.kind === 'crs' && feed.mode !== 'off' && feed.edges_online !== undefined && (
                  <> · {t('geoDb.coverage', { synced: feed.edges_synced, total: feed.edges_online })}</>
                )}
              </span>
              {canWrite && <div className="ml-auto flex flex-wrap gap-2">
                <Button size="sm" disabled={busy} onClick={() => start(feed)}>{t('common.edit')}</Button>
                <Button size="sm" loading={busy} icon={<ArrowClockwise />}
                  onClick={() => action.mutate(() => feedApi.sync(siteId, feed.id))}>{t('geoDb.sync')}</Button>
                <Button size="sm" variant="ghost" disabled={busy} aria-label={t('common.delete')} onClick={() => setRemoving(feed)}><Trash /></Button>
              </div>}
            </div>
            <div className="mt-2 space-y-1 text-xs text-fg-subtle">
              <p className="break-all">{feed.source_url ?? t('feeds.crsHint')}</p>
              <p>{feed.auto_update && feed.mode !== 'off' ? t('feeds.every', { count: feed.interval_minutes }) : t('feeds.paused')}
                {' · '}{t('feeds.synced')} {formatDateTime(feed.last_synced_at)}</p>
              {feed.last_error && <p role="alert" className="break-words text-fg-danger">{t('feeds.retained')} {feed.last_error}</p>}
            </div>
            {feed.rules.length > 0 && <details className="mt-3 text-xs">
              <summary className="cursor-pointer text-brand">{t('feeds.preview')}</summary>
              <ul className="mt-2 max-h-64 divide-y divide-line overflow-y-auto rounded-lg bg-recessed">
                {feed.rules.map((r) => (
                  <li key={r.name} className="break-all p-3">
                    <span className="font-medium">{r.name} · {t('actions.' + r.action, r.action)}</span>
                    <code className="mt-1 block whitespace-pre-wrap text-fg-subtle">{r.expression}</code>
                  </li>
                ))}
              </ul>
            </details>}
          </article>
        ))}
      </CardBody>
      <Dialog open={open} title={editing?.name ?? t('feeds.add')} onClose={() => !busy && setOpen(false)}>
        <form className="flex flex-col gap-4" onSubmit={e => { e.preventDefault(); save() }}>
          {!editing && <>
            <Input label={t('feeds.name')} value={name} required maxLength={100} onChange={e => setName(e.target.value)} />
            <Input type="url" label={t('feeds.source')} value={source} required placeholder="https://example.org/rules.json"
              onChange={e => setSource(e.target.value)} hint={t('feeds.format')} />
            <pre className="overflow-auto rounded-lg bg-recessed p-3 text-xs">{JSON.stringify([{ name: 'Audit', expression: 'http.request.uri.path eq "/audit"', action: 'log' }], null, 2)}</pre>
          </>}
          <Select label={t('feeds.mode')} value={policy.mode}
            options={['off', 'monitor', 'block'].map(value => ({ value, label: t('pages.waf.mode_' + value) }))}
            onChange={e => setPolicy({ ...policy, mode: e.target.value as FeedPolicy['mode'] })} />
          {editing?.kind !== 'crs' && <>
            <Switch label={t('geoDb.auto')} checked={policy.auto_update}
              onCheckedChange={auto_update => setPolicy({ ...policy, auto_update })} />
            <Input label={t('feeds.interval')} type="number" min={60} max={10080} required
              value={policy.interval_minutes} disabled={!policy.auto_update}
              onChange={e => setPolicy({ ...policy, interval_minutes: Number(e.target.value) })} />
          </>}
          <p className="text-xs text-fg-subtle">{t('feeds.hint')}</p>
          <Button type="submit" variant="primary" loading={busy} disabled={!editing && (!name.trim() || !source.trim())}>
            {t('common.save')}
          </Button>
        </form>
      </Dialog>
      <ConfirmDialog open={!!removing} loading={busy} title={t('feeds.unsubscribe')} description={removing?.name}
        onClose={() => setRemoving(null)} onConfirm={() => removing && action.mutate(() => feedApi.remove(siteId, removing.id))} />
    </Card>
  )
}
