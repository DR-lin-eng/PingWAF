import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { ArrowRight, Sliders } from '@phosphor-icons/react'
import { challengeApi, challengeKeys } from '@/api/challenge'
import { wafSettingsApi, wafSettingsKeys } from '@/api/wafSettings'
import type { RandomPathConfig } from '@/api/randomPath'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Card, CardBody } from '@/components/ui/Card'
import { Input } from '@/components/ui/Input'
import { Select } from '@/components/ui/Select'
import { Switch } from '@/components/ui/Switch'
import { Textarea } from '@/components/ui/Textarea'
import { useToast } from '@/components/ui/Toast'
import { useRegisterUnsaved } from '@/hooks/useUnsavedGuard'
import { buildLogsDrillDownUrl } from '@/lib/logDrillDown'
import { EdgeStatus } from './EdgeStatus'
import { limits, parsePaths, validate } from './policy'

interface Props {
  siteId: string
  ccEnabled: boolean
  canWrite: boolean
}

interface Edit {
  updated: string
  config: RandomPathConfig
  templates: string
}

export function RandomPathPanel({ siteId, ccEnabled, canWrite }: Props) {
  const { t } = useTranslation()
  const toast = useToast()
  const client = useQueryClient()
  const [params] = useSearchParams()
  const root = useRef<HTMLDivElement>(null)
  const [edit, setEdit] = useState<Edit | null>(null)
  const [expanded, setExpanded] = useState(false)
  const settings = useQuery({
    queryKey: wafSettingsKeys.settings(siteId),
    queryFn: () => wafSettingsApi.get(siteId),
    enabled: !!siteId,
  })
  const saved = settings.data?.random_path_cc
  const revision = settings.data?.random_path_revision ?? 0
  const active = ccEnabled && !!saved && saved.mode !== 'off'
  const queryKey = [...challengeKeys.all(siteId), 'random-path']
  const nodes = useQuery({
    queryKey: [...queryKey, revision, ccEnabled],
    queryFn: () => challengeApi.randomPathStatus(siteId),
    enabled: !!siteId && !!saved && (active || expanded),
    refetchInterval: active ? 5000 : expanded ? 15000 : false,
    gcTime: 60000,
  })
  const save = useMutation({
    mutationFn: (draft: Edit) => wafSettingsApi.update(siteId, {
      random_path_cc: draft.config, random_path_if_updated_at: draft.updated,
    }),
    onSuccess: next => {
      client.setQueryData(wafSettingsKeys.settings(siteId), next)
      setEdit(null)
      void client.invalidateQueries({ queryKey })
      toast.success(t('randomPath.saved'))
    },
    onError: error => {
      toast.error(error.message)
      void client.invalidateQueries({ queryKey: wafSettingsKeys.settings(siteId) })
    },
  })
  const dirty = !!edit && JSON.stringify(edit.config) !== JSON.stringify(saved)
  const stale = !!edit && edit.updated !== settings.data?.updated_at
  useRegisterUnsaved(dirty)
  const linked = params.get('random_path') === '1'
  const available = !!saved
  useEffect(() => {
    if (linked && available) root.current?.scrollIntoView?.({ block: 'start' })
  }, [linked, available])

  if (settings.isPending) return null
  if (!saved || !settings.data) return (
    <Card padded><p className="text-sm text-fg-warning">{t(settings.isError ? 'randomPath.loadFailed' : 'randomPath.oldServer')}</p></Card>
  )
  const current: Edit = edit ?? { config: saved, updated: settings.data.updated_at, templates: saved.normal_paths.join('\n') }
  const draft = current.config
  const patch = (change: Partial<RandomPathConfig>) => setEdit({
    ...current, config: { ...draft, ...change },
  })
  const error = validate(draft)
  const disabled = save.isPending || !canWrite
  const invalid = !!error || stale
  const rows = nodes.data ?? []
  const nodeWarning = rows.some(n => !n.supported)
  return (
    <div id="random-path" ref={root} className="min-w-0 scroll-mt-32">
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
          <div className="min-w-0 flex-1 basis-72">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-[15px] font-semibold text-fg-strong">{t('randomPath.title')}</h3>
              <Badge size="sm" tone={active ? saved.mode === 'monitor' ? 'info' : 'success' : 'neutral'}>
                {t('randomPath.' + (ccEnabled ? saved.mode : 'paused'))}
              </Badge>
            </div>
            <p className="mt-1 text-[13px] leading-relaxed text-fg-subtle">{t('randomPath.summary')}</p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Link className="inline-flex items-center gap-1 text-[13px] text-link hover:underline"
              to={buildLogsDrillDownUrl({ tab: 'security', q: 'rule:random_path_cc', hours: 24, siteId })}>
              {t('randomPath.events')}<ArrowRight />
            </Link>
            <Button type="button" size="sm" icon={<Sliders />} aria-expanded={expanded}
              aria-controls="random-path-editor" onClick={() => setExpanded(!expanded)}>
              {t(expanded ? 'randomPath.close' : 'randomPath.configure')}{dirty ? ' •' : ''}
            </Button>
          </div>
        </div>
        {expanded && (
          <CardBody className="space-y-4 border-t border-line" id="random-path-editor">
            {!ccEnabled && <p className="text-[13px] text-fg-warning" role="status">{t('randomPath.master')}</p>}
            <div className="grid grid-cols-1 items-end gap-3 sm:grid-cols-[minmax(180px,1fr)_2fr]">
              <Select label={t('randomPath.mode')} value={draft.mode} disabled={disabled}
                options={['off', 'monitor', 'block'].map(value => ({ value, label: t('randomPath.' + value) }))}
                onChange={e => patch({ mode: e.target.value as RandomPathConfig['mode'] })} />
              <p className="text-xs leading-relaxed text-fg-subtle">{t('randomPath.modeHint')}</p>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
              {limits.map(([key, min, max]) => (
                <Input key={key} type="number" min={min} max={max} step={1}
                  value={Number.isNaN(draft[key]) ? '' : draft[key]} disabled={disabled}
                  label={t('randomPath.' + key)}
                  error={error?.key === key ? t('randomPath.range', { min, max }) : undefined}
                  onChange={e => patch({ [key]: e.target.valueAsNumber })} />
              ))}
            </div>
            <Switch checked={draft.challenge_browsers} size="sm" disabled={disabled}
              label={t('randomPath.browser')} description={t('randomPath.browserHint')}
              onCheckedChange={challenge_browsers => patch({ challenge_browsers })} />
            <Textarea label={t('randomPath.templates')} rows={4} mono spellCheck={false}
              disabled={disabled} value={current.templates} hint={t('randomPath.templateHint')}
              placeholder={'/article/{id}\n/user/{uuid}\n/assets/app.{hash}.js\n/health'}
              error={error?.key === 'normal_paths' ? t('randomPath.badPath') : undefined}
              onChange={e => setEdit({
                ...current, templates: e.target.value,
                config: { ...draft, normal_paths: parsePaths(e.target.value) },
              })} />
            <div className="space-y-1 rounded-md bg-recessed px-3 py-2 text-xs leading-relaxed text-fg-subtle">
              <p>{t('randomPath.stages')}</p>
              <p>{t('randomPath.learning')}</p>
            </div>
            {nodeWarning && <p className="text-[13px] text-fg-warning">{t('randomPath.upgrade')}</p>}
            {stale && <p role="alert" className="text-sm text-fg-danger">{t('randomPath.stale')}</p>}
            {canWrite && <div className="flex flex-wrap justify-end gap-2 pr-14">
              {edit && <Button type="button" size="sm" disabled={disabled}
                onClick={() => setEdit(null)}>{t('randomPath.reset')}</Button>}
              <Button type="button" variant="primary" size="sm" disabled={!dirty || invalid || disabled}
                loading={save.isPending} onClick={() => { if (edit && dirty && !invalid) save.mutate(edit) }}>
                {t('randomPath.save')}
              </Button>
            </div>}
          </CardBody>
        )}
        {(active || expanded) && <CardBody className="space-y-3 border-t border-line">
          <p className="text-[13px] text-fg-subtle">{t('randomPath.reporting')}</p>
          {nodes.isError ? <p role="alert" className="text-sm text-fg-warning">{t('randomPath.loadFailed')}</p> :
            !nodes.isPending && !rows.length && <p className="text-sm text-fg-subtle">{t('randomPath.unknown')}</p>}
          {!nodes.isError && rows.map(row => <EdgeStatus key={row.agent_id} report={row}
            revision={revision} active={active} />)}
        </CardBody>}
      </Card>
    </div>
  )
}
