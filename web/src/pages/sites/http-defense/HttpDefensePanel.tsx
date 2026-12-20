import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link, useParams } from 'react-router-dom'
import { ArrowRight, Warning } from '@phosphor-icons/react'
import type { UpdateWafSettingsRequest, WafSettings } from '@/api/types'
import { Card } from '@/components/ui/Card'
import { Input } from '@/components/ui/Input'
import { Button } from '@/components/ui/Button'
import { Select } from '@/components/ui/Select'
import { Switch } from '@/components/ui/Switch'
import { Textarea } from '@/components/ui/Textarea'
import { Control, Count, HeaderRules, Limits } from './Controls'
import { emptyHeader, issue, makeDraft, serialize, type Draft } from './draft'

interface Props {
  settings: WafSettings
  canWrite: boolean
  pending: boolean
  onSave: (value: UpdateWafSettingsRequest, done: () => void) => void
}

export function HttpDefensePanel({ settings, canWrite, pending, onSave }: Props) {
  const { t } = useTranslation()
  const { siteId } = useParams()
  const [edit, setEdit] = useState<Draft | null>(null)
  const base = makeDraft(settings)
  const draft = edit ?? base
  const { requests, headers, challenge, directory, errors, auto } = draft
  const patch = (change: Partial<Draft>) => setEdit({ ...draft, ...change })
  const disabled = !canWrite || pending
  const nodes = settings.http_defense_nodes
  const reported = nodes && nodes.reporting > 0
  const coverage = reported && nodes.supported === nodes.reporting
  const active = settings.waf_enabled && settings.mode === 'block'
  const value = serialize(draft, settings.http_defense)
  const autoChanged = JSON.stringify(auto) !== JSON.stringify(base.auto)
  const changed = !!edit && (autoChanged ||
    JSON.stringify(value) !== JSON.stringify(serialize(base, settings.http_defense)))
  const stale = !!edit && edit.updated !== settings.updated_at
  const problem = stale ? 'changed' : issue(value, auto)
  const onReset = () => setEdit(null)
  if (!settings.http_defense) return <p role="status" className="text-sm text-fg-warning">{t('httpDefense.oldServer')}</p>

  return (
    <form className="space-y-5" onSubmit={e => {
      e.preventDefault()
      if (disabled || !changed || problem) return
      onSave({
        http_defense: value,
        http_defense_if_updated_at: draft.updated,
        ...(autoChanged ? { auto_ban: auto } : {}),
      }, onReset)
    }}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="max-w-3xl space-y-1 text-[13px] leading-relaxed text-fg-subtle">
          <h2 className="text-base font-semibold text-fg-strong">{t('httpDefense.title')}</h2>
          <p>{t('httpDefense.summary')}</p>
          {!active && <p className="text-fg-warning">{t('httpDefense.notBlocking')}</p>}
          <p className={coverage ? 'text-fg-subtle' : 'text-fg-warning'}>
            {reported ? t('httpDefense.coverage', { supported: nodes.supported, total: nodes.reporting }) : t('httpDefense.noReport')}
            {reported && !coverage && ' ' + t('httpDefense.upgrade')}
          </p>
        </div>
        <Link to={'/sites/' + siteId + '/security/access?tab=ip'}
          className="inline-flex items-center gap-1 py-1 text-[13px] font-medium text-link hover:underline">
          {t('httpDefense.bans')} <ArrowRight className="h-4 w-4" />
        </Link>
      </div>
      <fieldset disabled={disabled} className="min-w-0 space-y-5">
        <div>
          <h2 className="mb-2 text-sm font-semibold text-fg-strong">{t('httpDefense.repeat')}</h2>
          <Card className="divide-y divide-line">
            <section className="space-y-4 px-4 py-4 sm:px-5">
              <Switch label={t('httpDefense.auto')} description={t('httpDefense.autoHint')}
                checked={auto.enabled} disabled={disabled}
                onCheckedChange={enabled => patch({ auto: { ...(enabled ? auto : base.auto), enabled } })} />
              {auto.enabled && <Limits kind="auto" value={auto} change={delta => patch({ auto: { ...auto, ...delta } })} />}
            </section>
            <Control name="challenge" mode={challenge.mode}
              update={mode => patch({ challenge: { ...(mode === 'off' ? base.challenge : challenge), mode } })}>
              <Limits kind="challenge" value={challenge} change={delta => patch({ challenge: { ...challenge, ...delta } })} />
              <Count name="unanswered" min={0} max={200} value={challenge.unanswered_threshold}
                hint={t('httpDefense.unansweredHint')}
                onChange={unanswered_threshold => patch({ challenge: { ...challenge, unanswered_threshold } })} />
            </Control>
            <Control name="directory" mode={directory.mode}
              update={mode => patch({ directory: { ...(mode === 'off' ? base.directory : directory), mode } })}>
              <Limits kind="directory" value={directory} change={delta => patch({ directory: { ...directory, ...delta } })} />
              <div className="grid grid-cols-1 items-center gap-3 sm:grid-cols-[1fr_2fr]">
                <Count name="distinct" min={2} max={directory.threshold || 256} value={directory.distinct_paths}
                  onChange={distinct_paths => patch({ directory: { ...directory, distinct_paths } })} />
                <Switch label={t('httpDefense.static')} description={t('httpDefense.staticHint')} size="sm"
                  checked={directory.ignore_static} disabled={disabled}
                  onCheckedChange={ignore_static => patch({ directory: { ...directory, ignore_static } })} />
              </div>
              <Textarea label={t('httpDefense.exclude')} mono rows={2} placeholder={'/assets\n/photos'}
                hint={t('httpDefense.excludeHint')} value={directory.exclude_prefixes}
                onChange={e => patch({ directory: { ...directory, exclude_prefixes: e.target.value } })} />
            </Control>
          </Card>
        </div>
        <div>
          <h2 className="mb-2 text-sm font-semibold text-fg-strong">{t('httpDefense.requestGroup')}</h2>
          <Card className="divide-y divide-line">
            <Control name="requests" mode={requests.mode}
              update={mode => patch({ requests: { ...(mode === 'off' ? base.requests : requests), mode } })}>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_2fr]">
                <Select label={t('httpDefense.policy')} value={requests.method_policy}
                  onChange={e => {
                    const method_policy = e.target.value === 'allow' ? 'allow' : 'deny'
                    const methods = method_policy === base.requests.method_policy ? base.requests.methods :
                      method_policy === 'allow' ? 'GET, HEAD, POST, OPTIONS' : 'TRACE, TRACK, CONNECT'
                    patch({ requests: { ...requests, method_policy, methods } })
                  }}>
                  <option value="deny">{t('httpDefense.deny')}</option>
                  <option value="allow">{t('httpDefense.allow')}</option>
                </Select>
                <Input label={t('httpDefense.methods')} value={requests.methods} spellCheck={false}
                  onChange={e => patch({ requests: { ...requests, methods: e.target.value } })} />
              </div>
              <Input label={t('httpDefense.types')} hint={t('httpDefense.typesHint')} value={requests.content_types}
                placeholder="application/json, multipart/form-data" spellCheck={false}
                onChange={e => patch({ requests: { ...requests, content_types: e.target.value } })} />
            </Control>
            <Control name="headers" mode={headers.mode} update={mode => {
              const rules = mode === 'off' ? base.headers.rules : headers.rules.length ? headers.rules : [emptyHeader()]
              patch({ headers: { mode, rules } })
            }}>
              <HeaderRules rules={headers.rules} change={rules => patch({ headers: { ...headers, rules } })} disabled={disabled} />
            </Control>
          </Card>
        </div>
        <div>
          <h2 className="mb-2 text-sm font-semibold text-fg-strong">{t('httpDefense.responseGroup')}</h2>
          <Card>
            <Control name="errors" mode={errors.mode}
              update={mode => patch({ errors: { ...(mode === 'off' ? base.errors : errors), mode } })}>
              <Switch size="sm" label={t('httpDefense.success')} description={t('httpDefense.successHint')}
                disabled={disabled} checked={errors.include_success}
                onCheckedChange={include_success => patch({ errors: { ...errors, include_success } })} />
              <p className="flex items-start gap-2 text-xs leading-relaxed text-fg-warning">
                <Warning className="mt-0.5 h-4 w-4 shrink-0" />{t('httpDefense.limits')}
              </p>
            </Control>
          </Card>
        </div>
      </fieldset>
      {canWrite && (
        <div className="sticky bottom-0 z-10 flex flex-wrap items-center justify-end gap-3 border-t border-line bg-base py-3 pr-16">
          <div className="mr-auto min-w-0 text-[13px]">
            {problem && edit ? <p role="alert" className="text-fg-danger">{t('httpDefense.' + problem)}</p> :
              changed && <span className="text-fg-subtle">{t('httpDefense.unsaved')}</span>}
          </div>
          {edit && <Button type="button" size="sm" disabled={pending} onClick={onReset}>{t('httpDefense.reset')}</Button>}
          <Button type="submit" variant="primary" size="sm" loading={pending}
            disabled={!changed || !!problem || pending}>{t('common.save')}</Button>
        </div>
      )}
    </form>
  )
}
