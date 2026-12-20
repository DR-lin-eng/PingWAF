import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { CaretUpDown, BracketsCurly } from '@phosphor-icons/react'
import { Dialog } from '@/components/ui/Dialog'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Input'
import { Select } from '@/components/ui/Select'
import { Switch } from '@/components/ui/Switch'
import { Textarea } from '@/components/ui/Textarea'
import { TagInput } from '@/components/ui/MultiSelect'
import { useToast } from '@/components/ui/Toast'
import { cn } from '@/lib/utils'
import {
  ALLOW_FALLBACK_MODE,
  isAllowBlockConflict,
  isModeAllowedForAction,
} from '@/lib/ruleActionMode'
import { FILE_EXT, WAF_FIELDS, validFilePredicate } from '@/lib/uploadRule'
import { RuleConditions } from './RuleConditions'
import { rulesApi, ruleKeys } from '@/api/rules'
import { buildRulePayload, type RuleFormState } from '@/lib/ruleCache'
import { siteKeys } from '@/api/sites'
import { managedRulesApi, wafSettingsKeys } from '@/api/wafSettings'
import {
  buildExpression,
  parseExpression,
  DEFAULT_FIELD,
  type ExpressionCombinator,
  type ExpressionCondition,
} from '@/lib/expression'
import {
  RULE_ACTIONS, RULE_MODES, type CreateRuleRequest, type Rule, type RuleGroup, type UpdateRuleRequest,
} from '@/api/types'

/** Tag suggestions surfaced by the tag editor, grouped by what agents detect. */
const TAG_SUGGESTIONS = [
  'sqli',
  'xss',
  'rce',
  'lfi',
  'ssrf',
  'bot',
  'recon',
  'owasp:a03',
  'rate-limit',
]

const SEVERITIES = [1, 2, 3, 4, 5]

const emptyCondition = (): ExpressionCondition => ({
  field: DEFAULT_FIELD,
  operator: 'contains',
  value: '',
})

const emptyForm = (): RuleFormState => ({
  name: '',
  description: '',
  groupId: '',
  action: 'block',
  severity: 3,
  mode: 'block',
  priority: 100,
  tags: [],
  enabled: true,
})

function formFromRule(rule: Rule): RuleFormState {
  return {
    name: rule.name,
    description: rule.description ?? '',
    groupId: rule.group_id ?? '',
    action: rule.action === 'js_challenge' ? 'challenge' : rule.action,
    severity: rule.severity,
    mode: rule.mode,
    priority: rule.priority,
    tags: [...(rule.tags ?? [])],
    enabled: rule.enabled,
  }
}

export interface RuleDialogProps {
  open: boolean
  onClose: () => void
  siteId: string
  groups: RuleGroup[]
  /** The rule being edited; `null` opens the dialog in create mode. */
  rule: Rule | null
  /** Tags pre-applied when the dialog is opened from a detection toggle. */
  presetTags?: string[]
  /** Expression pre-filled when the dialog is opened from a template. */
  presetExpression?: string
  createPreset?: {
    form: Pick<RuleFormState, 'name' | 'description' | 'action' | 'mode' | 'severity'>
    conditions: ExpressionCondition[]
    skipRuleId?: string
    skipRuleName?: string
    title: string
    description: string
  }
}

export function RuleDialog({
  open,
  onClose,
  siteId,
  groups,
  rule,
  presetTags,
  presetExpression,
  createPreset,
}: RuleDialogProps) {
  const { t } = useTranslation()
  const toast = useToast()
  const queryClient = useQueryClient()

  const [form, setForm] = useState<RuleFormState>(emptyForm())
  const [editor, setEditor] = useState<'builder' | 'raw'>('builder')
  const [conditions, setConditions] = useState<ExpressionCondition[]>([emptyCondition()])
  const [combinator, setCombinator] = useState<ExpressionCombinator>('and')
  const [raw, setRaw] = useState('')
  const [error, setError] = useState<string | null>(null)
  /** Why the mode dropdown auto-changed (allow + block fallback). */
  const [modeHint, setModeHint] = useState<string | null>(null)

  // Re-seed the form every time the dialog opens so stale state never leaks
  // between "create", "edit rule A" and "edit rule B". This runs during render
  // (the supported "adjust state when props change" pattern) so the first paint
  // already shows the right values.
  const seedKey = open
    ? JSON.stringify([rule?.id ?? 'new', presetExpression ?? '', presetTags ?? [], createPreset])
    : ''
  const [lastSeedKey, setLastSeedKey] = useState<string | null>(null)
  if (seedKey !== lastSeedKey) {
    setLastSeedKey(seedKey)
    if (open) {
      setError(null)
      setModeHint(null)
      if (rule) {
        setForm(formFromRule(rule))
        const parsed = parseExpression(rule.expression)
        // A stored field the builder does not offer (an older rule on a field
        // the engine never had) would render as a blank select; show the raw
        // text instead so the operator sees what the server will reject.
        const offered = parsed?.conditions.every((c) =>
          WAF_FIELDS.some((f) => f.value === c.field),
        )
        if (parsed && offered) {
          setEditor('builder')
          setConditions(parsed.conditions)
          setCombinator(parsed.combinator)
          setRaw(rule.expression)
        } else {
          setEditor('raw')
          setConditions([emptyCondition()])
          setCombinator('and')
          setRaw(rule.expression)
        }
      } else {
        setForm({
          ...emptyForm(),
          ...createPreset?.form,
          tags: presetTags ? [...presetTags] : [],
        })
        setConditions(createPreset?.conditions ?? [emptyCondition()])
        setCombinator('and')
        setEditor(presetExpression ? 'raw' : 'builder')
        setRaw(presetExpression ?? '')
      }
    }
  }

  const builtExpression = useMemo(
    () => buildExpression(conditions, combinator),
    [conditions, combinator],
  )
  const expression = editor === 'builder' ? builtExpression : raw.trim()

  /**
   * Built-in seed rules can only be toggled or re-moded from the UI — the
   * server rejects any other field for override rows.
   */
  const isManaged = Boolean(rule?.managed_rule_id)
  const skipRuleId = rule?.skip_rule_id ?? createPreset?.skipRuleId
  const managedTarget = skipRuleId?.startsWith('PINGWAF-') ?? false
  const lookupTarget = open && Boolean(skipRuleId) && !rule && !createPreset?.skipRuleName
  const managedRules = useQuery({
    queryKey: wafSettingsKeys.managedRules(),
    queryFn: managedRulesApi.list,
    enabled: lookupTarget && managedTarget,
  })
  const targetRule = useQuery({
    queryKey: ruleKeys.detail(siteId, skipRuleId ?? ''),
    queryFn: () => rulesApi.get(siteId, skipRuleId ?? ''),
    enabled: lookupTarget && !managedTarget,
  })
  const targetName = rule?.skip_rule_name ?? createPreset?.skipRuleName ??
    (managedTarget ? managedRules.data?.find((entry) => entry.id === skipRuleId)?.name : targetRule.data?.name)
  const targetPending = lookupTarget && (managedTarget ? managedRules.isPending : targetRule.isPending)
  const relatedRuleLink = skipRuleId && `/sites/${siteId}/security/protection?tab=${managedTarget ? 'managed' : 'custom'}&rule=${encodeURIComponent(skipRuleId)}`

  const groupOptions = useMemo(
    () => [
      { value: '', label: t('pages.waf.noGroup') },
      ...groups.map((g) => ({ value: g.id, label: g.name })),
    ],
    [groups, t],
  )

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ruleKeys.all(siteId) })
    void queryClient.invalidateQueries({ queryKey: siteKeys.detail(siteId) })
    void queryClient.invalidateQueries({ queryKey: wafSettingsKeys.posture(siteId) })
    void queryClient.invalidateQueries({ queryKey: wafSettingsKeys.settings(siteId) })
  }

  const save = useMutation({
    mutationFn: (payload: CreateRuleRequest | UpdateRuleRequest) =>
      rule
        ? rulesApi.update(siteId, rule.id, payload)
        : rulesApi.create(siteId, payload as CreateRuleRequest),
    onSuccess: (saved) => {
      toast.success(
        rule ? t('pages.waf.ruleUpdated') : t('pages.waf.ruleCreated'),
        saved.name,
      )
      invalidate()
      onClose()
    },
  })

  const submit = () => {
    setError(null)
    // Managed-rule override rows only accept enabled/mode on the server;
    // skip the create/edit validations that other fields cannot satisfy.
    if (!isManaged) {
      const name = form.name.trim()
      if (!name) {
        setError(t('pages.waf.nameRequired'))
        return
      }
      if (!expression) {
        setError(t('pages.waf.expressionRequired'))
        return
      }
      const files = conditions.filter(c => c.field === FILE_EXT)
      if (editor === 'builder' && files.length && (form.action !== 'block' || files.some(c => !validFilePredicate(c)))) {
        setError(t('pages.waf.fileInvalid'))
        return
      }
      if ((skipRuleId || files.length) && editor === 'builder' && conditions.some((condition) => !condition.value.trim())) {
        setError(t('pages.waf.ruleExceptionIncomplete'))
        return
      }
      if (editor === 'builder' && conditions.length === 0) {
        setError(t('pages.waf.expressionRequired'))
        return
      }
      if (
        editor === 'builder' &&
        conditions.some(
          (c) =>
            c.field === 'http.request.headers' &&
            !(c.headerName ?? '').trim(),
        )
      ) {
        setError(t('pages.waf.headerNameRequired'))
        return
      }
    }
    // Mirror the server-side rejection before the request goes out, so legacy
    // allow+block rules cannot be saved without first fixing the mode.
    if (isAllowBlockConflict(form.action, form.mode)) {
      setError(t('pages.waf.allowBlockConflict'))
      return
    }
    const payload = buildRulePayload(rule, form, expression)
    save.mutate(!rule && skipRuleId ? { ...payload, skip_rule_id: skipRuleId } : payload)
  }

  return (
    <Dialog
      open={open}
      onClose={save.isPending ? () => undefined : onClose}
      size="lg"
      title={createPreset?.title ?? (skipRuleId
        ? t('pages.waf.editRuleException')
        : rule ? t('pages.waf.editRule') : t('pages.waf.addRule'))}
      description={createPreset?.description ?? (skipRuleId ? undefined : t('pages.waf.ruleDialogDescription'))}
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={save.isPending}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} loading={save.isPending}>
            {rule ? t('common.save') : t(skipRuleId ? 'pages.waf.createRuleException' : 'common.create')}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {skipRuleId && (
          <section
            aria-label={t('pages.waf.relatedRule')}
            className="rounded-lg border border-line bg-recessed px-4 py-3"
          >
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <h3 className="text-xs font-medium text-fg-subtle">{t('pages.waf.relatedRule')}</h3>
                <p className="mt-1 break-words text-sm font-semibold text-fg-strong">
                  {targetName || t(targetPending ? 'common.loading' : 'pages.waf.relatedRuleUnavailable')}
                </p>
                <p className="pw-mono mt-1 break-all text-xs text-fg-subtle">{skipRuleId}</p>
              </div>
              {targetName && relatedRuleLink && (
                <Link to={relatedRuleLink} className="text-xs font-medium text-link hover:underline">
                  {t('pages.waf.viewRelatedRule')}
                </Link>
              )}
            </div>
            <p className="mt-2 text-[13px] text-fg-subtle">{t('pages.waf.ruleExceptionEffect')}</p>
          </section>
        )}
        {isManaged && (
          <p className="rounded-md border border-brand/40 bg-brand-soft px-3 py-2 text-[13px] text-fg">
            {t('pages.waf.managedOverrideNotice')}
          </p>
        )}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Input
            label={t('common.name')}
            value={form.name}
            placeholder={t('pages.waf.ruleNamePlaceholder')}
            onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))}
            // A disabled input cannot take focus, so a managed override hands
            // the initial focus to the mode picker instead.
            autoFocus={!isManaged}
            required
            disabled={isManaged}
          />
          <Select
            label={t('pages.waf.group')}
            value={form.groupId}
            options={groupOptions}
            hint={t('pages.waf.groupHint')}
            onChange={(e) => setForm((f) => ({ ...f, groupId: e.target.value }))}
            disabled={isManaged}
          />
        </div>

        <Input
          label={t('common.description')}
          value={form.description}
          placeholder={t('pages.waf.descriptionPlaceholder')}
          onChange={(e) => setForm((f) => ({ ...f, description: e.target.value }))}
          disabled={isManaged}
        />

        {/* ── Expression ─────────────────────────────────────────────── */}
        <div>
          <div className="mb-2 flex items-center justify-between gap-3">
            <span className="text-[13px] font-medium text-fg">
              {t(skipRuleId ? 'pages.waf.ruleExceptionConditions' : 'pages.waf.expression')}
            </span>
            <div className="flex items-center gap-1 rounded-md border border-line bg-recessed p-0.5">
              {(['builder', 'raw'] as const).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  disabled={isManaged}
                  onClick={() => {
                    if (mode === 'raw' && editor === 'builder') setRaw(builtExpression)
                    setEditor(mode)
                  }}
                  className={cn(
                    'inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors',
                    editor === mode
                      ? 'bg-elevated text-fg-strong shadow-sm'
                      : 'text-fg-subtle hover:text-fg',
                  )}
                >
                  {mode === 'builder' ? (
                    <CaretUpDown weight="bold" className="h-3.5 w-3.5" />
                  ) : (
                    <BracketsCurly weight="bold" className="h-3.5 w-3.5" />
                  )}
                  {mode === 'builder' ? t('pages.waf.builder') : t('pages.waf.advanced')}
                </button>
              ))}
            </div>
          </div>

          {isManaged ? (
            <p className="pw-mono break-all rounded-md border border-line bg-recessed px-3 py-2 text-xs text-fg-subtle">
              {rule?.expression}
            </p>
          ) : editor === 'builder' ? (
            <RuleConditions conditions={conditions} setConditions={setConditions}
              combinator={combinator} setCombinator={setCombinator} allowFiles={!skipRuleId} />
          ) : (
            <Textarea
              mono
              rows={4}
              value={raw}
              placeholder='http.request.uri.path starts_with "/admin" and ip.src in { "203.0.113.44" }'
              hint={t('pages.waf.advancedHint')}
              onChange={(e) => setRaw(e.target.value)}
            />
          )}

          {expression && (
            <p className="pw-mono mt-2 break-all rounded-md border border-line bg-recessed px-3 py-2 text-xs text-fg-subtle">
              {expression}
            </p>
          )}
        </div>

        {/* ── Enforcement ────────────────────────────────────────────── */}
        {!skipRuleId && (
          <>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <Select
                label={t('pages.waf.action')}
                value={form.action}
                options={RULE_ACTIONS.map((a) => ({ value: a, label: t(`actions.${a}`, a) }))}
                disabled={isManaged}
                onChange={(e) => {
                  const action = e.target.value
                  setForm((f) => {
                    // An allow rule is the exemption itself: neither block nor
                    // off can apply. Fall back to monitor and explain why.
                    const mode =
                      isAllowBlockConflict(action, f.mode) ? ALLOW_FALLBACK_MODE : f.mode
                    return { ...f, action, mode }
                  })
                  setModeHint(
                    isAllowBlockConflict(action, form.mode)
                      ? t('pages.waf.allowBlockFallback')
                      : null,
                  )
                }}
              />
              <Select
                label={t('pages.waf.mode')}
                value={form.mode}
                // Everything before this field is read-only for a managed
                // override, so the mode picker is the first control the dialog's
                // own focus logic can land on.
                autoFocus={isManaged}
                hint={
                  form.action === 'allow'
                    ? t('pages.waf.allowModeHint')
                    : t('pages.waf.ruleModeHint')
                }
                options={RULE_MODES.map((m) => ({
                  value: m,
                  label: t(`pages.waf.mode_${m}`),
                  disabled: !isModeAllowedForAction(form.action, m),
                }))}
                onChange={(e) => setForm((f) => ({ ...f, mode: e.target.value }))}
              />
              <Input
                type="number"
                label={t('common.priority')}
                value={form.priority}
                min={0}
                hint={t('pages.waf.priorityHint')}
                disabled={isManaged}
                onChange={(e) => setForm((f) => ({ ...f, priority: Number(e.target.value) }))}
              />
            </div>

            <div className="rounded-md border border-line bg-recessed px-3 py-2 text-[13px] text-fg-subtle">
              <p className="font-medium text-fg">
                {t('pages.waf.actionModeGuideTitle')}
              </p>
              <p className="mt-1">{t('pages.waf.actionModeGuideIntro')}</p>
              <ul className="mt-1.5 space-y-0.5">
                <li>· {t('pages.waf.actionModeGuideBlock')}</li>
                <li>· {t('pages.waf.actionModeGuideMonitor')}</li>
                <li>· {t('pages.waf.actionModeGuideAllow')}</li>
                <li>· {t('pages.waf.actionModeGuideLog')}</li>
              </ul>
              <p className="mt-1.5">{t('pages.waf.actionModeGuideSiteMode')}</p>
            </div>

          </>
        )}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div>
            <p className="mb-2 text-[13px] font-medium text-fg">
              {t('pages.waf.severity')}
            </p>
            <div className="flex items-center gap-1.5">
              {SEVERITIES.map((level) => (
                <button
                  key={level}
                  type="button"
                  disabled={isManaged}
                  onClick={() => setForm((f) => ({ ...f, severity: level }))}
                  aria-label={`${t('pages.waf.severity')} ${level}`}
                  aria-pressed={form.severity === level}
                  className={cn(
                    'h-8 flex-1 rounded-md border text-xs font-medium transition-colors',
                    form.severity === level
                      ? level >= 4
                        ? 'border-danger bg-danger/12 text-fg-danger'
                        : 'border-brand bg-brand-soft text-fg-brand-strong'
                      : 'border-line text-fg-subtle hover:border-fill hover:text-fg',
                  )}
                >
                  {level}
                </button>
              ))}
            </div>
            <p className="mt-1.5 text-xs text-fg-subtle">{t('pages.waf.severityHint')}</p>
          </div>

          <TagInput
            label={t('pages.waf.tags')}
            hint={t('pages.waf.tagsHint')}
            value={form.tags}
            suggestions={TAG_SUGGESTIONS}
            placeholder={t('pages.waf.tagPlaceholder')}
            onChange={(tags) => setForm((f) => ({ ...f, tags }))}
            disabled={isManaged}
          />
        </div>

        <Switch
          checked={form.enabled}
          onCheckedChange={(enabled) => setForm((f) => ({ ...f, enabled }))}
          label={t(skipRuleId ? 'pages.waf.ruleExceptionEnabled' : 'common.enabled')}
          description={
            skipRuleId
              ? undefined
              : form.action === 'allow'
                ? t('pages.waf.allowEnabledHint')
                : t('pages.waf.enabledHint')
          }
        />

        {isManaged && (
          <p className="text-xs text-fg-subtle">{t('pages.waf.managedDisableHint')}</p>
        )}

        {modeHint && (
          <p className="rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-[13px] text-fg-warning">
            {modeHint}
          </p>
        )}

        {error && (
          <p
            role="alert"
            className="sticky bottom-0 z-10 rounded-md border border-danger/40 bg-danger/8 px-3 py-2 text-[13px] text-fg-danger"
          >
            {error}
          </p>
        )}
      </div>
    </Dialog>
  )
}

export default RuleDialog
