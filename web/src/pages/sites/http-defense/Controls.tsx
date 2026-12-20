import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, Trash } from '@phosphor-icons/react'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Input'
import { Select } from '@/components/ui/Select'
import type { WafMode } from '@/api/types'
import type { BanWindow, HeaderCondition, HeaderRule } from '@/api/httpDefense'
import { emptyHeader, presenceOnly, usesValue, withName } from './draft'

const conditions: HeaderCondition[] = ['present', 'missing', 'equals', 'contains', 'prefix']

export function Control({ name, mode, update, children }: {
  name: string
  mode: WafMode
  update: (value: WafMode) => void
  children: ReactNode
}) {
  const { t } = useTranslation()
  const title = t('httpDefense.' + name)
  return (
    <section className="min-w-0 px-4 py-4 sm:px-5" aria-label={title}>
      <div className="flex flex-wrap items-start justify-between gap-x-5 gap-y-3">
        <div className="min-w-0 flex-1 basis-64">
          <h3 className="text-sm font-semibold text-fg-strong">{title}</h3>
          <p className="mt-1 text-[13px] leading-relaxed text-fg-subtle">{t('httpDefense.' + name + 'Hint')}</p>
        </div>
        <Select aria-label={title} containerClassName="w-full sm:w-36" value={mode}
          onChange={e => update(e.target.value as WafMode)}
          options={['off', 'monitor', 'block'].map(value => ({ value, label: t('httpDefense.' + value) }))} />
      </div>
      {mode !== 'off' && <div className="mt-4 space-y-3">{children}</div>}
    </section>
  )
}

export function Count({ name, value, min = 1, max, onChange, hint }: {
  name: string
  value: number
  min?: number
  max: number
  onChange: (value: number) => void
  hint?: string
}) {
  const { t } = useTranslation()
  return <Input type="number" label={t('httpDefense.' + name)} min={min} max={max} required
    step={1} value={Number.isNaN(value) ? '' : value} hint={hint}
    onChange={e => onChange(e.target.valueAsNumber)} />
}

export function Limits({ kind, value, change }: {
  kind: 'auto' | 'challenge' | 'directory'
  value: Omit<BanWindow, 'mode'>
  change: (patch: Partial<Omit<BanWindow, 'mode'>>) => void
}) {
  const scan = kind === 'directory'
  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
      <Count name="window" max={600} value={value.window_secs} onChange={window_secs => change({ window_secs })} />
      <Count name={kind + 'Count'} min={scan ? 2 : 1} max={scan ? 256 : 100}
        value={value.threshold} onChange={threshold => change({ threshold })} />
      <Count name="duration" max={86400} value={value.duration_secs} onChange={duration_secs => change({ duration_secs })} />
    </div>
  )
}

export function HeaderRules({ rules, change, disabled }: {
  rules: HeaderRule[]
  change: (rules: HeaderRule[]) => void
  disabled: boolean
}) {
  const { t } = useTranslation()
  const replace = (i: number, next: HeaderRule) => change(rules.map((r, index) => index === i ? next : r))
  return (
    <>
      {rules.map((rule, i) => (
        <div className="grid min-w-0 grid-cols-1 items-end gap-2 rounded-md border border-line p-3 md:grid-cols-[minmax(0,1fr)_minmax(0,0.8fr)_minmax(0,1.1fr)_auto]" key={i}>
          <Input label={t('httpDefense.headerName')} value={rule.name} required maxLength={96}
            placeholder="User-Agent" autoComplete="off" spellCheck={false}
            onChange={e => replace(i, withName(rule, e.target.value))} />
          <Select label={t('httpDefense.condition')} value={rule.operator}
            options={conditions.map(op => ({
              label: t('httpDefense.' + op), value: op, disabled: presenceOnly(rule.name) && usesValue(op),
            }))}
            onChange={e => {
              const operator = e.target.value as HeaderCondition
              replace(i, { ...rule, operator, value: usesValue(operator) ? rule.value : '' })
            }} />
          {usesValue(rule.operator) ? (
            <Input label={t('httpDefense.headerValue')} autoComplete="off" spellCheck={false} required maxLength={256}
              value={rule.value} onChange={e => replace(i, { ...rule, value: e.target.value })} />
          ) : <p className="py-2 text-xs text-fg-subtle">{t('httpDefense.noValue')}</p>}
          {!disabled && (
            <Button type="button" size="icon" variant="ghost" aria-label={t('httpDefense.remove', { number: i + 1 })}
              onClick={() => change(rules.filter((_, index) => i !== index))}><Trash className="h-4 w-4" /></Button>
          )}
        </div>
      ))}
      {!disabled && <Button type="button" size="sm" icon={<Plus />} disabled={rules.length >= 32}
        onClick={() => change([...rules, emptyHeader()])}>{t('httpDefense.add')}</Button>}
      <p className="text-xs leading-relaxed text-fg-subtle">{t('httpDefense.credentials')}</p>
    </>
  )
}
