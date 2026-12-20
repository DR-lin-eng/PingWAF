import type { Dispatch, SetStateAction } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, Trash } from '@phosphor-icons/react'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Input'
import { Select } from '@/components/ui/Select'
import { Textarea } from '@/components/ui/Textarea'
import {
  DEFAULT_FIELD, EXPRESSION_OPERATORS, REQUEST_FIELDS,
  type ExpressionCondition, type ExpressionCombinator,
} from '@/lib/expression'
import { FILE_EXT, WAF_FIELDS } from '@/lib/uploadRule'

interface Props {
  conditions: ExpressionCondition[]
  setConditions: Dispatch<SetStateAction<ExpressionCondition[]>>
  combinator: ExpressionCombinator
  setCombinator: (value: ExpressionCombinator) => void
  allowFiles: boolean
}

export function RuleConditions({ conditions, setConditions, combinator, setCombinator, allowFiles }: Props) {
  const { t } = useTranslation()
  const fields = allowFiles ? WAF_FIELDS : REQUEST_FIELDS
  const updateCondition = (index: number, patch: Partial<ExpressionCondition>) => {
    setConditions((prev) => prev.map((c, i) => (i === index ? { ...c, ...patch } : c)))
  }

  return (
    <div className="flex flex-col gap-2 rounded-lg border border-line bg-recessed/60 p-3">
      {conditions.map((condition, index) => {
        const field = fields.find((f) => f.value === condition.field)
        return (
          <div key={index} className="flex flex-col gap-2">
            <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[minmax(0,1.2fr)_minmax(0,0.8fr)_minmax(0,1.4fr)_auto]">
              <Select
                aria-label={t('pages.waf.field')}
                className="h-9"
                value={condition.field}
                onChange={(e) => updateCondition(index, {
                    field: e.target.value,
                    ...(e.target.value === FILE_EXT ? { operator: 'in' as const, value: '' } : {}),
                  })}
                options={fields.map((f) => ({
                  value: f.value,
                  label: `${t(`pages.waf.fields.${f.labelKey}`)}  ·  ${f.value}`,
                }))}
              />
              <Select
                aria-label={t('pages.waf.operator')}
                className="h-9"
                value={condition.operator}
                onChange={(e) =>
                  updateCondition(index, {
                    operator: e.target.value as ExpressionCondition['operator'],
                  })
                }
                options={EXPRESSION_OPERATORS.filter(op => condition.field !== FILE_EXT || op === 'in' || op === 'eq').map((op) => ({
                  value: op,
                  label: t(`pages.waf.operators.${op}`),
                }))}
              />
              {condition.operator === 'in' ? (
                <Textarea
                  aria-label={t('pages.waf.value')}
                  className="min-h-9 py-1.5 text-[13px]"
                  mono
                  rows={condition.field === FILE_EXT ? 4 : 1}
                  value={condition.value}
                  placeholder={condition.field === FILE_EXT ? 'php\njsp' : t('pages.waf.setPlaceholder')}
                  hint={t(condition.field === FILE_EXT ? 'pages.waf.fileHint' : 'pages.waf.setHint')}
                  onChange={(e) => updateCondition(index, { value: e.target.value })}
                />
              ) : field?.headerName ? (
                <div className="flex gap-2">
                  <Input
                    aria-label={t('pages.waf.headerName')}
                    className="h-9 w-32 shrink-0"
                    value={condition.headerName ?? ''}
                    placeholder={t('pages.waf.headerNamePlaceholder')}
                    required
                    onChange={(e) =>
                      updateCondition(index, {
                        headerName: e.target.value,
                      })
                    }
                  />
                  <Input
                    aria-label={t('pages.waf.value')}
                    className="h-9 min-w-0 flex-1"
                    value={condition.value}
                    placeholder={field.placeholder}
                    onChange={(e) =>
                      updateCondition(index, { value: e.target.value })
                    }
                  />
                </div>
              ) : field?.choices && (!condition.value || field.choices.includes(condition.value)) ? (
                <Select
                  aria-label={t('pages.waf.value')}
                  className="h-9"
                  value={condition.value}
                  onChange={(e) => updateCondition(index, { value: e.target.value })}
                  options={field.choices.map((c) => ({ value: c, label: c }))}
                />
              ) : (
                <Input
                  aria-label={t('pages.waf.value')}
                  className="h-9"
                  value={condition.value}
                  placeholder={field?.placeholder ?? ''}
                  onChange={(e) => updateCondition(index, { value: e.target.value })}
                />
              )}
              <Button
                size="icon"
                variant="ghost"
                className="mt-0.5 hover:text-fg-danger sm:mt-0"
                aria-label={t('pages.waf.removeCondition')}
                disabled={conditions.length === 1}
                onClick={() =>
                  setConditions((prev) => prev.filter((_, i) => i !== index))
                }
                icon={<Trash weight="duotone" className="h-4 w-4" />}
              />
            </div>
            {index < conditions.length - 1 && (
              <div className="flex items-center gap-2 pl-1">
                <Select
                  aria-label={t('pages.waf.combinator')}
                  className="h-8 w-28 text-xs"
                  value={combinator}
                  onChange={(e) =>
                    setCombinator(e.target.value as ExpressionCombinator)
                  }
                  options={[
                    { value: 'and', label: t('pages.waf.combinatorAnd') },
                    { value: 'or', label: t('pages.waf.combinatorOr') },
                  ]}
                />
                <span className="h-px flex-1 bg-line" />
              </div>
            )}
          </div>
        )
      })}
      <Button
        size="sm"
        variant="secondary"
        className="self-start"
        icon={<Plus weight="bold" className="h-3.5 w-3.5" />}
        onClick={() => setConditions((prev) => [...prev, { field: DEFAULT_FIELD, operator: 'contains', value: '' }])}
      >
        {t('pages.waf.addCondition')}
      </Button>
    </div>
  )
}
