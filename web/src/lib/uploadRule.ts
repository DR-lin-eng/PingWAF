import { REQUEST_FIELDS, type ExpressionCondition, type ExpressionField } from './expression'

export const FILE_EXT = 'http.request.body.file_ext'

/** Upload predicates are unavailable to header-only cache and rate rules. */
export const WAF_FIELDS: ExpressionField[] = [
  ...REQUEST_FIELDS,
  { value: FILE_EXT, labelKey: 'fileExtension', placeholder: 'php' },
]

export function uploadRulePreset(name: string, description: string) {
  const conditions: ExpressionCondition[] = [
    { field: 'http.request.uri.path', operator: 'eq', value: '/upload' },
    { field: FILE_EXT, operator: 'in', value: 'php\nphtml\nphar\njsp\njspx\nasp\naspx\nashx' },
  ]
  return {
    form: { name, description: '', action: 'block', mode: 'monitor', severity: 4 },
    conditions,
    title: name,
    description,
  }
}

export function validFilePredicate(c: ExpressionCondition) {
  const values = c.operator === 'in' ? c.value.split('\n').map(x => x.trim()).filter(Boolean) : [c.value]
  return (c.operator === 'in' || c.operator === 'eq') && values.length > 0 && values.length <= 64 &&
    values.every(value => /^[a-z0-9_-]{1,32}$/i.test(value))
}
