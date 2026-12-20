import { describe, expect, it } from 'vitest'
import { buildExpression, parseExpression, REQUEST_FIELDS } from '../expression'
import { FILE_EXT, uploadRulePreset, validFilePredicate, WAF_FIELDS } from '../uploadRule'

describe('multipart extension rules', () => {
  it('scopes the opt-in template to one endpoint and starts in monitor mode', () => {
    const { form, conditions } = uploadRulePreset('Uploads', 'Choose an endpoint')
    expect(form).toMatchObject({ action: 'block', mode: 'monitor' })
    const expression = buildExpression(conditions, 'and')
    expect(expression).toContain('http.request.uri.path eq "/upload" and http.request.body.file_ext in { "php"')
    expect(parseExpression(expression)?.conditions).toEqual(conditions)
    expect(REQUEST_FIELDS.some(f => f.value === FILE_EXT)).toBe(false)
    expect(WAF_FIELDS.some(f => f.value === FILE_EXT)).toBe(true)
  })

  it('rejects ambiguous sets, operators and extensions', () => {
    const set = uploadRulePreset('', '').conditions[1]
    expect(validFilePredicate(set)).toBe(true)
    expect(validFilePredicate({ ...set, operator: 'eq', value: 'JsP' })).toBe(true)
    expect(validFilePredicate({ ...set, operator: 'ne', value: 'jpg' })).toBe(false)
    for (const value of ['', '.php', 'txt pdf', 'x'.repeat(33), 'js\n'.repeat(65)]) {
      expect(validFilePredicate({ ...set, value })).toBe(false)
    }
  })
})
