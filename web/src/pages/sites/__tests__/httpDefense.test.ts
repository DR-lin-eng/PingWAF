import { describe, expect, it } from 'vitest'
import { defaultWafSettings } from '@/api/wafSettings'
import { emptyHeader, issue, makeDraft, serialize, withName } from '../http-defense/draft'

describe('HTTP filter policy editor', () => {
  it('keeps all new controls off on upgrade and retains the original auto-ban policy', () => {
    const settings = defaultWafSettings()
    settings.auto_ban = { enabled: true, threshold: 1, window_secs: 60, duration_secs: 600 }
    const d = makeDraft(settings)
    expect(serialize(d)).toEqual({})
    expect(d.auto).toEqual(settings.auto_ban)
    expect(d.directory.ignore_static).toBe(true)
    expect(d.challenge.unanswered_threshold).toBe(0)
  })

  it('validates case-insensitive lists and rejects an empty allow list', () => {
    const d = makeDraft(defaultWafSettings())
    d.requests = { mode: 'monitor', method_policy: 'allow', methods: 'get， options, HEAD', content_types: 'application/JSON' }
    expect(serialize(d).requests).toEqual({
      mode: 'monitor', method_policy: 'allow', methods: ['GET', 'OPTIONS', 'HEAD'], content_types: ['application/json'],
    })
    for (const methods of ['', 'GET get', 'bad/name', '*']) {
      d.requests.methods = methods
      expect(issue(serialize(d), d.auto)).toBe('badMethods')
    }
    d.requests.methods = 'GET'
    d.requests.content_types = 'text/*'
    expect(issue(serialize(d), d.auto)).toBe('badTypes')
  })

  it('drops comparison values for credential headers and checks numeric bounds', () => {
    expect(withName({ ...emptyHeader(), operator: 'equals', value: 'demo' }, 'Authorization')).toEqual({
      name: 'Authorization', operator: 'present', value: '',
    })
    const d = makeDraft(defaultWafSettings())
    d.challenge = { ...d.challenge, mode: 'block', unanswered_threshold: 1 }
    expect(issue(serialize(d), d.auto)).toBe('badUnanswered')
    d.challenge.unanswered_threshold = 0
    d.directory = { ...d.directory, mode: 'monitor', distinct_paths: 31 }
    expect(issue(serialize(d), d.auto)).toBe('badDistinct')
    d.directory.distinct_paths = 10
    d.directory.exclude_prefixes = '/media\n/a/../admin'
    expect(issue(serialize(d), d.auto)).toBe('badPaths')
    d.directory.exclude_prefixes = '/media\n/avatars'
    expect(issue(serialize(d), d.auto)).toBeNull()
    expect(serialize(d).directory?.exclude_prefixes).toEqual(['/media', '/avatars'])
  })
})
