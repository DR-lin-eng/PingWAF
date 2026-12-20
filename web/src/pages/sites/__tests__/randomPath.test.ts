import { describe, expect, it } from 'vitest'
import type { RandomPathConfig } from '@/api/randomPath'
import { limits, parsePaths, validTemplate, validate } from '../random-path/policy'

const initial: RandomPathConfig = {
  mode: 'monitor', min_rps: 30, new_percent: 70, min_sources: 12, max_rps: 30,
  max_inflight: 16, latency_ms: 800, challenge_browsers: true, normal_paths: [],
}

describe('random path policy', () => {
  it('recognizes explicit templates without granting arbitrary wildcard routes', () => {
    expect(parsePaths(' /home\n\n/article/{id} \r\n')).toEqual(['/home', '/article/{id}'])
    for (const item of ['/', '/article/{id}', '/assets/app.{hash}.js', '/user/{uuid}/photo', '/feed/*']) {
      expect(validTemplate(item)).toBe(true)
    }
    for (const item of ['', '/*', '/foo*', '/article/{any}', '/a//b', '/a/..', '/public/{id}/*',
      '/a/%2e', '/a/./b', '/assets/{hash}*.js', '/x/','/a?b', '/a#b', '/a\\b', '/a b', '/' + '站'.repeat(86)]) {
      expect(validTemplate(item), item).toBe(false)
    }
  })
  it('keeps the same numeric and list limits as edge validation', () => {
    for (const [key, min, max] of limits) {
      for (const value of [min, max]) expect(validate({ ...initial, [key]: value })).toBeNull()
      for (const value of [min - 1, max + 1, min + 0.5, NaN]) {
        expect(validate({ ...initial, [key]: value })?.key).toBe(key)
      }
    }
    expect(validate({ ...initial, normal_paths: ['/a', '/a'] })?.key).toBe('normal_paths')
    expect(validate({ ...initial, normal_paths: Array.from({ length: 33 }, (_, i) => '/' + i) })?.key).toBe('normal_paths')
  })
})
