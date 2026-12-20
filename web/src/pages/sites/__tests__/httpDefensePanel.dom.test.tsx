// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Routes, Route } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defaultWafSettings } from '@/api/wafSettings'
import { HttpDefensePanel } from '../http-defense/HttpDefensePanel'

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }))
;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const saved = {
  ...defaultWafSettings(), http_defense: {}, http_defense_nodes: { reporting: 2, supported: 1 },
  updated_at: '2026-12-20T10:58:00Z',
}
let element: HTMLDivElement
let root: ReturnType<typeof createRoot>
const save = vi.fn()
const render = (canWrite = true, settings = saved) => act(() => {
  root.render(<MemoryRouter initialEntries={['/test-id']}>
    <Routes><Route path="/:siteId" element={<HttpDefensePanel settings={settings} canWrite={canWrite}
      pending={false} onSave={save} />} /></Routes>
  </MemoryRouter>)
})
function select(name: string, value: string) {
  const control = element.querySelector<HTMLSelectElement>('select[aria-label="httpDefense.' + name + '"]')!
  act(() => {
    control.value = value
    control.dispatchEvent(new Event('change', { bubbles: true }))
  })
}
const submit = () => element.querySelector<HTMLButtonElement>('button[type=submit]')!

beforeEach(() => {
  element = document.createElement('div')
  document.body.appendChild(element)
  root = createRoot(element)
  save.mockReset()
})
afterEach(() => {
  act(() => root.unmount())
  element.remove()
})

describe('HTTP protection', () => {
  it('shows coverage and a read-only policy without any save button', () => {
    render(false)
    expect(element.textContent).toContain('httpDefense.upgrade')
    expect(element.querySelector('fieldset')?.disabled).toBe(true)
    expect(submit()).toBeNull()
    expect(element.querySelector('a')?.getAttribute('href')).toBe('/sites/test-id/security/access?tab=ip')
  })

  it('saves only the chosen modules with the original revision, not an implicit auto-ban update', () => {
    render()
    expect(submit().disabled).toBe(true)
    select('directory', 'monitor')
    select('errors', 'block')
    act(() => submit().click())
    expect(save).toHaveBeenCalledWith({
      http_defense_if_updated_at: saved.updated_at,
      http_defense: {
        directory: { mode: 'monitor', threshold: 30, window_secs: 60, duration_secs: 300,
          distinct_paths: 15, ignore_static: true, exclude_prefixes: [] },
        errors: { mode: 'block', include_success: false },
      },
    }, expect.any(Function))
  })

  it('rejects empty header rules and prevents a stale edit from overwriting another operator', () => {
    render()
    select('headers', 'block')
    expect(element.querySelector('[role=alert]')?.textContent).toBe('httpDefense.badHeaders')
    expect(submit().disabled).toBe(true)
    select('headers', 'off')
    select('challenge', 'monitor')
    expect(submit().disabled).toBe(false)
    render(true, { ...saved, updated_at: '2026-12-20T12:00:00Z' })
    expect(element.querySelector('[role=alert]')?.textContent).toBe('httpDefense.changed')
    expect(submit().disabled).toBe(true)
    expect(save).not.toHaveBeenCalled()
  })
})
