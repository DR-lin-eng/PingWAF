// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { WafSettings } from '@/api/types'
import { defaultWafSettings } from '@/api/wafSettings'
import { LlmGatewayCard } from '../LlmGatewayCard'

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }))
;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const settings: WafSettings = {
  ...defaultWafSettings(),
  updated_at: '2026-12-20T12:00:00Z',
  llm_gateway_enabled: false,
  llm_gateway_nodes: { enabled: 0, reporting: 2, supported: 1 },
}
const save = vi.fn()
let element: HTMLDivElement
let root: ReturnType<typeof createRoot>
function render(data = settings, canWrite = true, pending = false) {
  act(() => root.render(
    <LlmGatewayCard settings={data} canWrite={canWrite} pending={pending} onSave={save} />,
  ))
  return element.querySelector<HTMLButtonElement>('[role=switch]')!
}

beforeEach(() => {
  element = document.createElement('div')
  root = createRoot(element)
  save.mockReset()
})
afterEach(() => act(() => root.unmount()))

describe('LLM gateway mode', () => {
  it('sends only this switch and the displayed revision, in either direction', () => {
    for (const enabled of [false, true]) {
      const button = render({ ...settings, llm_gateway_enabled: enabled })
      expect(button.getAttribute('aria-checked')).toBe(String(enabled))
      expect(button.getAttribute('aria-label')).toBe('llmGateway.title')
      act(() => button.click())
      expect(save).toHaveBeenLastCalledWith({
        llm_gateway_enabled: !enabled,
        llm_gateway_if_updated_at: settings.updated_at,
      })
    }
    expect(element.textContent).toContain('/v1/responses')
    expect(element.textContent).toContain('llmGateway.upgrade')
    expect(element.textContent).toContain('llmGateway.syncing')
  })

  it('distinguishes old servers, read-only access, pending saves and missing reports', () => {
    expect(render(defaultWafSettings()).disabled).toBe(true)
    expect(element.textContent).toContain('llmGateway.upgradeServer')
    expect(render(settings, false).disabled).toBe(true)
    expect(render(settings, true, true).disabled).toBe(true)
    expect(render({ ...settings, llm_gateway_nodes: undefined }).disabled).toBe(false)
    expect(element.textContent).toContain('llmGateway.noReports')
    expect(save).not.toHaveBeenCalled()
  })
})
