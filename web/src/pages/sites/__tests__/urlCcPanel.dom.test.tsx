// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { challengeApi, defaultChallengeConfig } from '@/api/challenge'
import { UrlCcPanel } from '../UrlCcPanel'
import { newUrlRule } from '../urlCc'

vi.mock('react-i18next', async (load) => ({
  ...await load<typeof import('react-i18next')>(),
  useTranslation: () => ({ t: (key: string) => key }),
}))
vi.mock('@/components/ui/Toast', () => ({ useToast: () => ({ success: vi.fn(), error: vi.fn() }) }))
;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

let container: HTMLDivElement
let root: ReturnType<typeof createRoot>
let client: QueryClient
const rule = { ...newUrlRule(), name: 'Search', path: '/api/search' }
const initial = { ...defaultChallengeConfig(), enabled: true, url_cc_rules: [rule], updated_at: '2026-12-19T12:21:56Z' }

beforeEach(() => {
  container = document.createElement('div')
  document.body.appendChild(container)
  root = createRoot(container)
  client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } })
  vi.spyOn(challengeApi, 'urlStatus').mockResolvedValue([])
  vi.spyOn(challengeApi, 'update').mockResolvedValue(initial)
})
afterEach(() => {
  act(() => root.unmount())
  client.clear()
  container.remove()
  vi.restoreAllMocks()
})

function render(canWrite: boolean, saved = initial) {
  return act(async () => {
    root.render(<MemoryRouter><QueryClientProvider client={client}>
      <UrlCcPanel siteId="demo" saved={saved} canWrite={canWrite} />
    </QueryClientProvider></MemoryRouter>)
  })
}

describe('URL protection panel', () => {
  it('exposes the scope to read-only users without write controls', async () => {
    await render(false)
    expect(container.textContent).toContain('/api/search')
    expect(container.querySelector('[role=switch]')).toBeNull()
    expect(container.querySelector('button[aria-label^="common.edit"]')).toBeNull()
    expect(container.textContent).not.toContain('urlCc.add')
  })
  it('only updates the URL rules and guards writes with the loaded revision', async () => {
    await render(true)
    const toggle = container.querySelector<HTMLButtonElement>('[role=switch]')!
    await act(async () => { toggle.click() })
    expect(challengeApi.update).toHaveBeenCalledWith('demo', {
      url_cc_rules: [{ ...rule, enabled: false }], url_cc_if_updated_at: initial.updated_at,
    })
  })
  it('prevents a stale editor from overwriting an updated rule', async () => {
    await render(true)
    act(() => container.querySelector<HTMLButtonElement>('button[aria-label^="common.edit"]')!.click())
    expect(document.querySelector('[role=dialog]')).not.toBeNull()
    await render(true, { ...initial, updated_at: '2026-12-19T12:25:00Z' })
    expect(document.querySelector('[role=alert]')?.textContent).toBe('urlCc.changed')
    const save = [...document.querySelectorAll<HTMLButtonElement>('[role=dialog] button')].find(b => b.textContent === 'common.save')
    expect(save?.disabled).toBe(true)
    expect(challengeApi.update).not.toHaveBeenCalled()
  })
})
