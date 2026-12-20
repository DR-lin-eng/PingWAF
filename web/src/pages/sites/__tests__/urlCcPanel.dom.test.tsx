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

describe('URL CC admission editor', () => {
  const edit = () => act(() => container.querySelector<HTMLButtonElement>('button[aria-label^="common.edit"]')!.click())
  const control = (label: string) => [...document.querySelectorAll<HTMLLabelElement>('[role=dialog] label')]
    .find(el => el.textContent?.includes(label))!.control as HTMLButtonElement
  it('persists a burst, a queue and a client error limit with the selected status codes', async () => {
    await render(true)
    edit()
    for (const option of ['urlCc.burst', 'urlCc.errorLimit', 'urlCc.basicErrors', 'urlCc.room']) {
      act(() => control(option).click())
    }
    expect(control('urlCc.basicErrors').getAttribute('aria-checked')).toBe('true')
    act(() => [...document.querySelectorAll<HTMLButtonElement>('[role=dialog] [role=checkbox]')].find(el => el.textContent === '401')!.click())
    expect(control('urlCc.basicErrors').getAttribute('aria-checked')).toBe('false')
    expect(control('urlCc.basicErrors').disabled).toBe(true)
    const save = [...document.querySelectorAll<HTMLButtonElement>('[role=dialog] button')].find(el => el.textContent === 'common.save')!
    await act(async () => { save.click() })
    expect(challengeApi.update).toHaveBeenCalledWith('demo', {
      url_cc_if_updated_at: initial.updated_at,
      url_cc_rules: [{
        ...rule,
        ip_burst: { requests: 20, window_secs: 5, cooldown_secs: 10 },
        error_limit: { status_codes: [403], threshold: 10, window_secs: 60, cooldown_secs: 120, include_basic_auth: false },
        waiting_room: { active_ips: 100, idle_secs: 60, queue_size: 200 },
      }],
    })
  })
  it('does not enable automatic navigation retries for writes', async () => {
    await render(true, { ...initial, url_cc_rules: [{ ...rule, method: 'POST' }] })
    edit()
    expect(control('urlCc.room').disabled).toBe(true)
    expect(control('urlCc.burst').disabled).toBe(false)
  })
  it('warns about an incompatible edge even when it can report no enabled base rule', async () => {
    const policy = { ...rule, ip_rpm: 0, ip_burst: { requests: 5, window_secs: 1, cooldown_secs: 30 } }
    client.setQueryData(['sites', 'demo', 'challenge', 'urls', initial.updated_at], [
      { agent_id: 'old-edge', reported_at: initial.updated_at, admission_supported: false, items: [] },
    ])
    await render(false, { ...initial, url_cc_rules: [policy] })
    expect(container.textContent).toContain('urlCc.unsupported')
    expect(container.textContent).toContain('urlCc.burstSummary')
  })
})
