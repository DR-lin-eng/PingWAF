// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defaultWafSettings, wafSettingsApi, wafSettingsKeys } from '@/api/wafSettings'
import { challengeApi, challengeKeys } from '@/api/challenge'
import type { RandomPathReport, RandomPathStatus } from '@/api/randomPath'
import type { WafSettings } from '@/api/types'
import { RandomPathPanel } from '../random-path/RandomPathPanel'

vi.mock('react-i18next', async (load) => ({
  ...await load<typeof import('react-i18next')>(),
  useTranslation: () => ({ t: (key: string) => key }),
}))
vi.mock('@/components/ui/Toast', () => ({ useToast: () => ({ success: vi.fn(), error: vi.fn() }) }))
;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const settings: WafSettings = {
  ...defaultWafSettings(), updated_at: '2026-12-20T00:00:00Z',
  random_path_revision: 8,
  random_path_cc: {
    mode: 'monitor', min_rps: 30, new_percent: 70, min_sources: 12, max_rps: 30,
    max_inflight: 16, latency_ms: 800, challenge_browsers: true, normal_paths: ['/user/{uuid}'],
  },
}

let root: ReturnType<typeof createRoot>
let el: HTMLDivElement
let client: QueryClient
const key = wafSettingsKeys.settings('site')
const report: RandomPathReport = {
  agent_id: 'test-node', reported_at: settings.updated_at, supported: true,
  signals: ['distributed'], last_signals: [],
  sample: { revision: 8, observe: true, level: 2, new_rps: 717, last_pressure_at: 0 } as RandomPathStatus,
}
beforeEach(() => {
  client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } })
  el = document.createElement('div')
  document.body.appendChild(el)
  root = createRoot(el)
  client.setQueryData(key, settings)
  vi.spyOn(wafSettingsApi, 'get').mockResolvedValue(settings)
  vi.spyOn(wafSettingsApi, 'update').mockResolvedValue(settings)
  vi.spyOn(challengeApi, 'randomPathStatus').mockResolvedValue([report])
})
afterEach(() => {
  act(() => root.unmount())
  el.remove()
  client.clear()
  vi.restoreAllMocks()
})
async function render(canWrite: boolean, enabled = true) {
  await act(async () => {
    root.render(<MemoryRouter><QueryClientProvider client={client}>
      <RandomPathPanel siteId="site" canWrite={canWrite} ccEnabled={enabled} />
    </QueryClientProvider></MemoryRouter>)
  })
  act(() => el.querySelector<HTMLButtonElement>('button[aria-expanded]')!.click())
}
const saveButton = () => Array.from(el.querySelectorAll('button')).find(b => b.textContent === 'randomPath.save')!
function setMode() {
  const mode = el.querySelector('select')!
  act(() => {
    mode.value = 'block'
    mode.dispatchEvent(new Event('change', { bubbles: true }))
  })
}

describe('random path status and editor', () => {
  it('does not label an old report as current and prevents a read-only write', async () => {
    client.setQueryData([...challengeKeys.all('site'), 'random-path', 8, true], [
      report, { ...report, agent_id: 'old', supported: false, sample: null },
      { ...report, agent_id: 'behind', sample: { ...report.sample, revision: 7, new_rps: 818 } },
    ])
    await render(false)
    expect(el.textContent).toContain('717')
    expect(el.textContent).not.toContain('818')
    expect(el.textContent).toContain('randomPath.pending')
    expect(el.textContent).toContain('randomPath.unsupported')
    expect(el.textContent).toContain('randomPath.simulated')
    expect(saveButton()).toBeUndefined()
    expect(el.querySelector('select')!.disabled).toBe(true)
    expect(el.querySelector('a')!.getAttribute('href')).toContain('random_path_cc')
  })
  it('saves the independent policy under its revision without turning on the CC master', async () => {
    await render(true, false)
    expect(el.textContent).toContain('randomPath.master')
    expect(saveButton().disabled).toBe(true)
    setMode()
    await act(async () => saveButton().click())
    expect(wafSettingsApi.update).toHaveBeenCalledWith('site', {
      random_path_cc: { ...settings.random_path_cc, mode: 'block' },
      random_path_if_updated_at: settings.updated_at,
    })
  })
  it('retains unsaved changes and disables stale writes when another admin updates the site', async () => {
    await render(true)
    setMode()
    await act(async () => {
      client.setQueryData(key, { ...settings, updated_at: '2026-12-20T01:00:00Z' })
      await new Promise(resolve => setTimeout(resolve, 10))
    })
    expect(el.querySelector('select')!.value).toBe('block')
    expect(saveButton().disabled).toBe(true)
    expect(el.textContent).toContain('randomPath.stale')
  })
})
