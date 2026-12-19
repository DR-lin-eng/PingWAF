// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { GroupDialog } from '../IpGroupsPage'
import { ipGroupKeys, ipGroupsApi } from '@/api/ipGroups'
import type { IpGroupResponse } from '@/api/types'

vi.mock('react-i18next', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-i18next')>()
  return {
    ...actual,
    useTranslation: () => ({ t: (key: string) => key }),
  }
})

vi.mock('@/components/ui/Toast', () => ({
  useToast: () => ({ success: vi.fn(), error: vi.fn() }),
}))

// React 19 requires this flag for `act` outside the test renderer.
;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

function group(overrides: Partial<IpGroupResponse> = {}): IpGroupResponse {
  return {
    id: 'group-1',
    group_key: 'group-1',
    name: 'Large subscription group',
    description: null,
    ip_ranges: ['10.0.0.0/8'],
    action: 'block',
    apply_access: true,
    is_global: true,
    subscription_kind: 'url',
    subscription_enabled: true,
    source_url: 'https://example.com/list.txt',
    sync_interval_minutes: 1440,
    last_synced_at: null,
    last_sync_error: null,
    enabled: true,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    site_count: 1,
    ...overrides,
  }
}

let container: HTMLDivElement
let root: ReturnType<typeof createRoot>

beforeEach(() => {
  container = document.createElement('div')
  document.body.appendChild(container)
  root = createRoot(container)
})

afterEach(() => {
  act(() => root.unmount())
  container.remove()
  document.body.innerHTML = ''
})

describe('IP group edit dialog', () => {
  it('toggles a large group to site scope without a render loop', async () => {
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false, staleTime: Infinity } },
    })
    client.setQueryData(ipGroupKeys.sites('group-1'), [
      { id: 'site-1', domain: 'a.example.com' },
    ])
    // The 108k-range group from the issue: large enough that the old 10k
    // save cap rejected it, and the dialog renders it in one textarea.
    const ranges = Array.from(
      { length: 12_000 },
      (_, i) => `10.${Math.floor(i / 65536)}.${Math.floor(i / 256) % 256}.${i % 256}/32`,
    )
    await act(async () => {
      root.render(
        <QueryClientProvider client={client}>
          <GroupDialog
            initial={group({ ip_ranges: ranges })}
            sites={[]}
            onClose={() => {}}
            onSaved={() => {}}
          />
        </QueryClientProvider>,
      )
    })

    const checkboxes = document.querySelectorAll<HTMLInputElement>(
      'input[type="checkbox"]',
    )
    expect(checkboxes.length).toBeGreaterThan(0)
    // "Apply globally (all sites)" — unchecking it enables the associated
    // sites query, which used to call setState from `select` during render.
    await act(async () => {
      checkboxes[0].click()
    })

    const nameInput = document.querySelector<HTMLInputElement>(
      'input[value="Large subscription group"]',
    )
    expect(nameInput).not.toBeNull()
  })

  it('opens a site-scoped group with cached site links without looping', async () => {
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false, staleTime: Infinity } },
    })
    client.setQueryData(ipGroupKeys.sites('group-1'), [
      { id: 'site-1', domain: 'a.example.com' },
    ])
    await act(async () => {
      root.render(
        <QueryClientProvider client={client}>
          <GroupDialog
            initial={group({ is_global: false })}
            sites={[]}
            onClose={() => {}}
            onSaved={() => {}}
          />
        </QueryClientProvider>,
      )
    })
    const nameInput = document.querySelector<HTMLInputElement>(
      'input[value="Large subscription group"]',
    )
    expect(nameInput).not.toBeNull()
  })

  it('does not resend unchanged ranges when only metadata changes', async () => {
    const update = vi
      .spyOn(ipGroupsApi, 'update')
      .mockResolvedValue(group() as never)
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false, staleTime: Infinity } },
    })
    const ranges = Array.from(
      { length: 12_000 },
      (_, i) => `10.${Math.floor(i / 65536)}.${Math.floor(i / 256) % 256}.${i % 256}/32`,
    )
    await act(async () => {
      root.render(
        <QueryClientProvider client={client}>
          <GroupDialog
            initial={group({ ip_ranges: ranges })}
            sites={[]}
            onClose={() => {}}
            onSaved={() => {}}
          />
        </QueryClientProvider>,
      )
    })
    // Let the deferred validation settle so Save is enabled.
    await act(async () => {})

    const save = Array.from(document.querySelectorAll('button')).find(
      (button) => button.textContent === 'common.save',
    )
    expect(save).toBeTruthy()
    await act(async () => {
      save!.click()
    })

    expect(update).toHaveBeenCalledTimes(1)
    const payload = update.mock.calls[0][1] as Record<string, unknown>
    // The group's ranges are owned by the subscription sync; resending 12k
    // unchanged lines is what hit the API's manual-payload cap.
    expect('ip_ranges' in payload).toBe(false)
    expect(payload.name).toBe('Large subscription group')
    update.mockRestore()
  })

  it('sends the ranges when they were actually edited', async () => {
    const update = vi
      .spyOn(ipGroupsApi, 'update')
      .mockResolvedValue(group() as never)
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false, staleTime: Infinity } },
    })
    await act(async () => {
      root.render(
        <QueryClientProvider client={client}>
          <GroupDialog
            initial={group({ ip_ranges: ['10.0.0.0/8'] })}
            sites={[]}
            onClose={() => {}}
            onSaved={() => {}}
          />
        </QueryClientProvider>,
      )
    })

    const textarea = document.querySelector('textarea')
    expect(textarea).not.toBeNull()
    const setValue = Object.getOwnPropertyDescriptor(
      HTMLTextAreaElement.prototype,
      'value',
    )!.set!
    await act(async () => {
      setValue.call(textarea, '192.0.2.0/24\n198.51.100.7')
      textarea!.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () => {})

    const save = Array.from(document.querySelectorAll('button')).find(
      (button) => button.textContent === 'common.save',
    )
    expect(save).toBeTruthy()
    await act(async () => {
      save!.click()
    })

    expect(update).toHaveBeenCalledTimes(1)
    expect(update.mock.calls[0][1].ip_ranges).toEqual([
      '192.0.2.0/24',
      '198.51.100.7',
    ])
    update.mockRestore()
  })
})
