// @vitest-environment jsdom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, expect, it, vi } from 'vitest'
import { LogsPage } from '../LogsPage'
import { RuleDialog } from '@/components/waf/RuleDialog'
import { logsApi } from '@/api/logs'
import { rulesApi } from '@/api/rules'
import { sitesApi } from '@/api/sites'
import type { Rule, SecurityEvent } from '@/api/types'
import { useAuthStore } from '@/stores/authStore'

vi.mock('react-i18next', async (importOriginal) => ({
  ...await importOriginal<typeof import('react-i18next')>(),
  useTranslation: () => ({ t: (key: string) => key }),
}))

vi.mock('@/components/ui/Toast', () => ({
  useToast: () => ({ success: vi.fn(), error: vi.fn() }),
}))

;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const event: SecurityEvent = {
  id: 42,
  site_id: 'site-1',
  agent_id: null,
  request_id: null,
  timestamp: '2026-01-01T00:00:00Z',
  client_ip: '2001:db8::1',
  method: 'POST',
  host: 'example.com',
  path: '/search',
  rule_id: 'PINGWAF-1010',
  rule_name: 'Example rule',
  event_type: 'managed',
  action: 'block',
  score: 70,
  waf_details: 'likely-clean: PINGWAF-1010 [Example rule] rule_action=block sev=4; surface=path',
  country_code: null,
  user_agent: null,
  user_identity: null,
  created_at: '2026-01-01T00:00:00Z',
}

const emptyPage = { items: [], total: 0, page: 1, page_size: 50 }
const root = createRoot(document.body.appendChild(document.createElement('div')))

afterEach(() => {
  act(() => root.render(null))
  useAuthStore.setState({ user: null })
  vi.restoreAllMocks()
})

async function openEvent(overrides: Partial<SecurityEvent> = {}, role = 'admin') {
  useAuthStore.setState({ user: {
    id: 'user-1', email: 'user@example.com', name: null, role,
    auth_source: 'local', break_glass: false,
    must_change_password: false, disabled: false,
    created_at: event.timestamp, updated_at: event.timestamp,
  } })
  vi.spyOn(sitesApi, 'list').mockResolvedValue(emptyPage)
  vi.spyOn(logsApi, 'securityEvents').mockResolvedValue({
    ...emptyPage, items: [{ ...event, ...overrides }], total: 1,
  })
  vi.spyOn(rulesApi, 'listGroups').mockResolvedValue(emptyPage)
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={client}>
        <MemoryRouter><LogsPage /></MemoryRouter>
      </QueryClientProvider>,
    )
  })
  await act(async () => {
    await vi.waitFor(() => expect(document.querySelector('tbody tr')).not.toBeNull())
  })
  await act(async () => document.querySelector<HTMLElement>('tbody tr')?.click())
  return document.querySelector<HTMLButtonElement>('button[aria-label="pages.logs.quickAllow.title"]')
}

it('creates a targeted rule exception only after confirming the preset', async () => {
  const create = vi.spyOn(rulesApi, 'create').mockResolvedValue({ name: 'Allow' } as Rule)
  const quickAllow = await openEvent()
  expect(quickAllow?.disabled).toBe(false)
  expect(document.querySelector(`a[title="${event.rule_id}"]`)?.textContent).toBe(event.rule_name)

  await act(async () => quickAllow?.click())
  const dialog = document.querySelector('[role="dialog"][aria-label="pages.logs.quickAllow.title"]')
  expect(dialog).not.toBeNull()
  const relatedRule = dialog?.querySelector('[aria-label="pages.waf.relatedRule"]')
  expect(relatedRule?.textContent).toContain('Example rule')
  expect(relatedRule?.querySelector('a')?.getAttribute('href')).toBe(
    '/sites/site-1/security/protection?tab=managed&rule=PINGWAF-1010',
  )
  expect(dialog?.textContent).toContain('pages.waf.ruleExceptionEnabled')
  expect(document.querySelectorAll('[role="dialog"]')).toHaveLength(1)
  expect(create).not.toHaveBeenCalled()

  const confirm = Array.from(dialog!.querySelectorAll('button'))
    .find((button) => button.textContent === 'pages.waf.createRuleException')
  expect(confirm).toBeDefined()
  await act(async () => confirm?.click())
  expect(create).toHaveBeenCalledExactlyOnceWith('site-1', expect.objectContaining({
    action: 'log',
    skip_rule_id: 'PINGWAF-1010',
    mode: 'monitor',
    enabled: true,
    severity: 1,
    expression: 'http.host eq "example.com" and http.request.method eq "POST" and http.request.uri.path eq "/search" and ip.src eq "2001:db8::1"',
  }))
})

it('uses the enforcing custom rule when a signature appears first', async () => {
  const create = vi.spyOn(rulesApi, 'create')
  const ruleId = 'd972b42e-1b54-44db-8b23-c73c6d3bf65b'
  const quickAllow = await openEvent({
    event_type: 'waf',
    rule_id: ruleId,
    waf_details: `likely-clean: SSRF-013 [ssrf sev=4] in path ''; ${ruleId} [Example rule] rule_action=block sev=4; surface=path`,
  })
  expect(quickAllow?.disabled).toBe(false)
  await act(async () => quickAllow?.click())
  expect(document.querySelector('[aria-label="pages.logs.quickAllow.title"][role="dialog"]')).not.toBeNull()
  expect(create).not.toHaveBeenCalled()
})

it('disables quick allow for read-only users', async () => {
  expect((await openEvent({}, 'viewer'))?.disabled).toBe(true)
})

it('does not offer a WAF allow rule for a rate-limit block', async () => {
  expect(await openEvent({ event_type: 'rate_limit' })).toBeNull()
})

it('disables quick allow when a scoring verdict has no enforcing rule', async () => {
  expect((await openEvent({ waf_details: 'stage1-critical: SSRF-013' }))?.disabled).toBe(true)
})

it('shows the resolved related rule name when editing a saved exception', async () => {
  const client = new QueryClient()
  const rule: Rule = {
    id: 'exception-1',
    site_id: event.site_id!,
    name: 'Exception',
    skip_rule_id: 'd972b42e-1b54-44db-8b23-c73c6d3bf65b',
    skip_rule_name: 'SSRF 检测',
    group_id: null,
    description: null,
    expression: 'http.request.uri.path eq "/sample"',
    action: 'log',
    mode: 'monitor',
    tags: [],
    priority: 100,
    severity: 1,
    enabled: true,
    created_at: event.timestamp,
    updated_at: event.timestamp,
  }
  await act(async () => {
    root.render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <RuleDialog open onClose={() => {}} siteId={rule.site_id} groups={[]} rule={rule} />
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  const target = document.querySelector('[aria-label="pages.waf.relatedRule"]')
  expect(target?.querySelector('a')?.textContent).toBe('pages.waf.viewRelatedRule')
  expect(target?.textContent).toContain('SSRF 检测')
  expect(target?.querySelector('a')?.getAttribute('href')).toContain(`tab=custom&rule=${rule.skip_rule_id}`)
  const toggle = document.querySelector('[role="switch"]')
  expect(toggle?.parentElement?.textContent).toContain('pages.waf.ruleExceptionEnabled')
  expect(toggle?.hasAttribute('aria-describedby')).toBe(false)
})

it('opens HTTP protection instead of offering a custom rule exception for an error response', async () => {
  const quickAllow = await openEvent({ rule_id: 'error-disclosure', event_type: 'waf' })
  expect(quickAllow).toBeNull()
  expect(document.querySelector('a[title="error-disclosure"]')?.getAttribute('href'))
    .toBe('/sites/site-1/security/protection?tab=http')
})

it('links random path CC events to the site CC panel', async () => {
  const allow = await openEvent({ rule_id: 'random_path_cc', event_type: 'rate_limit' })
  expect(allow).toBeNull()
  expect(document.querySelector('a[title="random_path_cc"]')?.getAttribute('href'))
    .toBe('/sites/site-1/security/protection?tab=cc&random_path=1')
})
