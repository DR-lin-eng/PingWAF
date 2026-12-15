import { useMemo, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Desktop,
  MagnifyingGlass,
  Trash,
  ArrowClockwise,
  Lightning,
  Plugs,
  Cpu,
  HardDrives,
  Copy,
  Plus,
  PencilSimple,
  Warning,
  Globe,
  DownloadSimple,
  X,
} from '@phosphor-icons/react'
import { PageHeader } from '@/components/PageHeader'
import { Card, CardBody } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Input'
import { Select } from '@/components/ui/Select'
import { Switch } from '@/components/ui/Switch'
import { Badge } from '@/components/ui/Badge'
import { Dialog } from '@/components/ui/Dialog'
import { Table, type Column } from '@/components/ui/Table'
import { Tabs } from '@/components/ui/Tabs'
import { ConfirmDialog } from '@/components/ui/ConfirmDialog'
import { EmptyState } from '@/components/ui/EmptyState'
import { AgentProbePanel } from '@/components/agents/AgentProbePanel'
import { TlsBadge } from '@/components/ssl/TlsBadge'
import { TunnelsTab } from '@/pages/tunnels/TunnelsTab'
import { SkeletonRows } from '@/components/ui/Skeleton'
import { useToast } from '@/components/ui/Toast'
import { ErrorState } from '@/components/ErrorState'
import { errorMessage } from '@/api/errors'
import { AGENT_STATUSES, agentKeys, agentsApi, countByStatus } from '@/api/agents'
import { systemApi } from '@/api/system'
import { sslApi, sslKeys } from '@/api/ssl'
import { analyticsApi } from '@/api/analytics'
import { useCanWrite, useDebouncedValue, useNow, useSitesList } from '@/hooks'
import { cn } from '@/lib/utils'
import { peerAddressHint } from '@/lib/agentAddress'
import { formatDateTime, formatLatency, formatNumber, formatRelative, formatSize } from '@/lib/format'
import type { Agent, AgentCommand, AgentEnrollRequest, AgentEnrollResponse, AgentStatus } from '@/api/types'

const STATUS_TONE: Record<AgentStatus, 'success' | 'warning' | 'neutral'> = {
  online: 'success',
  degraded: 'warning',
  offline: 'neutral',
}

const STATUS_DOT: Record<AgentStatus, string> = {
  online: 'bg-success',
  degraded: 'bg-warning',
  offline: 'bg-fg-subtle/50',
}

/** 30s — matches the heartbeat cadence the agents report on. */
const REFRESH_MS = 30_000

const COMMANDS: AgentCommand[] = ['flush_logs', 'reload', 'restart', 'purge_cache']

/** List-title label: the operator-assigned name, else the real hostname. */
const displayName = (agent: Agent): string => agent.display_name ?? agent.hostname

export function AgentsPage() {
  const { t } = useTranslation()
  const toast = useToast()
  const queryClient = useQueryClient()
  const canWrite = useCanWrite()
  const now = useNow(15_000)

  const [search, setSearch] = useState('')
  const debouncedSearch = useDebouncedValue(search.trim(), 350)
  const [statusFilter, setStatusFilter] = useState('')
  const [siteFilter, setSiteFilter] = useState('')
  const [tagFilter, setTagFilter] = useState('')
  const [detail, setDetail] = useState<Agent | null>(null)
  const [pendingDelete, setPendingDelete] = useState<Agent | null>(null)
  const [renameAgent, setRenameAgent] = useState<Agent | null>(null)
  const [ingressAgent, setIngressAgent] = useState<Agent | null>(null)
  const [ingressValue, setIngressValue] = useState('')
  const [renameValue, setRenameValue] = useState('')
  const [sitesAgent, setSitesAgent] = useState<Agent | null>(null)
  const [siteScope, setSiteScope] = useState<'all' | 'selected'>('all')
  const [selectedSiteIds, setSelectedSiteIds] = useState<string[]>([])
  const [pendingCommand, setPendingCommand] = useState<{ agent: Agent; command: AgentCommand } | null>(null)
  // The edge-agent page hosts both halves of the edge inventory: the agents
  // themselves and the tunnel connectors that dial into them.
  const [tab, setTab] = useState<'agents' | 'tunnels'>('agents')
  const [enrollOpen, setEnrollOpen] = useState(false)
  const [createTunnelOpen, setCreateTunnelOpen] = useState(false)
  const [enrollName, setEnrollName] = useState('')
  const [enrollServerUrl, setEnrollServerUrl] = useState('')
  const [enrollResult, setEnrollResult] = useState<AgentEnrollResponse | null>(null)

  const { data: sites } = useSitesList()

  const agentsQuery = useQuery({
    queryKey: agentKeys.list({
      search: debouncedSearch || undefined,
      status: statusFilter || undefined,
      site_id: siteFilter || undefined,
    }),
    queryFn: () =>
      agentsApi.list({
        search: debouncedSearch || undefined,
        status: statusFilter || undefined,
        site_id: siteFilter || undefined,
      }),
    refetchInterval: REFRESH_MS,
  })

  const agents = useMemo(() => {
    const items = agentsQuery.data?.items ?? []
    return tagFilter
      ? items.filter((agent) => agent.tags.includes(tagFilter))
      : items
  }, [agentsQuery.data, tagFilter])

  /** Tag options come from the unfiltered page so filtering never hides one. */
  const tagOptions = useMemo(() => {
    const values = new Set<string>()
    for (const agent of agentsQuery.data?.items ?? []) {
      for (const tag of agent.tags) values.add(tag)
    }
    return [
      { value: '', label: t('pages.agents.anyTag') },
      ...[...values].sort().map((tag) => ({ value: tag, label: tag })),
    ]
  }, [agentsQuery.data, t])
  const total = agentsQuery.data?.total ?? 0
  const counts = useMemo(() => countByStatus(agents), [agents])

  const statusQuery = useQuery({
    queryKey: ['system-status'],
    queryFn: () => systemApi.status(),
    staleTime: 60_000,
  })

  // Traffic served by the fleet, for the summary strip.
  const summaryQuery = useQuery({
    queryKey: ['agents', 'summary-traffic'],
    queryFn: () => analyticsApi.summary(),
    staleTime: 60_000,
    refetchInterval: REFRESH_MS,
  })

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: agentKeys.all })
  }

  const enroll = useMutation({
    mutationFn: (data: AgentEnrollRequest) => agentsApi.enroll(data),
    onSuccess: (data) => setEnrollResult(data),
  })

  const submitEnroll = () => {
    enroll.mutate({
      name: enrollName.trim() || undefined,
      // Omitted, the server derives the endpoint from the dashboard host; a
      // value here is validated server-side before it reaches the command.
      server_url: enrollServerUrl.trim() || undefined,
    })
  }

  /** Best guess for the gRPC endpoint, editable before the command is built. */
  const defaultServerUrl = () => {
    const raw = typeof window === 'undefined' ? '' : window.location.hostname
    // An IPv6 literal has to stay bracketed in the URL the server validates.
    const host = raw.includes(':') && !raw.startsWith('[') ? `[${raw}]` : raw
    return `https://${host || 'localhost'}:9090`
  }

  const openEnroll = () => {
    enroll.reset()
    setEnrollName('')
    setEnrollServerUrl(defaultServerUrl())
    setEnrollResult(null)
    setEnrollOpen(true)
  }

  const closeEnroll = () => {
    setEnrollOpen(false)
    enroll.reset()
    setEnrollResult(null)
  }

  const finishEnroll = () => {
    closeEnroll()
    invalidate()
  }

  const copyText = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value)
      toast.success(t('pages.agents.copied'))
    } catch {
      toast.error(t('pages.agents.copyFailed'))
    }
  }

  /** Saves the control-plane trust anchor the command pins. */
  const downloadPem = (filename: string, pem: string) => {
    const blob = new Blob([pem], { type: 'application/x-pem-file' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = filename
    link.click()
    URL.revokeObjectURL(url)
  }

  const openRename = (agent: Agent) => {
    setRenameAgent(agent)
    setRenameValue(agent.display_name ?? '')
  }

  const openSites = (agent: Agent) => {
    setSitesAgent(agent)
    setSiteScope(agent.site_scope === 'selected' ? 'selected' : 'all')
    setSelectedSiteIds(agent.site_ids ?? [])
  }

  const saveSites = useMutation({
    mutationFn: () => {
      if (!sitesAgent) throw new Error('no agent selected')
      return agentsApi.updateSites(sitesAgent.id, {
        scope: siteScope,
        site_ids: siteScope === 'selected' ? selectedSiteIds : [],
      })
    },
    onSuccess: (agent) => {
      toast.success(t('pages.agents.sitesSaved'), displayName(agent))
      setSitesAgent(null)
      setDetail((prev) => (prev?.id === agent.id ? agent : prev))
      invalidate()
    },
    onError: (error) => {
      toast.error(t('pages.agents.sitesFailed'), errorMessage(error))
    },
  })

  const toggleSite = (siteId: string) => {
    setSelectedSiteIds((prev) =>
      prev.includes(siteId) ? prev.filter((id) => id !== siteId) : [...prev, siteId],
    )
  }

  const rename = useMutation({
    mutationFn: ({ id, value }: { id: string; value: string }) =>
      agentsApi.update(id, { display_name: value || null }),
    onSuccess: (_data, { value }) => {
      // Empty input means "clear" — restore the hostname.
      toast.success(t(value ? 'pages.agents.displayNameSaved' : 'pages.agents.displayNameCleared'))
      setRenameAgent(null)
      invalidate()
    },
    onError: (error) => {
      toast.error(t('pages.agents.displayNameFailed'), errorMessage(error))
    },
  })

  const saveIngress = useMutation({
    mutationFn: ({ id, value }: { id: string; value: string }) =>
      agentsApi.update(id, { tunnel_ingress_addr: value }),
    onSuccess: (agent) => {
      toast.success(t('pages.agents.tunnelIngressSaved'), displayName(agent))
      setIngressAgent(null)
      setDetail((prev) => (prev?.id === agent.id ? agent : prev))
      invalidate()
    },
    onError: (error) => {
      toast.error(t('pages.agents.tunnelIngressFailed'), errorMessage(error))
    },
  })

  const setAcmeIssuer = useMutation({
    mutationFn: ({ id, value }: { id: string; value: boolean }) =>
      agentsApi.update(id, { acme_issuer: value }),
    onSuccess: (agent) => {
      toast.success(t('pages.agents.acmeIssuerSaved'), displayName(agent))
      setDetail((prev) => (prev?.id === agent.id ? agent : prev))
      invalidate()
    },
    onError: (error) => {
      toast.error(t('pages.agents.acmeIssuerFailed'), errorMessage(error))
    },
  })

  /** Pending switch confirmation for the ACME issuer role. */
  const [pendingIssuer, setPendingIssuer] = useState<boolean | null>(null)
  /**
   * Unsaved tag edit. Keyed by agent id so a detail refresh (a mutation
   * returning the updated row) does not silently reset what is being typed.
   */
  const [tagDraft, setTagDraft] = useState<{ id: string; tags: string[] } | null>(
    null,
  )
  const [tagInput, setTagInput] = useState('')

  const draftTags = useMemo(() => {
    if (!detail) return []
    return tagDraft && tagDraft.id === detail.id ? tagDraft.tags : detail.tags
  }, [detail, tagDraft])

  const saveTags = useMutation({
    mutationFn: ({ id, tags }: { id: string; tags: string[] }) =>
      agentsApi.update(id, { tags }),
    onSuccess: (agent) => {
      toast.success(t('pages.agents.tagsSaved'), displayName(agent))
      setTagDraft(null)
      setTagInput('')
      setDetail((prev) => (prev?.id === agent.id ? agent : prev))
      invalidate()
    },
    onError: (error) => {
      toast.error(t('pages.agents.tagsFailed'), errorMessage(error))
    },
  })

  const addTag = () => {
    if (!detail) return
    const value = tagInput.trim().toLowerCase()
    if (!value) return
    setTagDraft({
      id: detail.id,
      tags: [...draftTags.filter((tag) => tag !== value), value],
    })
    setTagInput('')
  }

  // Certificates that depend on the open agent: those designated to it, plus
  // pending orders for the sites it serves. One list read serves both the
  // dependency summary and the "no issuer" banner.
  const certsQuery = useQuery({
    queryKey: sslKeys.global({ page_size: 200 }),
    queryFn: () => sslApi.listAll({ page_size: 200 }),
    enabled: detail !== null,
  })

  const agentCerts = useMemo(() => {
    if (!detail) return []
    const items = certsQuery.data?.items ?? []
    return items.filter(
      (cert) =>
        cert.acme_issuer_agent_id === detail.id ||
        (cert.status === 'pending' &&
          Boolean(cert.site_id) &&
          (detail.site_scope === 'all' ||
            detail.site_ids.includes(cert.site_id as string))),
    )
  }, [certsQuery.data, detail])

  /**
   * A pending order this node serves that no serving agent can issue. When one
   * exists, the order can never run and the site stays on its self-signed
   * leaf — the banner offers the one-click fix right here.
   */
  const unissuablePending = useMemo(() => {
    const items = agentsQuery.data?.items ?? []
    return agentCerts.find((cert) => {
      if (cert.status !== 'pending' || !cert.site_id) return false
      const serving = items.filter(
        (agent) =>
          agent.site_scope === 'all' ||
          agent.site_ids.includes(cert.site_id as string),
      )
      return !serving.some((agent) => agent.acme_issuer)
    })
  }, [agentCerts, agentsQuery.data])

  const remove = useMutation({
    mutationFn: (id: string) => agentsApi.remove(id),
    onSuccess: (_data, id) => {
      const target = agents.find((a) => a.id === id)
      toast.success(t('pages.agents.removed'), target ? displayName(target) : undefined)
      setPendingDelete(null)
      setDetail(null)
      invalidate()
    },
  })

  const sendCommand = useMutation({
    mutationFn: ({ agent, command }: { agent: Agent; command: AgentCommand }) =>
      agentsApi.sendCommand(agent.id, { command }),
    onSuccess: (result) => {
      toast.success(
        t(`pages.agents.command_${result.command}`, result.command),
        result.delivered
          ? t('pages.agents.commandDelivered')
          : t('pages.agents.commandQueued'),
      )
      setPendingCommand(null)
      invalidate()
    },
  })

  // flush_logs is fleet-wide (`POST /agents/flush-logs`), not per-agent —
  // the detail-dialog button routes here instead of the command queue.
  const flushLogs = useMutation({
    mutationFn: () => agentsApi.flushLogs(),
    onSuccess: (result) => {
      toast.success(
        t('pages.agents.command_flush_logs'),
        t('pages.agents.flushResult', { delivered: result.delivered, offline: result.offline }),
      )
      setPendingCommand(null)
      invalidate()
    },
    onError: (error) => {
      toast.error(
        t('pages.agents.flushFailed'),
        error instanceof Error ? error.message : undefined,
      )
      setPendingCommand(null)
    },
  })

  const siteOptions = useMemo(
    () => [
      { value: '', label: t('pages.agents.allSites') },
      ...(sites ?? []).map((s) => ({ value: s.id, label: s.domain })),
    ],
    [sites, t],
  )

  const columns: Column<Agent>[] = [
    {
      key: 'hostname',
      header: t('pages.agents.hostname'),
      accessor: (a) => displayName(a),
      sortable: true,
      cell: (a) => (
        <div className="flex items-center gap-3">
          <span
            className={cn(
              'flex h-8 w-8 shrink-0 items-center justify-center rounded-md',
              a.status === 'online'
                ? 'bg-success/12 text-fg-success'
                : a.status === 'degraded'
                  ? 'bg-warning/12 text-fg-warning'
                  : 'bg-recessed text-fg-subtle',
            )}
          >
            <Desktop weight="duotone" className="h-4 w-4" />
          </span>
          <div className="min-w-0">
            <p className="truncate text-[13px] font-medium text-fg-strong">{displayName(a)}</p>
            {a.display_name ? (
              <p className="pw-mono truncate text-xs text-fg-subtle">
                {a.hostname} · {a.ip_address}
              </p>
            ) : (
              <p className="pw-mono truncate text-xs text-fg-subtle">{a.ip_address}</p>
            )}
            {/* The address the control plane accepted the stream from. Shown
                only when it differs from the self-reported one — otherwise the
                line is noise, and a NAT'd agent is exactly where it matters. */}
            {a.peer_ip && a.peer_ip !== a.ip_address && (
              <p
                className="pw-mono truncate text-[11px] text-fg-subtle"
                // `title` carries the explanation; an `aria-label` here would
                // repeat the visible text (and then some) for screen readers.
                title={
                  peerAddressHint(a) === 'private'
                    ? t('pages.agents.peerPrivateHint')
                    : t('pages.agents.peerIpHint')
                }
              >
                {t('pages.agents.peerVia', { ip: a.peer_ip })}
              </p>
            )}
          </div>
        </div>
      ),
    },
    {
      key: 'site',
      header: t('pages.agents.site'),
      accessor: (a) => a.site_domain ?? '',
      cell: (a) => {
        const domains = a.site_domains ?? []
        if (a.site_scope === 'selected' && domains.length === 0) {
          return (
            <span className="text-[13px] text-fg-subtle" title={t('pages.agents.noSitesHint')}>
              {t('pages.agents.noSites')}
            </span>
          )
        }
        if (domains.length > 0) {
          return (
            <span className="pw-mono truncate text-[13px] text-fg" title={domains.join(', ')}>
              {domains.join(', ')}
            </span>
          )
        }
        // `all` agents serve every site in the deployment (tag-targeted sites
        // still follow their tags) — "all sites", not "unassigned".
        return (
          <span className="text-[13px] text-fg-subtle" title={t('pages.agents.allSitesHint')}>
            {t('pages.agents.allSites')}
          </span>
        )
      },
    },
    {
      key: 'version',
      header: t('pages.agents.version'),
      accessor: (a) => a.version ?? '',
      width: '1%',
      cell: (a) => (
        <span className="pw-mono text-xs text-fg-subtle">{a.version ?? '—'}</span>
      ),
    },
    {
      key: 'status',
      header: t('common.status'),
      accessor: (a) => a.status,
      width: '1%',
      cell: (a) => (
        <span
          className="inline-flex items-center gap-2"
          title={a.status_reason ?? undefined}
        >
          <span
            className={cn(
              'h-2 w-2 shrink-0 rounded-full',
              STATUS_DOT[a.status as AgentStatus] ?? 'bg-fg-subtle/50',
              a.status === 'online' && 'animate-pulse',
            )}
          />
          <Badge tone={STATUS_TONE[a.status as AgentStatus] ?? 'neutral'}>
            {t(`status.${a.status}`, a.status)}
          </Badge>
        </span>
      ),
    },
    {
      key: 'role',
      header: t('pages.agents.agentRole'),
      accessor: (a) => (a.acme_issuer ? 1 : 0),
      width: '1%',
      cell: (a) => (
        <Badge
          tone={a.acme_issuer ? 'brand' : 'neutral'}
          size="sm"
          dot
          title={t('pages.agents.acmeIssuerHint')}
        >
          {a.acme_issuer
            ? t('pages.agents.agentRoleIssuer')
            : t('pages.agents.agentRoleConsumer')}
        </Badge>
      ),
    },
    {
      key: 'tags',
      header: t('pages.agents.tags'),
      accessor: (a) => a.tags.join(','),
      width: '1%',
      cell: (a) =>
        a.tags.length === 0 ? (
          <span className="text-xs text-fg-subtle">—</span>
        ) : (
          <div className="flex flex-wrap items-center gap-1">
            {a.tags.slice(0, 2).map((tag) => (
              <Badge key={tag} tone="neutral" size="sm">
                {tag}
              </Badge>
            ))}
            {a.tags.length > 2 && (
              <span className="text-xs text-fg-subtle">
                +{a.tags.length - 2}
              </span>
            )}
          </div>
        ),
    },
    {
      key: 'heartbeat',
      header: t('pages.agents.lastHeartbeat'),
      accessor: (a) => a.last_heartbeat ?? '',
      sortable: true,
      width: '1%',
      cell: (a) => (
        <span
          className={cn(
            'whitespace-nowrap text-[13px]',
            a.status === 'offline' ? 'text-fg-subtle' : 'text-fg',
          )}
          title={a.last_heartbeat ? formatDateTime(a.last_heartbeat) : undefined}
        >
          {a.last_heartbeat ? formatRelative(a.last_heartbeat, now) : t('pages.agents.neverSeen')}
        </span>
      ),
    },
    {
      key: 'sync',
      header: t('pages.agents.lastSync'),
      accessor: (a) => a.last_config_sync_at ?? '',
      width: '1%',
      cell: (a) => (
        <div className="space-y-0.5">
          <p
            className="whitespace-nowrap text-[13px] text-fg"
            title={
              a.last_config_sync_at
                ? formatDateTime(a.last_config_sync_at)
                : undefined
            }
          >
            <span className="text-fg-subtle">{t('pages.agents.syncConfig')}:</span>{' '}
            {a.last_config_sync_at
              ? formatRelative(a.last_config_sync_at, now)
              : '—'}
          </p>
          <p
            className="whitespace-nowrap text-[13px] text-fg"
            title={
              a.last_policy_sync_at
                ? formatDateTime(a.last_policy_sync_at)
                : undefined
            }
          >
            <span className="text-fg-subtle">{t('pages.agents.syncPolicy')}:</span>{' '}
            {a.last_policy_sync_at
              ? formatRelative(a.last_policy_sync_at, now)
              : '—'}
          </p>
        </div>
      ),
    },
    {
      key: 'row-actions',
      header: '',
      align: 'right',
      width: '1%',
      cell: (a) => (
        <div className="flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()}>
          <Button
            size="icon"
            variant="ghost"
            aria-label={t('pages.agents.manageSites')}
            disabled={!canWrite}
            onClick={() => openSites(a)}
            icon={<Globe weight="duotone" className="h-4 w-4" />}
          />
          <Button
            size="icon"
            variant="ghost"
            aria-label={t('pages.agents.rename')}
            disabled={!canWrite}
            onClick={() => openRename(a)}
            icon={<PencilSimple weight="duotone" className="h-4 w-4" />}
          />
          <Button
            size="icon"
            variant="ghost"
            className="hover:text-fg-danger"
            aria-label={t('pages.agents.remove')}
            disabled={!canWrite}
            onClick={() => setPendingDelete(a)}
            icon={<Trash weight="duotone" className="h-4 w-4" />}
          />
        </div>
      ),
    },
  ]

  const stats = [
    {
      key: 'total',
      label: t('pages.agents.totalAgents'),
      value: agentsQuery.data ? formatNumber(total) : undefined,
      icon: Desktop,
      tone: 'text-link bg-focus/10',
    },
    {
      key: 'online',
      label: t('status.online'),
      value: agentsQuery.data ? formatNumber(counts.online ?? 0) : undefined,
      icon: Plugs,
      tone: 'text-fg-success bg-success/12',
    },
    {
      key: 'degraded',
      label: t('status.degraded'),
      value: agentsQuery.data ? formatNumber(counts.degraded ?? 0) : undefined,
      icon: Lightning,
      tone: 'text-fg-warning bg-warning/12',
    },
    {
      key: 'offline',
      label: t('status.offline'),
      value: agentsQuery.data ? formatNumber(counts.offline ?? 0) : undefined,
      icon: Desktop,
      tone: 'text-fg-subtle bg-recessed',
    },
  ]

  const tabItems = [
    { value: 'agents', label: t('pages.agents.tabAgents') },
    { value: 'tunnels', label: t('pages.agents.tabTunnels') },
  ]

  return (
    <div className="animate-slide-up">
      <PageHeader
        title={t('pages.agents.title')}
        description={t('pages.agents.description')}
        actions={
          canWrite ? (
            <div className="flex items-center gap-2">
              <Button
                variant={tab === 'tunnels' ? 'primary' : 'secondary'}
                icon={<Plugs weight="duotone" className="h-4 w-4" />}
                onClick={() => {
                  setTab('tunnels')
                  setCreateTunnelOpen(true)
                }}
              >
                {t('pages.tunnels.create')}
              </Button>
              <Button
                variant={tab === 'agents' ? 'primary' : 'secondary'}
                icon={<Plus weight="bold" className="h-4 w-4" />}
                onClick={openEnroll}
              >
                {t('pages.agents.addNode')}
              </Button>
            </div>
          ) : undefined
        }
      />

      <Tabs
        items={tabItems}
        value={tab}
        onChange={(value) => setTab(value === 'tunnels' ? 'tunnels' : 'agents')}
        className="mb-4"
      />

      {tab === 'agents' ? (
        <>
        {/* Fleet summary */}
        <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
          {stats.map((stat) => {
            const Icon = stat.icon
            return (
              <Card key={stat.key}>
                <CardBody className="flex items-center gap-3 py-3.5">
                  <span
                    className={cn(
                      'flex h-9 w-9 shrink-0 items-center justify-center rounded-lg',
                      stat.tone,
                    )}
                  >
                    <Icon weight="duotone" className="h-4 w-4" />
                  </span>
                  <div className="min-w-0">
                    <p className="truncate text-xs text-fg-subtle">{stat.label}</p>
                    {stat.value === undefined ? (
                      <span className="pw-skeleton mt-1 block h-5 w-12 rounded" />
                    ) : (
                      <p className="tabular-nums text-lg font-semibold leading-tight text-fg-strong">
                        {stat.value}
                      </p>
                    )}
                  </div>
                </CardBody>
              </Card>
            )
          })}
        </div>

        {summaryQuery.data && (
          <div className="mb-4 flex flex-wrap items-center gap-x-6 gap-y-2 rounded-lg border border-line bg-elevated px-4 py-2.5 text-[13px] text-fg-subtle">
            <span>
              {t('pages.dashboard.requestsWindow')}:{' '}
              <strong className="tabular-nums text-fg-strong">
                {formatNumber(summaryQuery.data.requests)}
              </strong>
            </span>
            <span>
              {t('pages.dashboard.blockedWindow')}:{' '}
              <strong className="tabular-nums text-fg-danger">
                {formatNumber(summaryQuery.data.blocked_requests)}
              </strong>
            </span>
            <span>
              {t('pages.dashboard.avgLatency')}:{' '}
              <strong className="tabular-nums text-fg-strong">
                {formatLatency(summaryQuery.data.avg_latency_ms)}
              </strong>
            </span>
          </div>
        )}

        {statusQuery.data && !statusQuery.data.grpc_tls && (
          <p className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/8 px-3 py-2 text-[13px] leading-relaxed text-fg">
            <Warning weight="duotone" className="mt-0.5 h-4 w-4 shrink-0 text-fg-warning" />
            {t('pages.agents.grpcPlaintext')}
          </p>
        )}

        {/* Filters */}
        <div className="mb-4 flex flex-wrap items-center gap-3">
          <div className="w-full max-w-xs">
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t('pages.agents.searchPlaceholder')}
              prefixIcon={<MagnifyingGlass weight="duotone" />}
              aria-label={t('common.search')}
            />
          </div>
          <Select
            aria-label={t('common.status')}
            className="h-9 w-40"
            value={statusFilter}
            options={[
              { value: '', label: t('pages.agents.anyStatus') },
              ...AGENT_STATUSES.map((s) => ({ value: s, label: t(`status.${s}`, s) })),
            ]}
            onChange={(e) => setStatusFilter(e.target.value)}
          />
          <Select
            aria-label={t('pages.agents.site')}
            className="h-9 w-48"
            value={siteFilter}
            options={siteOptions}
            onChange={(e) => setSiteFilter(e.target.value)}
          />
          <Select
            aria-label={t('pages.agents.tags')}
            className="h-9 w-40"
            value={tagFilter}
            options={tagOptions}
            onChange={(e) => setTagFilter(e.target.value)}
          />
          <div className="ml-auto">
            <Button
              variant="ghost"
              loading={agentsQuery.isFetching}
              onClick={() => agentsQuery.refetch()}
              icon={<ArrowClockwise weight="duotone" className="h-4 w-4" />}
            >
              {t('common.refresh')}
            </Button>
          </div>
        </div>

        {agentsQuery.isError && !agentsQuery.data ? (
          <ErrorState
            error={agentsQuery.error}
            onRetry={() => agentsQuery.refetch()}
            retrying={agentsQuery.isFetching}
          />
        ) : (
          <Card>
            <CardBody className="p-0">
              {agentsQuery.isPending ? (
                <SkeletonRows rows={6} columns={7} />
              ) : agents.length === 0 ? (
                <EmptyState
                  className="py-14"
                  icon={<Desktop weight="duotone" className="h-8 w-8" />}
                  title={
                    search || statusFilter || siteFilter || tagFilter
                      ? t('pages.agents.noResults')
                      : t('pages.agents.empty')
                  }
                  description={
                    search || statusFilter || siteFilter || tagFilter
                      ? t('pages.agents.noResultsDescription')
                      : t('pages.agents.emptyDescription')
                  }
                  action={
                    search || statusFilter || siteFilter ? (
                      <Button
                        variant="secondary"
                        onClick={() => {
                          setSearch('')
                          setStatusFilter('')
                          setSiteFilter('')
                        }}
                      >
                        {t('common.reset')}
                      </Button>
                    ) : canWrite ? (
                      <Button
                        variant="primary"
                        icon={<Plus weight="bold" className="h-4 w-4" />}
                        onClick={openEnroll}
                      >
                        {t('pages.agents.addNode')}
                      </Button>
                    ) : undefined
                  }
                />
              ) : (
                <Table
                  columns={columns}
                  data={agents}
                  rowKey={(a) => a.id}
                  dense
                  onRowClick={(a) => setDetail(a)}
                />
              )}
            </CardBody>
          </Card>
        )}
        </>
      ) : (
        <TunnelsTab
          createOpen={createTunnelOpen}
          onCreateOpenChange={setCreateTunnelOpen}
        />
      )}

      {/* Agent detail */}
      <Dialog
        open={detail !== null}
        onClose={() => setDetail(null)}
        size="wide"
        title={detail ? displayName(detail) : undefined}
        description={detail ? `${detail.hostname} · ${detail.ip_address}` : undefined}
        footer={
          <>
            {canWrite && detail && (
              <div className="mr-auto flex min-w-0 flex-1 flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => openSites(detail)}
                  icon={<Globe weight="duotone" className="h-3.5 w-3.5" />}
                >
                  {t('pages.agents.manageSites')}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => openRename(detail)}
                  icon={<PencilSimple weight="duotone" className="h-3.5 w-3.5" />}
                >
                  {t('pages.agents.rename')}
                </Button>
                {COMMANDS.map((command) => (
                  <Button
                    key={command}
                    size="sm"
                    variant="secondary"
                    onClick={() => setPendingCommand({ agent: detail, command })}
                  >
                    {t(`pages.agents.command_${command}`, command)}
                  </Button>
                ))}
              </div>
            )}
            <Button variant="ghost" onClick={() => setDetail(null)}>
              {t('common.close')}
            </Button>
          </>
        }
      >
        {detail && (
          <div className="flex flex-col gap-4">
            {unissuablePending && (
              <div className="flex flex-col gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-[13px] text-fg">
                <span className="flex items-start gap-2">
                  <Warning
                    weight="duotone"
                    className="mt-0.5 h-4 w-4 shrink-0 text-fg-warning"
                  />
                  {t('pages.agents.noIssuerBanner', {
                    domain: unissuablePending.domain,
                  })}
                </span>
                <div className="flex flex-wrap items-center gap-2 pl-6">
                  {canWrite && (
                    <Button
                      size="sm"
                      variant="secondary"
                      loading={setAcmeIssuer.isPending}
                      onClick={() => setPendingIssuer(true)}
                    >
                      {t('pages.agents.setIssuerNow')}
                    </Button>
                  )}
                  <Link
                    to={
                      unissuablePending.site_id
                        ? `/ssl?site=${unissuablePending.site_id}&new=1&mode=manual`
                        : '/ssl'
                    }
                    className="text-xs font-medium text-link underline underline-offset-2"
                  >
                    {t('pages.agents.useUploadInstead')}
                  </Link>
                </div>
              </div>
            )}
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-2">
                <span
                  className={cn(
                    'h-2 w-2 rounded-full',
                    STATUS_DOT[detail.status as AgentStatus] ?? 'bg-fg-subtle/50',
                  )}
                />
                <Badge tone={STATUS_TONE[detail.status as AgentStatus] ?? 'neutral'}>
                  {t(`status.${detail.status}`, detail.status)}
                </Badge>
              </span>
              {detail.connected && <Badge tone="success">{t('pages.agents.connected')}</Badge>}
              {detail.pending_commands > 0 && (
                <Badge tone="warning">
                  {t('pages.agents.pendingCommands')}: {detail.pending_commands}
                </Badge>
              )}
            </div>

            {detail.status_reason && (
              <div className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-[13px] text-fg">
                <Warning weight="duotone" className="mt-0.5 h-4 w-4 shrink-0" />
                <p className="min-w-0">
                  {t('pages.agents.configNotApplied')}{' '}
                  <span className="pw-mono break-words text-xs">{detail.status_reason}</span>
                </p>
              </div>
            )}

            {!detail.config_in_sync && detail.status === 'online' && !detail.status_reason && (
              <div className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-[13px] text-fg">
                <Warning weight="duotone" className="mt-0.5 h-4 w-4 shrink-0" />
                <p className="min-w-0">
                  {t('pages.agents.configDrift')}{' '}
                  <span className="pw-mono break-words text-xs">
                    {t('pages.agents.configDriftDetail', {
                      expected: detail.expected_config_hash ?? '—',
                      reported: detail.config_hash ?? '—',
                    })}
                  </span>
                </p>
              </div>
            )}

            {(detail.logs_dropped ?? 0) > 0 && (
              <div className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-[13px] text-fg">
                <Warning weight="duotone" className="mt-0.5 h-4 w-4 shrink-0" />
                <p className="min-w-0">
                  {t('pages.agents.logsDropped', {
                    dropped: formatNumber(detail.logs_dropped ?? 0),
                  })}
                </p>
              </div>
            )}

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <MetricTile
                icon={<Cpu weight="duotone" className="h-4 w-4" />}
                label={t('pages.agents.cpuCores')}
                value={detail.cpu_cores != null ? String(detail.cpu_cores) : '—'}
              />
              <MetricTile
                icon={<HardDrives weight="duotone" className="h-4 w-4" />}
                label={t('pages.agents.hostMemory')}
                value={detail.memory_bytes != null ? formatSize(detail.memory_bytes) : '—'}
              />
              <MetricTile
                icon={<Desktop weight="duotone" className="h-4 w-4" />}
                label={t('pages.agents.binaryMemory')}
                value={detail.process_rss_bytes != null ? formatSize(detail.process_rss_bytes) : '—'}
              />
              <MetricTile
                icon={<Lightning weight="duotone" className="h-4 w-4" />}
                label={t('pages.agents.version')}
                value={detail.version ?? '—'}
              />
            </div>

            {/* Tags: the cluster labels tag-targeted sites follow. */}
            <div className="rounded-lg border border-line bg-recessed/30 px-3 py-3">
              <p className="text-[13px] font-medium text-fg">
                {t('pages.agents.tagsTitle')}
              </p>
              <p className="mt-1 text-xs leading-relaxed text-fg-subtle">
                {t('pages.agents.tagsHint')}
              </p>
              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                {draftTags.map((tag) => (
                  <span
                    key={tag}
                    className="inline-flex items-center gap-1 rounded-full border border-line bg-elevated px-2 py-0.5 text-[11px] text-fg"
                  >
                    {tag}
                    {canWrite && (
                      <button
                        type="button"
                        aria-label={t('common.remove')}
                        onClick={() =>
                          setTagDraft({
                            id: detail.id,
                            tags: draftTags.filter((item) => item !== tag),
                          })
                        }
                      >
                        <X weight="bold" className="h-3 w-3" />
                      </button>
                    )}
                  </span>
                ))}
                {draftTags.length === 0 && (
                  <span className="text-xs text-fg-subtle">
                    {t('pages.agents.tagsEmpty')}
                  </span>
                )}
              </div>
              {canWrite && (
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <input
                    value={tagInput}
                    list="agent-tag-suggestions"
                    placeholder={t('pages.agents.tagPlaceholder')}
                    aria-label={t('pages.agents.tagPlaceholder')}
                    className="h-8 w-48 rounded-md border border-line bg-elevated px-2 text-[13px] text-fg outline-none focus:border-brand"
                    onChange={(e) => setTagInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key !== 'Enter') return
                      e.preventDefault()
                      addTag()
                    }}
                  />
                  <datalist id="agent-tag-suggestions">
                    {tagOptions
                      .filter((option) => option.value)
                      .map((option) => (
                        <option key={option.value} value={option.value} />
                      ))}
                  </datalist>
                  <Button size="sm" variant="ghost" onClick={addTag}>
                    {t('common.add')}
                  </Button>
                  <Button
                    size="sm"
                    variant="primary"
                    loading={saveTags.isPending}
                    onClick={() =>
                      saveTags.mutate({ id: detail.id, tags: draftTags })
                    }
                  >
                    {t('common.save')}
                  </Button>
                </div>
              )}
            </div>

            {/* Sites and certificates: the dependency chain the old dialog
                hid behind a single "ACME issuer" row. */}
            <div className="rounded-lg border border-line bg-recessed/30 px-3 py-3">
              <div className="flex items-center justify-between gap-2">
                <p className="text-[13px] font-medium text-fg">
                  {t('pages.agents.tlsSection')}
                </p>
                {canWrite && (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => openSites(detail)}
                    icon={<Globe weight="duotone" className="h-3.5 w-3.5" />}
                  >
                    {t('pages.agents.manageSites')}
                  </Button>
                )}
              </div>
              <p className="mt-1 text-xs leading-relaxed text-fg-subtle">
                {detail.site_scope === 'selected'
                  ? t('pages.agents.tlsSitesSelected', {
                      count: detail.site_ids.length,
                    })
                  : t('pages.agents.tlsSitesAll')}
              </p>

              <div className="mt-3">
                <Switch
                  checked={detail.acme_issuer}
                  disabled={!canWrite || setAcmeIssuer.isPending}
                  onCheckedChange={(value) => setPendingIssuer(value)}
                  label={t('pages.agents.acmeIssuerSwitch')}
                  description={t('pages.agents.acmeIssuerHint')}
                />
              </div>

              <div className="mt-3">
                <p className="text-xs font-medium text-fg-subtle">
                  {t('pages.agents.tlsDependencies')}
                </p>
                {agentCerts.length === 0 ? (
                  <p className="mt-1 text-xs text-fg-subtle">
                    {t('pages.agents.tlsDependenciesEmpty')}
                  </p>
                ) : (
                  <ul className="mt-1 flex flex-col gap-1">
                    {agentCerts.slice(0, 3).map((cert) => (
                      <li
                        key={cert.id}
                        className="flex items-center justify-between gap-2 text-xs"
                      >
                        <span className="pw-mono min-w-0 truncate text-fg">
                          {cert.domain}
                        </span>
                        <Badge
                          tone={
                            cert.status === 'active'
                              ? 'success'
                              : cert.status === 'pending'
                                ? 'info'
                                : 'danger'
                          }
                          size="sm"
                          dot
                        >
                          {t(
                            `pages.sslGlobal.status_${cert.status}`,
                            cert.status,
                          )}
                        </Badge>
                      </li>
                    ))}
                  </ul>
                )}
                {agentCerts.length > 3 && (
                  <Link
                    to="/ssl"
                    className="mt-1 inline-block text-xs font-medium text-link underline underline-offset-2"
                  >
                    {t('pages.ssl.viewAllCertificates')}
                  </Link>
                )}
              </div>
            </div>

            <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-2">
              <DetailRow label={t('pages.agents.publicIp')} value={detail.public_ip} mono />
              <DetailRow label={t('pages.agents.privateIp')} value={detail.private_ip} mono />
              <DetailRow label={t('pages.agents.ipAddress')} value={detail.ip_address} />
              <DetailRow label={t('pages.agents.os')} value={detail.os_info ?? '—'} />
              <DetailRow
                label={t('pages.agents.peerIp')}
                value={
                  detail.peer_ip
                    ? `${detail.peer_ip}${
                        detail.peer_ip_seen_at
                          ? ` · ${formatRelative(detail.peer_ip_seen_at, now)}`
                          : ''
                      }`
                    : t('pages.agents.neverSeen')
                }
                title={
                  peerAddressHint(detail) === 'private'
                    ? t('pages.agents.peerPrivateHint')
                    : undefined
                }
                mono
              />
              <DetailRow
                label={t('pages.agents.lastHeartbeat')}
                value={
                  detail.last_heartbeat
                    ? `${formatRelative(detail.last_heartbeat, now)} · ${formatDateTime(detail.last_heartbeat)}`
                    : t('pages.agents.neverSeen')
                }
              />
              <DetailRow
                label={t('pages.agents.lastConfigSync')}
                value={
                  detail.last_config_sync_at
                    ? `${formatRelative(detail.last_config_sync_at, now)} · ${formatDateTime(detail.last_config_sync_at)}`
                    : t('pages.agents.neverSynced')
                }
              />
              <DetailRow
                label={t('pages.agents.lastPolicySync')}
                value={
                  detail.last_policy_sync_at
                    ? `${formatRelative(detail.last_policy_sync_at, now)} · ${formatDateTime(detail.last_policy_sync_at)}`
                    : t('pages.agents.neverSynced')
                }
              />
              {detail.tunnel_listener_error && (
                <div className="flex items-start gap-2 rounded-md border border-danger/40 bg-danger/8 px-3 py-2 text-[13px] text-fg">
                  <Warning weight="duotone" className="mt-0.5 h-4 w-4 shrink-0 text-fg-danger" />
                  <p className="min-w-0">
                    {t('pages.agents.tunnelListenerFailed')}{' '}
                    <span className="pw-mono break-words text-xs">
                      {detail.tunnel_listener_error}
                    </span>
                  </p>
                </div>
              )}
              <DetailRow
                label={t('pages.agents.tunnelListener')}
                value={
                  detail.tunnel_listener_addr
                    ? `${detail.tunnel_listener_addr}${
                        detail.tunnel_cert_sha256
                          ? ` · ${t('pages.agents.tunnelFingerprint', {
                              fingerprint: detail.tunnel_cert_sha256.slice(0, 16),
                            })}`
                          : ''
                      }`
                    : t('pages.agents.tunnelListenerOff')
                }
                mono
              />
              <DetailRow
                label={t('pages.agents.tunnelIngress')}
                value={
                  detail.tunnel_ingress_addr ? (
                    <span className="inline-flex items-center gap-2">
                      <span className="pw-mono">{detail.tunnel_ingress_addr}</span>
                      {canWrite && (
                        <Button
                          size="sm"
                          variant="ghost"
                          title={t('pages.agents.tunnelIngressEdit')}
                          onClick={() => {
                            setIngressValue(detail.tunnel_ingress_addr ?? '')
                            setIngressAgent(detail)
                          }}
                        >
                          <PencilSimple weight="duotone" className="h-3.5 w-3.5" />
                        </Button>
                      )}
                    </span>
                  ) : canWrite ? (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        setIngressValue('')
                        setIngressAgent(detail)
                      }}
                    >
                      {t('pages.agents.tunnelIngressSet')}
                    </Button>
                  ) : (
                    t('pages.agents.tunnelIngressUnset')
                  )
                }
              />
              <DetailRow label={t('pages.agents.registeredAt')} value={formatDateTime(detail.registered_at)} />
              <DetailRow label={t('pages.agents.agentId')} value={detail.id} mono />
              <DetailRow label={t('pages.agents.configHash')} value={detail.config_hash} mono />
              <DetailRow
                label={t('pages.agents.expectedConfigHash')}
                value={detail.expected_config_hash}
                mono
              />
              <DetailRow label={t('pages.agents.apiKeyId')} value={detail.api_key_id} mono />
            </dl>

            <div className="border-t border-line pt-4">
              <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
                <h3 className="text-[13px] font-semibold text-fg-strong">
                  {t('pages.agents.probe.title')}
                </h3>
                <span className="text-[11px] text-fg-subtle">
                  {t('pages.agents.probe.cadence')}
                </span>
              </div>
              <AgentProbePanel agentId={detail.id} />
            </div>
          </div>
        )}
      </Dialog>

      {/* Site scope */}
      <Dialog
        open={sitesAgent !== null}
        onClose={() => setSitesAgent(null)}
        size="md"
        title={
          sitesAgent
            ? t('pages.agents.sitesTitle', { name: displayName(sitesAgent) })
            : undefined
        }
        description={t('pages.agents.sitesDescription')}
        footer={
          <>
            <Button variant="ghost" onClick={() => setSitesAgent(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              loading={saveSites.isPending}
              onClick={() => saveSites.mutate()}
            >
              {t('common.save')}
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-4">
          <div
            className="inline-flex rounded-lg border border-line bg-recessed p-0.5"
            role="radiogroup"
            aria-label={t('pages.agents.siteScope')}
          >
            {(
              [
                { value: 'all', label: t('pages.agents.siteScopeAll') },
                { value: 'selected', label: t('pages.agents.siteScopeSelected') },
              ] as const
            ).map((option) => (
              <button
                key={option.value}
                type="button"
                role="radio"
                aria-checked={siteScope === option.value}
                onClick={() => setSiteScope(option.value)}
                className={cn(
                  'rounded-md px-3 py-1.5 text-[13px] font-medium transition-colors',
                  siteScope === option.value
                    ? 'bg-elevated text-fg shadow-sm'
                    : 'text-fg-subtle hover:text-fg',
                )}
              >
                {option.label}
              </button>
            ))}
          </div>

          <p className="text-xs leading-relaxed text-fg-subtle">
            {siteScope === 'all'
              ? t('pages.agents.siteScopeAllHint')
              : t('pages.agents.siteScopeSelectedHint')}
          </p>

          {siteScope === 'selected' && (
            <>
              <div className="flex items-center justify-between gap-3">
                <span className="text-[13px] font-medium text-fg">
                  {t('pages.agents.siteScopeSelected')}
                </span>
                <div className="flex items-center gap-2">
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() =>
                      setSelectedSiteIds(
                        (sites ?? [])
                          .filter((site) => site.target_tags.length === 0)
                          .map((site) => site.id),
                      )
                    }
                  >
                    {t('pages.agents.selectAllSites')}
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setSelectedSiteIds([])}
                  >
                    {t('pages.agents.clearSites')}
                  </Button>
                </div>
              </div>
              <div className="max-h-64 overflow-y-auto rounded-md border border-line">
                {(sites ?? []).length === 0 ? (
                  <p className="px-3 py-4 text-xs text-fg-subtle">
                    {t('pages.agents.noSitesAvailable')}
                  </p>
                ) : (
                  (sites ?? []).map((site) => {
                    // A tag-targeted site ignores the per-agent assignment;
                    // checking it here would only look like it does something.
                    const byTags = site.target_tags.length > 0
                    return (
                      <label
                        key={site.id}
                        className={cn(
                          'flex items-center gap-3 border-b border-line px-3 py-2 last:border-b-0',
                          byTags ? 'cursor-default' : 'cursor-pointer hover:bg-recessed',
                        )}
                      >
                        <input
                          type="checkbox"
                          className="h-4 w-4 accent-[var(--color-brand)]"
                          checked={!byTags && selectedSiteIds.includes(site.id)}
                          disabled={byTags}
                          onChange={() => toggleSite(site.id)}
                        />
                        <span className="min-w-0 flex-1">
                          <span className="pw-mono block truncate text-[13px] text-fg">
                            {site.domain}
                          </span>
                          {site.name && site.name !== site.domain && (
                            <span className="block truncate text-xs text-fg-subtle">
                              {site.name}
                            </span>
                          )}
                        </span>
                        {byTags && (
                          <Badge
                            tone="brand"
                            size="sm"
                            dot
                            title={site.target_tags.join(', ')}
                          >
                            {t('pages.agents.byTags')}
                          </Badge>
                        )}
                        <TlsBadge tls={site.tls} />
                      </label>
                    )
                  })
                )}
              </div>
              {selectedSiteIds.length > 0 && (
                <p className="text-xs text-fg-subtle">
                  {t('pages.agents.sitesTlsSummary', {
                    count: selectedSiteIds.length,
                    selfSigned: (sites ?? []).filter(
                      (site) =>
                        selectedSiteIds.includes(site.id) &&
                        site.tls?.serving_self_signed,
                    ).length,
                  })}
                </p>
              )}
              {selectedSiteIds.length === 0 && (
                <p className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/8 px-3 py-2 text-xs text-fg">
                  <Warning weight="duotone" className="mt-0.5 h-4 w-4 shrink-0 text-fg-warning" />
                  {t('pages.agents.siteScopeEmptyHint')}
                </p>
              )}
            </>
          )}
        </div>
      </Dialog>

      {/* ACME issuer role confirmation — enabling hands the node the ability
          to open orders (and DNS credentials with DNS-01). */}
      <ConfirmDialog
        open={pendingIssuer !== null}
        onClose={() => setPendingIssuer(null)}
        onConfirm={() => {
          if (!detail || pendingIssuer === null) return
          setAcmeIssuer.mutate({ id: detail.id, value: pendingIssuer })
          setPendingIssuer(null)
        }}
        tone="primary"
        title={t('pages.agents.acmeIssuerConfirmTitle')}
        description={t('pages.agents.acmeIssuerConfirmBody')}
        confirmLabel={t('common.confirm')}
        loading={setAcmeIssuer.isPending}
      />

      {/* Command confirmation */}
      <ConfirmDialog
        open={pendingCommand !== null}
        onClose={() => setPendingCommand(null)}
        onConfirm={() => {
          if (!pendingCommand) return
          if (pendingCommand.command === 'flush_logs') flushLogs.mutate()
          else sendCommand.mutate(pendingCommand)
        }}
        tone="primary"
        title={
          pendingCommand
            ? t(`pages.agents.command_${pendingCommand.command}`, pendingCommand.command)
            : ''
        }
        description={t('pages.agents.commandConfirmDescription')}
        confirmLabel={t('common.confirm')}
        loading={sendCommand.isPending}
      >
        {pendingCommand && (
          <div className="rounded-md border border-line bg-recessed px-3 py-2">
            <p className="text-[13px] font-medium text-fg-strong">{displayName(pendingCommand.agent)}</p>
            <p className="pw-mono mt-0.5 text-xs text-fg-subtle">
              {pendingCommand.agent.ip_address}
            </p>
          </div>
        )}
      </ConfirmDialog>

      {/* Remove confirmation */}
      <ConfirmDialog
        open={pendingDelete !== null}
        onClose={() => setPendingDelete(null)}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete.id)}
        title={t('pages.agents.removeTitle')}
        description={t('pages.agents.removeDescription')}
        confirmLabel={t('pages.agents.remove')}
        loading={remove.isPending}
      >
        {pendingDelete && (
          <div className="rounded-md border border-line bg-recessed px-3 py-2">
            <p className="text-[13px] font-medium text-fg-strong">{displayName(pendingDelete)}</p>
            <p className="pw-mono mt-0.5 text-xs text-fg-subtle">
              {pendingDelete.hostname} · {pendingDelete.ip_address}
            </p>
            <p className="mt-1.5 text-xs text-fg-subtle">
              {pendingDelete.site_domains.length > 0
                ? t('pages.agents.removeSiteNote', {
                    domain: pendingDelete.site_domains.join(', '),
                  })
                : t('pages.agents.removeUnassignedNote')}
            </p>
          </div>
        )}
      </ConfirmDialog>

      {/* Enrol a new node */}
      <Dialog
        open={enrollOpen}
        onClose={closeEnroll}
        size="md"
        title={t('pages.agents.addNode')}
        description={enrollResult ? undefined : t('pages.agents.addNodeDescription')}
        footer={
          enrollResult ? (
            <Button variant="primary" onClick={finishEnroll}>
              {t('pages.agents.done')}
            </Button>
          ) : (
            <>
              <Button variant="ghost" onClick={closeEnroll}>
                {t('common.cancel')}
              </Button>
              <Button variant="primary" loading={enroll.isPending} onClick={submitEnroll}>
                {t('pages.agents.generateCommand')}
              </Button>
            </>
          )
        }
      >
        <div className="flex flex-col gap-4">
          {enroll.isError && (
            <ErrorState
              variant="inline"
              error={enroll.error}
              onRetry={submitEnroll}
              retrying={enroll.isPending}
            />
          )}

          {enrollResult ? (
            <>
              <p className="text-[13px] leading-relaxed text-fg-subtle">
                {t('pages.agents.enrollIntro')}
              </p>

              <div className="rounded-md border border-line bg-recessed/40 px-3 py-2.5 text-xs leading-relaxed">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-fg-subtle">
                    {t('pages.agents.controlPlaneCertificate')}
                  </span>
                  <Badge
                    tone={
                      enrollResult.certificate_source === 'self_signed'
                        ? 'warning'
                        : enrollResult.certificate_source === 'uploaded'
                          ? 'success'
                          : 'neutral'
                    }
                  >
                    {enrollResult.certificate_source === 'self_signed'
                      ? t('pages.agents.certSelfSigned')
                      : enrollResult.certificate_source === 'uploaded'
                        ? t('pages.agents.certUploaded')
                        : t('pages.agents.certUnknown')}
                  </Badge>
                  <span className="pw-mono break-all text-fg">{enrollResult.server_url}</span>
                </div>
                {enrollResult.certificate_sans.length > 0 && (
                  <p className="mt-1.5 break-all text-fg-subtle">
                    {t('pages.agents.certSans', {
                      sans: enrollResult.certificate_sans.join(', '),
                    })}
                  </p>
                )}
                {enrollResult.server_tls_name && (
                  <p className="mt-1 text-fg-subtle">
                    {t('pages.agents.certTlsName', { name: enrollResult.server_tls_name })}
                  </p>
                )}
                {enrollResult.server_ca_pem && (
                  <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
                    <span className="text-fg-subtle">{t('pages.agents.certCaHint')}</span>
                    <Button
                      size="sm"
                      variant="ghost"
                      icon={<DownloadSimple weight="duotone" className="h-3.5 w-3.5" />}
                      onClick={() =>
                        enrollResult.server_ca_pem &&
                        downloadPem('pingwaf-control-plane.crt', enrollResult.server_ca_pem)
                      }
                    >
                      {t('pages.agents.downloadCa')}
                    </Button>
                  </div>
                )}
              </div>

              {enrollResult.certificate_warning && (
                <p className="flex items-start gap-2 rounded-md border border-warning/30 bg-warning/10 px-3 py-2 text-xs leading-relaxed text-fg">
                  <Warning weight="duotone" className="mt-0.5 h-4 w-4 shrink-0 text-fg-warning" />
                  <span>{enrollResult.certificate_warning}</span>
                </p>
              )}

              <CommandBlock
                caption={t('pages.agents.installDeploy')}
                command={enrollResult.install_command}
                onCopy={copyText}
              />

              <p className="flex items-start gap-2 rounded-md border border-warning/30 bg-warning/10 px-3 py-2 text-xs leading-relaxed text-fg">
                <Warning weight="duotone" className="mt-0.5 h-4 w-4 shrink-0 text-fg-warning" />
                <span>{t('pages.agents.enrollNeverExpires')}</span>
              </p>
            </>
          ) : (
            <>
              <Input
                label={t('common.name')}
                value={enrollName}
                autoFocus
                disabled={enroll.isPending}
                placeholder={t('pages.agents.nodeNamePlaceholder')}
                hint={t('pages.agents.nodeNameHint')}
                onChange={(e) => setEnrollName(e.target.value)}
              />
              <Input
                label={t('pages.agents.controlPlaneAddress')}
                value={enrollServerUrl}
                disabled={enroll.isPending}
                placeholder="https://waf.example.com:9090"
                hint={t('pages.agents.controlPlaneAddressHint')}
                onChange={(e) => setEnrollServerUrl(e.target.value)}
              />
            </>
          )}
        </div>
      </Dialog>

      {/* Tunnel ingress address */}
      <Dialog
        open={ingressAgent !== null}
        onClose={() => setIngressAgent(null)}
        size="md"
        title={t('pages.agents.tunnelIngressTitle')}
        description={ingressAgent?.hostname}
        footer={
          <>
            <Button variant="ghost" onClick={() => setIngressAgent(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              loading={saveIngress.isPending}
              onClick={() =>
                ingressAgent &&
                saveIngress.mutate({ id: ingressAgent.id, value: ingressValue.trim() })
              }
            >
              {t('common.save')}
            </Button>
          </>
        }
      >
        <Input
          label={t('pages.agents.tunnelIngress')}
          value={ingressValue}
          autoFocus
          placeholder={t('pages.agents.tunnelIngressPlaceholder')}
          hint={t('pages.agents.tunnelIngressHint')}
          onChange={(e) => setIngressValue(e.target.value)}
        />
      </Dialog>

      {/* Rename / display name */}
      <Dialog
        open={renameAgent !== null}
        onClose={() => setRenameAgent(null)}
        size="md"
        title={t('pages.agents.renameTitle')}
        description={renameAgent?.hostname}
        footer={
          <>
            <Button variant="ghost" onClick={() => setRenameAgent(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              loading={rename.isPending}
              onClick={() =>
                renameAgent && rename.mutate({ id: renameAgent.id, value: renameValue.trim() })
              }
            >
              {t('common.save')}
            </Button>
          </>
        }
      >
        <Input
          label={t('pages.agents.displayNameLabel')}
          value={renameValue}
          autoFocus
          maxLength={100}
          disabled={rename.isPending}
          placeholder={renameAgent?.hostname}
          hint={t('pages.agents.displayNameHint')}
          onChange={(e) => setRenameValue(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && renameAgent && !rename.isPending) {
              rename.mutate({ id: renameAgent.id, value: renameValue.trim() })
            }
          }}
        />
      </Dialog>
    </div>
  )
}

/** One of the ready-to-paste enrolment commands, with its own copy button. */
function CommandBlock({
  caption,
  command,
  onCopy,
}: {
  caption: string
  command: string
  onCopy: (value: string) => void
}) {
  const { t } = useTranslation()
  return (
    <div>
      <div className="mb-1.5 flex items-center justify-between gap-2">
        <span className="text-xs text-fg-subtle">{caption}</span>
        <Button
          size="sm"
          variant="ghost"
          aria-label={`${t('pages.agents.copy')}: ${caption}`}
          icon={<Copy weight="duotone" className="h-3.5 w-3.5" />}
          onClick={() => onCopy(command)}
        >
          {t('pages.agents.copy')}
        </Button>
      </div>
      <pre className="pw-mono break-all whitespace-pre-wrap rounded-md border border-line bg-recessed px-3 py-2 text-xs text-fg">{command}</pre>
    </div>
  )
}

function MetricTile({
  icon,
  label,
  value,
}: {
  icon: ReactNode
  label: string
  value: string
}) {
  return (
    <div className="rounded-lg border border-line bg-recessed px-3 py-2.5">
      <span className="flex items-center gap-1.5 text-[11px] text-fg-subtle">
        {icon}
        {label}
      </span>
      <p className="mt-1 truncate text-sm font-medium text-fg-strong">{value}</p>
    </div>
  )
}

function DetailRow({
  label,
  value,
  mono,
  title,
}: {
  label: string
  /** A plain string, or a small inline control (the tunnel ingress editor). */
  value: ReactNode
  mono?: boolean
  title?: string
}) {
  const text = value === null || value === undefined || value === '' ? '—' : value
  return (
    <div className="flex min-w-0 items-baseline justify-between gap-3 border-b border-line/60 pb-1.5">
      <dt className="shrink-0 text-xs text-fg-subtle">{label}</dt>
      <dd
        className={cn('min-w-0 truncate text-right text-[13px] text-fg', mono && 'pw-mono text-xs')}
        title={title}
      >
        {text}
      </dd>
    </div>
  )
}

export default AgentsPage
