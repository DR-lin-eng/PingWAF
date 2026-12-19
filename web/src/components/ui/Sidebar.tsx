import { NavLink } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import {
  House,
  Pulse,
  Globe,
  Lock,
  ChartLine,
  List,
  Desktop,
  Gear,
  FunnelSimple,
  Prohibit,
  UserCircle,
  ShieldCheck,
  Key,
  FlowArrow,
  Bell,
  ClockCounterClockwise,
  type Icon,
} from '@phosphor-icons/react'
import { cn } from '@/lib/utils'
import { useAuthStore } from '@/stores/authStore'

interface NavLeaf {
  to: string
  labelKey: string
  icon: Icon
}

interface NavGroup {
  labelKey: string
  items: NavLeaf[]
}

export interface SidebarProps {
  collapsed: boolean
  onNavigate?: () => void
}

/** Top-level routes gated by `RequireAdmin` in the router — never rendered. */
const ADMIN_ONLY_PATHS = new Set([
  '/lifecycle',
  '/config-versions',
  '/admin-auth',
  '/site-auth',
])

/**
 * Global navigation only. Site-scoped surfaces (basic, protection,
 * rate limiting, bot, access control, caching) live in the site detail
 * page's tab bar — the sidebar never duplicates them.
 */
export function Sidebar({ collapsed, onNavigate }: SidebarProps) {
  const { t } = useTranslation()
  // Must mirror router/index.tsx's RequireAdmin: hidden, not merely blocked.
  const isAdmin = useAuthStore((s) => s.user?.role) === 'admin'

  // Static grouping. SSL/TLS and traffic remain the *global* surfaces; each
  // site's own certificates and traffic live in that site's tab bar.
  const groups: NavGroup[] = [
    {
      labelKey: 'nav.group.overview',
      items: [
        { to: '/dashboard', labelKey: 'nav.dashboard', icon: House },
        { to: '/defense', labelKey: 'nav.defense', icon: Pulse },
      ],
    },
    {
      labelKey: 'nav.group.trafficLogs',
      items: [
        { to: '/traffic', labelKey: 'nav.traffic', icon: ChartLine },
        { to: '/logs', labelKey: 'nav.logs', icon: List },
        { to: '/lifecycle', labelKey: 'nav.lifecycle', icon: FlowArrow },
      ],
    },
    {
      labelKey: 'nav.group.securityAssets',
      items: [
        { to: '/sites', labelKey: 'nav.sites', icon: Globe },
        { to: '/site-auth', labelKey: 'nav.siteAuth', icon: ShieldCheck },
        { to: '/ip-groups', labelKey: 'nav.ipGroups', icon: FunnelSimple },
        { to: '/blocked-ips', labelKey: 'nav.blockedIps', icon: Prohibit },
        { to: '/ssl', labelKey: 'nav.ssl', icon: Lock },
      ],
    },
    {
      labelKey: 'nav.group.platform',
      items: [
        { to: '/agents', labelKey: 'nav.agents', icon: Desktop },
        { to: '/notifications', labelKey: 'nav.notifications', icon: Bell },
        {
          to: '/config-versions',
          labelKey: 'nav.configVersions',
          icon: ClockCounterClockwise,
        },
        { to: '/admin-auth', labelKey: 'nav.adminAuth', icon: UserCircle },
        { to: '/api-keys', labelKey: 'nav.apiKeys', icon: Key },
        { to: '/settings', labelKey: 'nav.settings', icon: Gear },
      ],
    },
  ]

  const linkBase =
    'group relative flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors duration-150'
  const linkIdle = 'text-fg-subtle hover:bg-recessed hover:text-fg'
  // Active state: the label uses the readable brand token (the orange itself is
  // only ~2.6:1 on white) plus a 2px brand indicator bar on the leading edge.
  const linkActive =
    'bg-brand-soft text-fg-brand-strong before:absolute before:left-0 before:top-1/2 before:h-5 before:w-0.5 before:-translate-y-1/2 before:rounded-full before:bg-brand before:content-[\'\']'

  const renderLeaf = (entry: NavLeaf) => {
    const IconCmp = entry.icon
    return (
      <NavLink
        key={entry.labelKey}
        to={entry.to}
        onClick={() => onNavigate?.()}
        title={collapsed ? t(entry.labelKey) : undefined}
        className={({ isActive }) =>
          cn(
            linkBase,
            isActive ? linkActive : linkIdle,
            collapsed && 'justify-center px-0',
          )
        }
      >
        <IconCmp weight="duotone" className="h-5 w-5 shrink-0" />
        {!collapsed && <span className="truncate">{t(entry.labelKey)}</span>}
      </NavLink>
    )
  }

  return (
    <nav className="flex h-full flex-col gap-3 overflow-y-auto px-2 py-3">
      {groups.map((group) => {
        const items = group.items.filter(
          (item) => isAdmin || !ADMIN_ONLY_PATHS.has(item.to),
        )
        if (items.length === 0) return null
        return (
          <div key={group.labelKey} className="flex flex-col gap-0.5">
            {!collapsed && (
              <p className="px-3 pb-1 text-xs font-semibold uppercase tracking-[0.04em] text-fg-subtle">
                {t(group.labelKey)}
              </p>
            )}
            {items.map(renderLeaf)}
          </div>
        )
      })}
    </nav>
  )
}
