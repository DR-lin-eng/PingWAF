import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { formatDateTime, formatNumber } from '@/lib/format'
import type { GlobalBlockedIp } from '@/api/types'

interface Props {
  items: GlobalBlockedIp[]
  canWrite: boolean
  busy: boolean
  unblock: (row: GlobalBlockedIp) => void
  selection?: {
    checked: (row: GlobalBlockedIp) => boolean
    toggle: (row: GlobalBlockedIp) => void
    all: boolean
    toggleAll: () => void
  }
}

/** The mobile view keeps the address, expiry and unblock action together. */
export function BlockedCards({ items, canWrite, busy, unblock, selection }: Props) {
  const { t } = useTranslation()
  return (
    <div className="space-y-3 md:hidden">
      {canWrite && selection && (
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={selection.all} disabled={busy} onChange={selection.toggleAll} />
          {t('common.batch.selectAll')}
        </label>
      )}
      {items.map(row => (
        <article key={row.site_id + row.ip} className="rounded-lg border border-line p-3">
          <div className="flex items-start gap-2">
            {canWrite && selection && <input type="checkbox" aria-label={row.ip}
              checked={selection.checked(row)} disabled={busy} className="mt-1 shrink-0"
              onChange={() => selection.toggle(row)} />}
            <strong className="pw-mono break-all text-sm text-fg-strong">{row.ip}</strong>
            {row.kind === 'cidr' && <Badge size="sm" tone="warning">CIDR</Badge>}
          </div>
          {selection && <Link to={'/sites/' + row.site_id + '/security/access'}
            className="mt-1 block break-all text-xs text-fg-brand-strong">{row.site_name}</Link>}
          {row.reason && <p className="my-2 break-words text-xs text-fg-subtle">{row.reason}</p>}
          <dl className="my-3 space-y-1.5 text-xs">
            {[
              ['colBlockedAt', formatDateTime(row.blocked_at)],
              ['colExpiresAt', row.expires_at ? formatDateTime(row.expires_at) : t('pages.blockedIps.permanent')],
              ['colLastAttack', formatDateTime(row.last_attack_at)],
              ['colAttacks', formatNumber(row.attack_count)],
              ['colAgents', formatNumber(row.agent_count)],
            ].map(([key, value]) => <div key={key} className="flex flex-wrap justify-between gap-1">
              <dt className="text-fg-subtle">{t('pages.blockedIps.' + key)}</dt>
              <dd className="font-medium tabular-nums">{value}</dd>
            </div>)}
          </dl>
          {canWrite && <Button fullWidth size="sm" disabled={busy} onClick={() => unblock(row)}>
            {t('pages.blockedIps.unblock')}
          </Button>}
        </article>
      ))}
    </div>
  )
}
