import { useTranslation } from 'react-i18next'
import type { UrlCcErrors, UrlCcRule } from '@/api/types'
import { Input } from '@/components/ui/Input'
import { PillMultiSelect } from '@/components/ui/MultiSelect'
import { Switch } from '@/components/ui/Switch'

interface Props {
  rule: UrlCcRule
  patch: (part: Partial<UrlCcRule>) => void
}

const commonCodes = [400, 401, 403, 404, 405, 410, 422, 429]
const fieldGrid = 'mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3'
const section = 'min-w-0 rounded-lg border border-line px-4 py-3'

function Count({ name, min = 1, max, value, change }: {
  name: string
  min?: number
  max: number
  value: number
  change: (value: number) => void
}) {
  const { t } = useTranslation()
  return (
    <Input type="number" min={min} max={max} step={1} label={t('urlCc.' + name)}
      value={Number.isNaN(value) ? '' : value}
      onChange={e => change(e.target.valueAsNumber)} />
  )
}

function ErrorControls({ limit, change }: { limit: UrlCcErrors; change: (limit: UrlCcErrors) => void }) {
  const { t } = useTranslation()
  const codes = limit.status_codes
  const setCodes = (next: number[]) => change({
    ...limit, status_codes: next, include_basic_auth: next.includes(401) && limit.include_basic_auth,
  })
  return (
    <div className="mt-3 flex flex-col gap-3">
      <PillMultiSelect label={t('urlCc.errorCodes')} min={1}
        options={[...new Set([...commonCodes, ...codes])].sort((a, b) => a - b)
          .map(code => ({ value: String(code), label: String(code) }))}
        value={codes.map(String)} onChange={values => setCodes(values.map(Number))} />
      <Switch size="sm" label={t('urlCc.basicErrors')} description={t('urlCc.basicErrorsHint')}
        checked={limit.include_basic_auth} disabled={!codes.includes(401)}
        onCheckedChange={include_basic_auth => change({ ...limit, include_basic_auth })} />
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Count name="errorThreshold" value={limit.threshold} max={100_000}
          change={threshold => change({ ...limit, threshold })} />
        <Count name="window" value={limit.window_secs} max={600}
          change={window_secs => change({ ...limit, window_secs })} />
        <Count name="cooldown" value={limit.cooldown_secs} max={3600}
          change={cooldown_secs => change({ ...limit, cooldown_secs })} />
      </div>
    </div>
  )
}

export function UrlCcAdmission({ rule, patch }: Props) {
  const { t } = useTranslation()
  const { ip_burst: burst, error_limit: errors, waiting_room: room } = rule
  return (
    <>
      <section className={section}>
        <Switch size="sm" label={t('urlCc.burst')} description={t('urlCc.burstHint')} checked={!!burst}
          onCheckedChange={on => patch({ ip_burst: on ? { requests: 20, window_secs: 5, cooldown_secs: 10 } : undefined })} />
        {burst && (
          <div className={fieldGrid}>
            <Count name="burstRequests" value={burst.requests} max={100_000}
              change={requests => patch({ ip_burst: { ...burst, requests } })} />
            <Count name="window" value={burst.window_secs} max={60}
              change={window_secs => patch({ ip_burst: { ...burst, window_secs } })} />
            <Count name="cooldown" value={burst.cooldown_secs} min={0} max={3600}
              change={cooldown_secs => patch({ ip_burst: { ...burst, cooldown_secs } })} />
          </div>
        )}
      </section>
      <section className={section}>
        <Switch size="sm" label={t('urlCc.errorLimit')} description={t('urlCc.errorHint')} checked={!!errors}
          onCheckedChange={on => patch({
            error_limit: on ? {
              status_codes: [401, 403], threshold: 10, window_secs: 60, cooldown_secs: 120, include_basic_auth: false,
            } : undefined,
          })} />
        {errors && <ErrorControls limit={errors} change={error_limit => patch({ error_limit })} />}
      </section>
      <section className={section}>
        <Switch size="sm" label={t('urlCc.room')} checked={!!room} disabled={!room && rule.method !== 'GET'}
          description={t(rule.method === 'GET' ? 'urlCc.roomHint' : 'urlCc.roomMethod')}
          onCheckedChange={on => patch({ waiting_room: on ? { active_ips: 100, idle_secs: 60, queue_size: 200 } : undefined })} />
        {room && (
          <div className={fieldGrid}>
            <Count name="activeCapacity" value={room.active_ips} max={4096}
              change={active_ips => patch({ waiting_room: { ...room, active_ips } })} />
            <Count name="idle" value={room.idle_secs} min={5} max={3600}
              change={idle_secs => patch({ waiting_room: { ...room, idle_secs } })} />
            <Count name="queueCapacity" value={room.queue_size} max={8192}
              change={queue_size => patch({ waiting_room: { ...room, queue_size } })} />
          </div>
        )}
      </section>
      {(burst || errors || room) && <p className="text-xs leading-relaxed text-fg-subtle">{t('urlCc.upgradeHint')}</p>}
    </>
  )
}
