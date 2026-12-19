import { useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { ArrowClockwise, UploadSimple, Trash } from '@phosphor-icons/react'
import { geoDbApi, type DbKind, type GeoDatabase } from '@/api/defenseData'
import { Card, CardHeader, CardBody } from '@/components/ui/Card'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Switch } from '@/components/ui/Switch'
import { ConfirmDialog } from '@/components/ui/ConfirmDialog'
import { useToast } from '@/components/ui/Toast'
import { formatDateTime } from '@/lib/format'

function DatabaseRow({ kind }: { kind: DbKind }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const toast = useToast()
  const input = useRef<HTMLInputElement>(null)
  const [confirm, setConfirm] = useState(false)
  const [upload, setUpload] = useState<File | null>(null)
  const key = ['geo-database', kind]
  const db = useQuery({ queryKey: key, queryFn: () => geoDbApi.show(kind), refetchInterval: 30_000 })
  const action = useMutation({
    mutationFn: (run: () => Promise<GeoDatabase>) => run(),
    onSuccess: (result) => {
      client.setQueryData(key, result)
      toast.success(t('geoDb.updated'))
      setConfirm(false)
      setUpload(null)
    },
    onSettled: () => { void client.invalidateQueries({ queryKey: key }) },
    onError: (error) => toast.error(error.message),
  })
  const data = db.data
  const locked = data?.path_from_env || action.isPending || !data
  const pinned = data?.manual || data?.path_from_env
  const title = t('geoDb.' + kind)
  const close = () => { setUpload(null); setConfirm(false) }
  return (
    <div className="flex min-w-0 flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <h4 className="font-medium text-fg-strong">{title}</h4>
        {data && <Badge dot tone={data.active ? 'success' : 'neutral'}>
          {data.active ? data.database_type : t('geoDb.missing')}
        </Badge>}
        {pinned && <Badge>{t(data?.path_from_env ? 'geoDb.env' : 'geoDb.uploaded')}</Badge>}
        {data?.active && <Badge tone={data.edges_online && data.edges_online === data.edges_synced ? 'success' : 'warning'}>
          {t('geoDb.coverage', { synced: data.edges_synced, total: data.edges_online })}
        </Badge>}
        <Switch className="ml-auto" label={t('geoDb.auto')} checked={data?.auto_update ?? false}
          disabled={locked || pinned} onCheckedChange={(on) => action.mutate(() => geoDbApi.configure(kind, on))} />
      </div>
      {data && (
        <dl className="grid gap-3 text-xs sm:grid-cols-3">
          {[
            [t('geoDb.built'), formatDateTime(data.build_time)],
            [t('geoDb.checked'), formatDateTime(data.last_checked)],
            ['SHA-256', data.sha256?.slice(0, 16) ?? '—'],
          ].map(([name, value]) => <div key={name}>
            <dt className="text-fg-subtle">{name}</dt>
            <dd title={name === 'SHA-256' ? data.sha256 ?? '' : undefined} className="mt-1 font-medium tabular-nums">{value}</dd>
          </div>)}
        </dl>
      )}
      {(db.error || data?.last_sync_error || data?.error) && (
        <p role="alert" className="break-words text-xs text-fg-danger">{db.error?.message ?? data?.last_sync_error ?? data?.error}</p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button variant="secondary" size="sm" disabled={locked || pinned} loading={action.isPending}
          icon={<ArrowClockwise />} onClick={() => action.mutate(() => geoDbApi.sync(kind))}>{t('geoDb.sync')}</Button>
        <Button variant="secondary" size="sm" disabled={locked} icon={<UploadSimple />}
          onClick={() => input.current?.click()}>{t('geoDb.upload')}</Button>
        <input type="file" accept=".mmdb" hidden ref={input} aria-label={title}
          onChange={(e) => {
            const file = e.target.files?.[0]
            e.target.value = ''
            if (!file) return
            if (!file.size || file.size > 64 * 1024 * 1024) return toast.error(t('geoDb.size'))
            setUpload(file)
          }} />
        {data?.configured && !data.path_from_env && <Button variant="ghost" size="sm" disabled={locked}
          onClick={() => setConfirm(true)} icon={<Trash />}>{t('common.delete')}</Button>}
      </div>
      <ConfirmDialog open={confirm || !!upload} onClose={close} loading={action.isPending}
        title={title} tone={upload ? 'primary' : 'danger'}
        description={upload ? t('geoDb.replace', { name: upload.name }) : t('geoDb.remove')}
        onConfirm={() => action.mutate(() => upload ? geoDbApi.upload(kind, upload) : geoDbApi.remove(kind))} />
    </div>
  )
}

export function GeoDatabases() {
  const { t } = useTranslation()
  return (
    <Card>
      <CardHeader title={t('geoDb.title')} description={t('geoDb.description')} />
      <CardBody className="flex flex-col gap-5">
        <DatabaseRow kind="asn" />
        <hr className="border-line" />
        <DatabaseRow kind="country" />
        <p className="text-xs text-fg-subtle">
          {t('geoDb.attribution')}{' '}
          <a className="text-brand hover:underline" href="https://github.com/P3TERX/GeoLite.mmdb" target="_blank" rel="noreferrer">P3TERX/GeoLite.mmdb</a>
          {' · '}
          <a className="text-brand hover:underline" href="https://www.maxmind.com/en/geolite2/eula" target="_blank" rel="noreferrer">MaxMind GeoLite2 EULA</a>
        </p>
      </CardBody>
    </Card>
  )
}
