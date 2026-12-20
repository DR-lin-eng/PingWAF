import { Circuitry } from '@phosphor-icons/react'
import { useTranslation } from 'react-i18next'
import type { UpdateWafSettingsRequest, WafSettings } from '@/api/types'
import { Switch } from '@/components/ui/Switch'
import { cn } from '@/lib/utils'

type Props = {
  settings: WafSettings
  canWrite: boolean
  pending: boolean
  onSave: (patch: UpdateWafSettingsRequest) => void
}

export function LlmGatewayCard({ settings, canWrite, pending, onSave }: Props) {
  const { t } = useTranslation()
  const enabled = settings.llm_gateway_enabled
  const nodes = settings.llm_gateway_nodes
  const outdated = enabled === undefined
  const mixed = nodes && nodes.supported < nodes.reporting
  const syncing = nodes && nodes.enabled !== (enabled ? nodes.supported : 0)

  return (
    <section
      aria-label={t('llmGateway.title')}
      className={cn(
        'mt-3 rounded-lg border bg-elevated px-4 py-3',
        enabled ? 'border-brand/50' : 'border-line',
      )}
    >
      <div className="flex items-start gap-3">
        <span className={cn(
          'flex h-10 w-10 shrink-0 items-center justify-center rounded-lg',
          enabled ? 'bg-brand-soft text-fg-brand-strong' : 'bg-recessed text-fg-subtle',
        )}>
          <Circuitry weight="duotone" className="h-5 w-5" aria-hidden />
        </span>
        <div className="min-w-0 flex-1">
          <h3 className="text-sm font-semibold text-fg-strong">{t('llmGateway.title')}</h3>
          <p className="mt-1 text-[13px] leading-5 text-fg-subtle">{t('llmGateway.hint')}</p>
        </div>
        <Switch
          size="md"
          aria-label={t('llmGateway.title')}
          checked={enabled ?? false}
          disabled={outdated || !canWrite || pending}
          onCheckedChange={(next) => onSave({
            llm_gateway_enabled: next,
            llm_gateway_if_updated_at: settings.updated_at,
          })}
        />
      </div>
      <div className="mt-2 space-y-2 text-xs leading-5 sm:pl-[52px]">
        <details>
          <summary className="cursor-pointer text-fg-brand-strong">{t('llmGateway.scope')}</summary>
          <div className="mt-2 space-y-1 text-fg-subtle">
            <p>{t('llmGateway.providers')}</p>
            <div className="flex flex-wrap gap-1.5">
              {['/v1/responses', '/v1/chat/completions', '/v1/messages', '/v1/embeddings',
                '/v1beta/models/{model}:streamGenerateContent', '/api/chat'].map((route) => (
                <code key={route} className="break-all rounded bg-recessed px-1.5">{route}</code>
              ))}
            </div>
            <p>{t('llmGateway.policy')}</p>
            <p>{t('llmGateway.privacy')}</p>
          </div>
        </details>
        <div role="status" className={outdated || mixed || syncing ? 'text-fg-warning' : 'text-fg-subtle'}>
          {outdated ? t('llmGateway.upgradeServer') : !nodes?.reporting ? t('llmGateway.noReports') : (
            <>
              {t('llmGateway.coverage', { enabled: nodes.enabled, reporting: nodes.reporting })}
              {mixed && <> · {t('llmGateway.upgrade', { legacy: nodes.reporting - nodes.supported })}</>}
              {syncing && <> · {t('llmGateway.syncing')}</>}
            </>
          )}
        </div>
      </div>
    </section>
  )
}
