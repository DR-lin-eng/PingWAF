import { useTranslation } from 'react-i18next'
import { PageHeader } from '@/components/PageHeader'
import { ApiKeysCard } from '@/components/account/ApiKeysCard'
import { useCanWrite } from '@/hooks'

/** API credentials for agents and integrations. */
export function ApiKeysPage() {
  const { t } = useTranslation()
  const canWrite = useCanWrite()
  return (
    <div className="animate-slide-up">
      <PageHeader
        title={t('pages.apiKeys.title')}
        description={t('pages.apiKeys.description')}
      />
      <div className="space-y-4">
        <ApiKeysCard canWrite={canWrite} />
      </div>
    </div>
  )
}

export default ApiKeysPage
