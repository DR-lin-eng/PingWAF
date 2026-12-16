import { useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { PageHeader } from '@/components/PageHeader'
import { Tabs } from '@/components/ui/Tabs'
import { UsersAdminCard } from '@/components/account/UsersAdminCard'
import { ConsoleOidcProvidersCard } from '@/components/account/ConsoleOidcProvidersCard'
import { ConsoleLoginPolicyCard } from '@/components/account/ConsoleLoginPolicyCard'
import { useCanWrite } from '@/hooks'

type Tab = 'users' | 'providers' | 'policy'

function parseTab(value: string | null): Tab {
  return value === 'providers' || value === 'policy' ? value : 'users'
}

/** Console authentication: accounts, console-only OIDC and the login policy. */
export function AdminAuthPage() {
  const { t } = useTranslation()
  const canWrite = useCanWrite()
  const [searchParams, setSearchParams] = useSearchParams()
  const tab = parseTab(searchParams.get('tab'))

  const setTab = (next: string) => {
    const params = new URLSearchParams(searchParams)
    params.set('tab', next)
    setSearchParams(params, { replace: true })
  }

  return (
    <div className="animate-slide-up">
      <PageHeader
        title={t('pages.adminAuth.title')}
        description={t('pages.adminAuth.description')}
      />
      <Tabs
        variant="pill"
        className="mb-5"
        value={tab}
        onChange={setTab}
        items={[
          { value: 'users', label: t('pages.consoleAuth.tabUsers') },
          { value: 'providers', label: t('pages.consoleAuth.tabProviders') },
          { value: 'policy', label: t('pages.consoleAuth.tabPolicy') },
        ]}
      />
      {tab === 'users' && (
        <div className="space-y-4">
          <UsersAdminCard />
        </div>
      )}
      {tab === 'providers' && (
        <div className="space-y-4">
          <ConsoleOidcProvidersCard canWrite={canWrite} />
        </div>
      )}
      {tab === 'policy' && (
        <div className="space-y-4">
          <ConsoleLoginPolicyCard />
        </div>
      )}
    </div>
  )
}

export default AdminAuthPage
