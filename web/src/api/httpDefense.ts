import type { WafMode } from './types'

export type HeaderCondition = 'present' | 'missing' | 'equals' | 'contains' | 'prefix'
export interface HeaderRule {
  name: string
  operator: HeaderCondition
  value: string
}

export interface BanWindow {
  mode: WafMode
  threshold: number
  window_secs: number
  duration_secs: number
}

export interface HttpDefense {
  requests?: {
    mode: WafMode
    method_policy: 'allow' | 'deny'
    methods: string[]
    content_types: string[]
  }
  headers?: {
    mode: WafMode
    rules: HeaderRule[]
  }
  challenge?: BanWindow & { unanswered_threshold: number }
  directory?: BanWindow & {
    distinct_paths: number
    ignore_static: boolean
    exclude_prefixes: string[]
  }
  errors?: {
    mode: WafMode
    include_success: boolean
  }
}

export interface DefenseNodes {
  reporting: number
  supported: number
}
