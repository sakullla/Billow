import { computed } from 'vue'
import { formatClock, formatDate, formatRelative } from './format'
import { tr } from './i18n'
import type { ProfileUpdateState, Store } from './store'
import type { ProfileItem } from './types'

export function failureKind(reason: string) {
  if (/覆写|override/i.test(reason)) return 'override'
  if (/\bage\b|解密|私钥|decrypt|private key/i.test(reason)) return 'key'
  if (/\b(?:401|403)\b|鉴权|认证|unauthori[sz]ed|forbidden/i.test(reason)) return 'auth'
  if (/热加载|重载|重新加载|reload/i.test(reason)) return 'reload'
  if (/网络|超时|断网|DNS|timeout|timed out|offline|network|HTTP 5\d\d/i.test(reason)) return 'network'
  if (/格式|内容无效|配置无法应用|解析失败|订阅链接不可用|yaml|invalid (?:content|config|format)|could not be applied/i.test(reason)) return 'format'
  return 'other'
}

function recoveryAction(reason: string, hasKey: boolean) {
  switch (failureKind(reason)) {
    case 'auth': return { action: 'edit', label: tr('检查订阅凭据') } as const
    case 'format': return { action: 'edit', label: tr('检查订阅地址') } as const
    case 'key': return { action: 'key', label: hasKey ? tr('更换私钥') : tr('填写私钥') } as const
    case 'override': return { action: 'override', label: tr('修改覆写') } as const
    case 'reload': return { action: 'logs', label: tr('查看重载日志') } as const
    default: return { action: 'retry', label: tr('重试') } as const
  }
}

function timestamp(ms: number | null) {
  return ms ? `${formatDate(ms / 1000)} ${formatClock(ms)}` : tr('从未')
}

export function profileRecovery(profile: ProfileItem, update?: ProfileUpdateState) {
  // Polls can contain either an older response or a newer automatic/tray refresh.
  const latest = update?.attemptedMs != null && update.attemptedMs < (profile.updated_ms ?? 0) ? undefined : update
  const newerSuccess = latest?.state === 'success' && latest.attemptedMs != null
    && latest.attemptedMs > (profile.updated_ms ?? 0)
  const snapshotReason = profile.failure ?? profile.refresh_failure ?? null
  const reason = newerSuccess ? null : latest?.state === 'failure' ? latest.reason ?? snapshotReason : snapshotReason
  const attempted = latest?.attemptedMs ?? profile.updated_ms
  const success = newerSuccess ? attempted : profile.last_success_ms
  const hasContent = newerSuccess || (profile.has_content ?? !!success)
  const version = !hasContent ? tr('尚无可用版本')
    : !success ? (profile.current ? tr('仍在使用本地缓存的配置') : tr('已保留本地缓存的配置，当前未选用'))
      : profile.current ? tr('仍在使用上次成功的配置') : tr('已保留上次成功的配置，当前未选用')
  const lastSuccess = !success && hasContent ? tr('时间未知') : reason ? timestamp(success) : formatRelative(success)
  return {
    reason,
    version,
    attempt: tr('最近尝试 {0}', { 0: timestamp(attempted) }),
    success: tr('上次成功 {0}', { 0: lastSuccess }),
    ...recoveryAction(reason ?? '', profile.age_recipients.length > 0),
  }
}

export function useProfileRecovery(store: Store) {
  return computed(() => Object.fromEntries(store.snapshot.value.profiles.map((profile) => [
    profile.id, profileRecovery(profile, store.profileUpdates[profile.id]),
  ])))
}

// Home unmounts when the profile editor opens. Only carry the target ID, never credentials.
const editRequests = new WeakMap<Store, { id: string; focusAge: boolean }>()

export function requestProfileEdit(store: Store, id: string, focusAge: boolean) {
  editRequests.set(store, { id, focusAge })
  store.go('profiles')
}

export function takeProfileEdit(store: Store) {
  const request = editRequests.get(store)
  editRequests.delete(store)
  return request
}
