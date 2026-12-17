import { describe, expect, it } from 'vitest'
import { failureKind, profileRecovery } from './profileRecovery'
import { normalizeSnapshot, type ProfileItem } from './types'

const profile: ProfileItem = {
  id: 'p1', name: 'Example', kind: 'subscription', source: '', user_agent: '',
  current: true, failure: '订阅没有取回（HTTP 401）', override_text: '', override_error: null,
  used: null, total: null, expire: null, last_success_ms: 1700000000000,
  interval_hours: 0, updated_ms: 1700000060000, proxy_count: 4, age_recipients: [],
}

describe('subscription recovery', () => {
  it.each([
    ['订阅没有取回（HTTP 401）', 'auth', 'edit'],
    ['订阅没有取回（DNS 解析失败）', 'network', 'retry'],
    ['网络请求失败', 'network', 'retry'],
    ['HTTP 503', 'network', 'retry'],
    ['age 私钥无法解密该订阅', 'key', 'key'],
    ['配置无法应用', 'format', 'edit'],
    ['内核重载失败', 'reload', 'logs'],
    ['覆写格式错误', 'override', 'override'],
    ['Unexpected message', 'other', 'retry'],
  ])('offers a targeted action for %s', (failure, kind, action) => {
    expect(failureKind(failure)).toBe(kind)
    expect(profileRecovery({ ...profile, failure }).action).toBe(action)
  })

  it('distinguishes an active fallback from an inactive copy and a failed first download', () => {
    expect(profileRecovery(profile).version).toContain('仍在使用')
    expect(profileRecovery({ ...profile, current: false }).version).toContain('当前未选用')
    expect(profileRecovery({ ...profile, last_success_ms: null }).version).toBe('尚无可用版本')
  })

  it('uses the time of a thrown refresh error while preserving the previous success', () => {
    const before = profileRecovery(profile)
    const after = profileRecovery(profile, { state: 'failure', attemptedMs: 1700000120000, reason: '断网' })
    expect(after.attempt).not.toBe(before.attempt)
    expect(after.success).toBe(before.success)
    expect(after.action).toBe('retry')
  })

  it('ignores a failure from an older poll and still reports a subsequent failure', () => {
    const success = { state: 'success', reason: null, attemptedMs: 1700000120000 } as const
    expect(profileRecovery(profile, success).reason).toBeNull()
    expect(profileRecovery({ ...profile, updated_ms: 1700000180000 }, success).reason).toBe(profile.failure)
  })

  it('uses a newer background failure after an earlier manual failure', () => {
    const manual = { state: 'failure', attemptedMs: 1700000030000, reason: '断网' } as const
    const latest = profileRecovery(profile, manual)
    expect(latest.reason).toBe(profile.failure)
    expect(latest.action).toBe('edit')
    expect(latest.attempt).toBe(profileRecovery(profile).attempt)
  })

  it('recognizes restored content even when the last successful download is unknown', () => {
    const cached = normalizeSnapshot({ profiles: [{
      ...profile, has_content: true, last_success_ms: null, failure: null, refresh_failure: 'HTTP 401',
    }] }).profiles[0]!
    expect(profileRecovery(cached).reason).toBe('HTTP 401')
    expect(profileRecovery(cached).action).toBe('edit')
    expect(profileRecovery(cached).version).toContain('仍在使用本地缓存')
    expect(profileRecovery(cached).success).toContain('时间未知')
    expect(profileRecovery({ ...cached, current: false }).version).toContain('当前未选用')
    expect(profileRecovery({ ...profile, has_content: false }).version).toBe('尚无可用版本')
  })
})
