import { describe, expect, it } from 'vitest'
import { emptySnapshot } from './types'
import { dnsFinding, serviceFinding, troubleshootingEvidence } from './troubleshooting'

describe('troubleshooting evidence', () => {
  const snap = { ...emptySnapshot(), connected: true, kernel_running: true, system_proxy: true }

  it('uses takeover flags independently of an empty connection list', () => {
    expect(troubleshootingEvidence(snap, false, {}).takeover).toContain('系统代理已开启')
    expect(troubleshootingEvidence(snap, false, {}).records).toContain('无法判断')
    expect(troubleshootingEvidence({ ...snap, system_proxy: false, tun_wanted: true }, false, {}).takeover).toContain('均未开启')
    expect(troubleshootingEvidence({ ...snap, platform: 'android', vpn: true }, false, {}).takeover).toBe('VPN 已连接')
    expect(troubleshootingEvidence({ ...snap, platform: 'ios', packet_session_state: 'unknown' }, false, {}).takeover).toContain('无法判断')
  })

  it('acknowledges filtering, muted logs and unavailable platform data', () => {
    const live = { ...snap, connection_total: 5 }
    expect(troubleshootingEvidence(live, true, {}).records).toContain('筛选')
    expect(troubleshootingEvidence({ ...live, settings: { ...snap.settings, log_level: 'silent' } }, false, {}).records).toContain('无法判断')
    expect(troubleshootingEvidence({ ...live, connections_error: 'unsupported' }, false, {}).records).toContain('无法判断')
    expect(troubleshootingEvidence({ ...live, packet_controller_ready: false }, false, {}).records).toContain('无法判断')
    expect(troubleshootingEvidence(live, false, {}).records).toContain('5 个活动连接')
  })

  it('distinguishes DNS refusal, missing A records and failed service checks', () => {
    const answer = { name: 'example.test', qtype: 'A', status: 0, answers: [], error: null, elapsed_ms: 8 }
    expect(dnsFinding(answer)).toBe('empty')
    expect(dnsFinding({ ...answer, status: 5 })).toBe('failed')
    expect(dnsFinding({ ...answer, answers: [{ type: 'A', value: '192.0.2.1', ttl: 60 }] })).toBe('ok')
    expect(serviceFinding([])).toBe('unknown')
    expect(serviceFinding([{ id: 'a', name: 'a', region: null, elapsed_ms: 0, status: 'failed', reason: 'timeout' }])).toBe('failed')
  })
})
