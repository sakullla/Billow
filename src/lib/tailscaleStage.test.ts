import { describe, expect, it } from 'vitest'
import {
  listTailscaleNodes,
  pickTailscaleNode,
  tailscaleStage,
  tailscaleSummary,
  type TailscaleNodeEntry,
  type TailscaleStageInput,
} from './tailscaleStage'
import { normalizeSnapshot, type CustomNode, type Snapshot } from './types'

function customNode(name: string, opts: { enabled?: boolean; key?: boolean } = {}): CustomNode {
  const yaml = [`name: ${name}`, 'type: tailscale', 'hostname: billow', opts.key === false ? '' : 'auth-key: tskey-x', 'udp: true']
    .filter(Boolean)
    .join('\n')
  return {
    id: `id-${name}`,
    name,
    protocol: 'tailscale',
    enabled: opts.enabled ?? true,
    note: '',
    raw_yaml: yaml,
    dialer: { kind: 'direct' },
  } as unknown as CustomNode
}

function entry(partial: Partial<TailscaleNodeEntry> = {}, key = true): TailscaleNodeEntry {
  const node = customNode(partial.name ?? 'Office', { key })
  return {
    name: 'Office',
    runtimeName: 'Office',
    source: 'custom',
    enabled: true,
    inRuntime: true,
    customNode: node,
    meta: { hostname: 'billow', controlUrl: '', controlHost: '', hasAuthKey: key, acceptRoutes: false, exitNode: '', ephemeral: false },
    ...partial,
  }
}

const base: TailscaleStageInput = { engine: 'rust', kernelRunning: true, node: entry(), hasActiveProfile: true }
const stage = (patch: Partial<TailscaleStageInput>) => tailscaleStage({ ...base, ...patch })

describe('tailscaleStage (ADR-1)', () => {
  it('offers 新建 when no node exists', () => {
    const s = stage({ node: null })
    expect([s.stage, s.label, s.tone]).toEqual(['none', '未配置', 'neutral'])
    expect(s.primary).toEqual({ id: 'create', label: '新建 Tailscale 节点' })
  })

  it('asks to enable a disabled custom node', () => {
    const s = stage({ node: entry({ enabled: false, inRuntime: false, runtimeName: '' }) })
    expect([s.stage, s.label, s.primary?.id]).toEqual(['disabled', '已停用', 'enable'])
  })

  it('distinguishes no profile from overlay off when the node is not in the runtime', () => {
    const notIn = entry({ inRuntime: false, runtimeName: '' })
    const noProfile = stage({ node: notIn, hasActiveProfile: false })
    expect([noProfile.stage, noProfile.detail, noProfile.primary?.id]).toEqual(['not-in-runtime', 'no-profile', 'use-standalone'])
    const notOverlaid = stage({ node: notIn, hasActiveProfile: true })
    expect([notOverlaid.stage, notOverlaid.detail, notOverlaid.primary?.id]).toEqual(['not-in-runtime', 'not-overlaid', 'overlay'])
    expect(notOverlaid.label).toBe('待接入')
  })

  it('checks the kernel for both engines and never reports 已配置', () => {
    for (const engine of ['mihomo', 'rust'] as const) {
      const s = stage({ engine, kernelRunning: false })
      expect([s.stage, s.label, s.primary]).toEqual(['kernel-stopped', '内核未运行', { id: 'start-kernel', label: '启动内核' }])
    }
    const all = [
      stage({ node: null }),
      stage({ engine: 'mihomo' }),
      stage({ engine: 'mihomo', kernelRunning: false }),
      stage({ phase: 'online' }),
      stage({ phase: 'idle' }),
    ]
    expect(all.map((s) => s.label)).not.toContain('已配置')
  })

  it('reports Mihomo as 已接入 once running, with managed routing as the next step until it is on', () => {
    const s = stage({ engine: 'mihomo' })
    expect([s.stage, s.label, s.tone]).toEqual(['mihomo-ready', '已接入', 'good'])
    expect(s.primary?.id).toBe('routing')
    expect(stage({ engine: 'mihomo', routingEnabled: true }).primary).toBeNull()
  })

  it('asks Mihomo users to add an auth key to a browser-auth custom node', () => {
    const s = stage({ engine: 'mihomo', node: entry({}, false) })
    expect([s.stage, s.primary?.id]).toEqual(['needs-key', 'edit'])
    // Rust supports browser sign-in, and profile nodes carry no editable meta.
    expect(stage({ engine: 'rust', node: entry({}, false), phase: 'idle' }).stage).toBe('idle')
    expect(stage({ engine: 'mihomo', node: entry({ source: 'profile', customNode: null, meta: null }) }).stage).toBe('mihomo-ready')
  })

  it('maps every Rust phase to the existing badge and single action', () => {
    expect(stage({ controllerReady: false })).toMatchObject({ stage: 'waiting-controller', primary: { id: 'refresh' } })
    expect(stage({ phase: 'online' })).toMatchObject({ stage: 'online', label: '已在线', tone: 'good', primary: { id: 'routing' } })
    expect(stage({ phase: 'online', routingEnabled: true }).primary).toEqual({ id: 'peers', label: '查看 Peer' })
    expect(stage({ phase: 'pending_auth' })).toMatchObject({ label: '待授权', primary: { id: 'check-auth', label: '确认授权' } })
    expect(stage({ phase: 'idle', loginPending: true }).stage).toBe('pending-auth')
    expect(stage({ phase: 'key_expired' })).toMatchObject({ stage: 'key-expired', label: '密钥过期', primary: { id: 'reauthorize' } })
    expect(stage({ phase: 'error' })).toMatchObject({ stage: 'error', label: '状态异常', tone: 'poor' })
    expect(stage({ phase: 'connecting' })).toMatchObject({ label: '连接中', primary: { label: '刷新状态' } })
    expect(stage({ phase: 'authorized' })).toMatchObject({ label: '已授权待连接', primary: { label: '连接 Tailnet' } })
    expect(stage({ phase: 'idle' })).toMatchObject({ label: '已配置密钥 · 待连接', primary: { label: '连接 Tailnet' } })
    expect(stage({ phase: 'idle', node: entry({}, false) }).label).toBe('待连接')
    // One tone per state across the app: idle is neutral like the node list badge and the phase pill.
    expect(stage({ phase: 'idle' }).tone).toBe('neutral')
    expect(stage({ phase: 'unregistered' })).toMatchObject({ stage: 'unauthorized', label: '未授权', primary: { label: '登录或检查授权' } })
    // An unread status is unknown, not unauthorized: neutral badge, refresh as the next step.
    expect(stage({ phase: null })).toMatchObject({ stage: 'checking', label: '待检查', tone: 'neutral', primary: { id: 'refresh' } })
    expect(stage({ phase: undefined }).stage).toBe('checking')
    expect(stage({ phase: null, loginPending: true }).stage).toBe('pending-auth')
  })
})

function snapshotWith(patch: Partial<Snapshot>, bypass = '', conflict = false): Snapshot {
  const snap = normalizeSnapshot({}) as Snapshot
  return {
    ...snap,
    active_id: 'p1',
    ...patch,
    settings: { ...snap.settings, system_proxy: { ...snap.settings.system_proxy, tailscale_bypass: bypass } },
    tailscale_routing_state: { ...snap.tailscale_routing_state, conflict_with_bypass: conflict },
  }
}

describe('node discovery and summary', () => {
  it('merges custom and profile Tailscale nodes and prefers the bound node', () => {
    const snap = snapshotWith({
      custom_nodes: { ...normalizeSnapshot({}).custom_nodes, overlay_enabled: true, nodes: [customNode('Office'), customNode('Lab', { enabled: false })] },
      node_catalog: [{ name: 'G', nodes: [{ name: 'Office · 自建', node_type: 'Tailscale' }, { name: 'Sub', node_type: 'tailscale' }] }] as never,
    })
    const nodes = listTailscaleNodes(snap)
    expect(nodes.map((n) => [n.name, n.runtimeName, n.source, n.inRuntime])).toEqual([
      ['Office', 'Office · 自建', 'custom', true],
      ['Lab', '', 'custom', false],
      ['Sub', 'Sub', 'profile', true],
    ])
    expect(pickTailscaleNode(nodes, ['Sub'])?.name).toBe('Sub')
    expect(pickTailscaleNode(nodes, ['missing'])?.name).toBe('Office')
    expect(pickTailscaleNode([], ['Office'])).toBeNull()
  })

  it('ranks conflict, then a usable node, then coexistence, then the remaining node stage', () => {
    const input = (snap: Snapshot) => ({ snap, engine: 'mihomo' as const, statuses: {}, coexistenceEditable: true })
    const empty = normalizeSnapshot({}).custom_nodes
    expect(tailscaleSummary(input(snapshotWith({}))).kind).toBe('none')
    expect(tailscaleSummary(input(snapshotWith({}, 'network')))).toMatchObject({ kind: 'coexist', label: '共存中', bypass: 'network' })
    const notOverlaid = snapshotWith({ custom_nodes: { ...empty, overlay_enabled: false, nodes: [customNode('Office')] } }, 'network')
    expect(tailscaleSummary(input(notOverlaid)).label).toBe('共存中')
    const overlaid = snapshotWith({ custom_nodes: { ...empty, overlay_enabled: true, nodes: [customNode('Office')] } }, 'network', true)
    expect(tailscaleSummary(input(overlaid))).toMatchObject({ kind: 'conflict', label: '规则冲突', tone: 'warn' })
    // Coexistence is ignored where it cannot be edited (single-VPN platforms).
    expect(tailscaleSummary({ ...input(overlaid), coexistenceEditable: false })).toMatchObject({ kind: 'kernel-stopped', label: '内核未运行' })
    const running = snapshotWith({ kernel_running: true, custom_nodes: { ...empty, overlay_enabled: true, nodes: [customNode('Office')] } })
    expect(tailscaleSummary(input(running)).label).toBe('已接入')
    expect(
      tailscaleSummary({ ...input(running), engine: 'rust', statuses: { Office: { phase: 'idle' } as never } }).label,
    ).toBe('待连接')
    // Rust kernel running with an empty status cache never claims 未授权.
    const unread = tailscaleSummary({ ...input(running), engine: 'rust', statuses: {} })
    expect(unread).toMatchObject({ kind: 'checking', label: '待检查', tone: 'neutral' })
    expect(
      tailscaleSummary({ ...input(running), engine: 'rust', statuses: { Office: { phase: 'unregistered' } as never } }),
    ).toMatchObject({ kind: 'unauthorized', label: '未授权', tone: 'warn' })
  })
})
