import { parseTailscaleNodeMeta, type TailscaleNodeMeta } from './customNodeForm'
import { tr } from './i18n'
import type { CustomNode, KernelEngine, Snapshot, TailscaleStatus } from './types'

/**
 * Shared Tailscale readiness model (ADR-1). Every surface that summarizes
 * Tailscale — the workspace hero, the settings navigation pill, the phone
 * settings row, the Network pane jump row and the home row — derives its badge
 * and single next step from here, so "configured" never hides a node that is
 * not actually usable yet.
 */

export type TailscaleTone = 'good' | 'warn' | 'poor' | 'accent' | 'neutral'

export type TailscaleStageId =
  | 'none'
  | 'disabled'
  | 'not-in-runtime'
  | 'needs-key'
  | 'kernel-stopped'
  | 'mihomo-ready'
  | 'waiting-controller'
  | 'pending-auth'
  | 'key-expired'
  | 'error'
  | 'connecting'
  | 'authorized'
  | 'idle'
  | 'online'
  | 'checking'
  | 'unauthorized'

export type TailscalePrimaryId =
  | 'create'
  | 'enable'
  | 'use-standalone'
  | 'overlay'
  | 'edit'
  | 'start-kernel'
  | 'routing'
  | 'peers'
  | 'refresh'
  | 'check-auth'
  | 'reauthorize'
  | 'connect-tailnet'
  | 'login'

export interface TailscaleStage {
  stage: TailscaleStageId
  tone: TailscaleTone
  /** Badge text shown in the workspace hero. */
  label: string
  /** The one next step; null when the node is ready and nothing needs doing. */
  primary: { id: TailscalePrimaryId; label: string } | null
  /** Why the node is in this stage, in one sentence. */
  reason: string
  /** For `not-in-runtime`: whether a profile is missing or overlay is off. */
  detail?: 'no-profile' | 'not-overlaid'
}

/** One Tailscale node the workspace can act on: a custom node or a profile node in the runtime catalog. */
export interface TailscaleNodeEntry {
  name: string
  /** Name in the running config (custom nodes may carry a ` · 自建` suffix); empty when not in the runtime. */
  runtimeName: string
  source: 'custom' | 'profile'
  enabled: boolean
  inRuntime: boolean
  customNode: CustomNode | null
  meta: TailscaleNodeMeta | null
}

type NodeSnapshot = Pick<Snapshot, 'custom_nodes' | 'node_catalog' | 'active_id' | 'custom_profile_active'>

/** Custom Tailscale nodes plus Tailscale nodes found in the runtime catalog, without duplicates. */
export function listTailscaleNodes(snap: NodeSnapshot): TailscaleNodeEntry[] {
  const catalogNames = new Set<string>()
  for (const group of snap.node_catalog) {
    for (const item of group.nodes) {
      if (item.node_type.toLowerCase() === 'tailscale') catalogNames.add(item.name)
    }
  }
  const hasActiveProfile = Boolean(snap.active_id || snap.custom_profile_active)
  const customIncluded = snap.custom_profile_active || snap.custom_nodes.overlay_enabled
  const entries: TailscaleNodeEntry[] = []
  const covered = new Set<string>()
  for (const node of snap.custom_nodes.nodes) {
    if (node.protocol.toLowerCase() !== 'tailscale') continue
    const suffixed = `${node.name} · 自建`
    const direct = catalogNames.has(node.name)
    const withSuffix = catalogNames.has(suffixed)
    const inRuntime = node.enabled && (direct || withSuffix || (hasActiveProfile && customIncluded))
    const runtimeName = direct ? node.name : withSuffix ? suffixed : node.name
    if (inRuntime) covered.add(runtimeName)
    entries.push({
      name: node.name,
      runtimeName: inRuntime ? runtimeName : '',
      source: 'custom',
      enabled: node.enabled,
      inRuntime,
      customNode: node,
      meta: parseTailscaleNodeMeta(node.raw_yaml, node.name),
    })
  }
  for (const name of catalogNames) {
    if (covered.has(name)) continue
    entries.push({ name, runtimeName: name, source: 'profile', enabled: true, inRuntime: true, customNode: null, meta: null })
  }
  return entries
}

/** The node a summary describes: the first preferred name that exists, else the most usable node. */
export function pickTailscaleNode(nodes: readonly TailscaleNodeEntry[], preferred: readonly string[] = []): TailscaleNodeEntry | null {
  if (!nodes.length) return null
  for (const raw of preferred) {
    const name = raw.trim()
    if (!name) continue
    const match = nodes.find((item) => item.name === name || item.runtimeName === name)
    if (match) return match
  }
  return nodes.find((item) => item.inRuntime) ?? nodes.find((item) => item.enabled) ?? nodes[0]!
}

export interface TailscaleStageInput {
  engine: KernelEngine
  kernelRunning: boolean
  /** Apple Packet Tunnel controller readiness; `false` means still waiting. */
  controllerReady?: boolean | null
  node: TailscaleNodeEntry | null
  hasActiveProfile: boolean
  /**
   * Live Rust phase of the node, when known. `null`/absent means it has not
   * been read yet (the status cache is empty after every kernel start or stop),
   * which is reported as a neutral `checking` stage, never as 未授权.
   */
  phase?: TailscaleStatus['phase'] | null
  /** A browser login started in this session is waiting for confirmation. */
  loginPending?: boolean
  routingEnabled?: boolean
}

function readyPrimary(input: TailscaleStageInput, rust: boolean): TailscaleStage['primary'] {
  if (!input.routingEnabled) return { id: 'routing', label: tr('设置托管分流') }
  return rust ? { id: 'peers', label: tr('查看 Peer') } : null
}

/** Stage, badge and the single next step for the built-in node mode. */
export function tailscaleStage(input: TailscaleStageInput): TailscaleStage {
  const node = input.node
  if (!node) {
    return {
      stage: 'none',
      tone: 'neutral',
      label: tr('未配置'),
      primary: { id: 'create', label: tr('新建 Tailscale 节点') },
      reason: tr('无需手写 YAML，可视化创建节点并一键托管 Tailnet 分流与 MagicDNS。'),
    }
  }
  if (!node.enabled && node.customNode) {
    return {
      stage: 'disabled',
      tone: 'warn',
      label: tr('已停用'),
      primary: { id: 'enable', label: tr('启用节点') },
      reason: tr('该节点已保存但尚未启用，启用后即可加入代理配置。'),
    }
  }
  if (node.source === 'custom' && !node.inRuntime) {
    if (!input.hasActiveProfile) {
      return {
        stage: 'not-in-runtime',
        detail: 'no-profile',
        tone: 'warn',
        label: tr('待接入'),
        primary: { id: 'use-standalone', label: tr('使用纯自建模式') },
        reason: tr('尚未选择订阅配置，可一键切换为纯自建模式立即使用。'),
      }
    }
    return {
      stage: 'not-in-runtime',
      detail: 'not-overlaid',
      tone: 'warn',
      label: tr('待接入'),
      primary: { id: 'overlay', label: tr('叠加到当前订阅') },
      reason: tr('当前订阅未开启自建节点叠加，开启后该节点即生效。'),
    }
  }
  const rust = input.engine === 'rust'
  if (!rust && node.customNode && node.meta && !node.meta.hasAuthKey) {
    return {
      stage: 'needs-key',
      tone: 'warn',
      label: tr('待填写密钥'),
      primary: { id: 'edit', label: tr('填写入网密钥') },
      reason: tr('Mihomo 内核不支持浏览器授权，请为该节点填写入网密钥（auth-key），或切换到 Billow Rust 内核。'),
    }
  }
  if (!input.kernelRunning) {
    return {
      stage: 'kernel-stopped',
      tone: 'neutral',
      label: tr('内核未运行'),
      primary: { id: 'start-kernel', label: tr('启动内核') },
      reason: rust
        ? tr('启动 Rust 内核后即可进行浏览器授权、查看 Peer 拓扑与连通验证。')
        : tr('启动内核后节点与托管分流即生效。Mihomo 内核通过入网密钥认证，不提供浏览器授权与 Peer 拓扑。'),
    }
  }
  if (!rust) {
    return {
      stage: 'mihomo-ready',
      tone: 'good',
      label: tr('已接入'),
      primary: readyPrimary(input, false),
      reason: tr('节点已在运行配置中，通过入网密钥接入 Tailnet；托管分流、MagicDNS 与官方共存均可使用。'),
    }
  }
  if (input.controllerReady === false) {
    return {
      stage: 'waiting-controller',
      tone: 'neutral',
      label: tr('等待就绪'),
      primary: { id: 'refresh', label: tr('刷新状态') },
      reason: tr('正在等待 VPN 扩展的控制器就绪…'),
    }
  }
  const phase = input.phase ?? null
  if (phase === 'online') {
    return {
      stage: 'online',
      tone: 'good',
      label: tr('已在线'),
      primary: readyPrimary(input, true),
      reason: tr('设备已在线，可查看 Peer 拓扑并托管 Tailnet 分流。'),
    }
  }
  if (phase === 'pending_auth' || input.loginPending) {
    return {
      stage: 'pending-auth',
      tone: 'warn',
      label: tr('待授权'),
      primary: { id: 'check-auth', label: tr('确认授权') },
      reason: tr('请在浏览器完成设备审批，随后点击确认授权。'),
    }
  }
  if (phase === 'key_expired' || phase === 'error') {
    return {
      stage: phase === 'key_expired' ? 'key-expired' : 'error',
      tone: 'poor',
      label: phase === 'key_expired' ? tr('密钥过期') : tr('状态异常'),
      primary: { id: 'reauthorize', label: tr('重新授权') },
      reason: tr('设备认证已失效或控制面连接异常，请重新授权或重置设备身份。'),
    }
  }
  if (phase === 'connecting') {
    return {
      stage: 'connecting',
      tone: 'accent',
      label: tr('连接中'),
      primary: { id: 'refresh', label: tr('刷新状态') },
      reason: tr('正在建立 Tailnet 会话并同步网络映射与 DERP 连接…'),
    }
  }
  if (phase === 'authorized') {
    return {
      stage: 'authorized',
      tone: 'accent',
      label: tr('已授权待连接'),
      primary: { id: 'connect-tailnet', label: tr('连接 Tailnet') },
      reason: tr('设备已保存本地授权凭据，尚未建立 Tailnet 会话，点击即可连接并同步设备拓扑。'),
    }
  }
  if (phase === 'idle') {
    const hasAuthKey = Boolean(node.meta?.hasAuthKey)
    return {
      stage: 'idle',
      // Same neutral tone as the node list and the self-phase pill (one color per state).
      tone: 'neutral',
      label: hasAuthKey ? tr('已配置密钥 · 待连接') : tr('待连接'),
      primary: { id: 'connect-tailnet', label: tr('连接 Tailnet') },
      reason: hasAuthKey
        ? tr('已配置入网密钥但尚未建立 Tailnet 会话，点击即可连接并同步设备拓扑。')
        : tr('当前节点尚未建立 Tailnet 会话，点击即可连接并同步设备拓扑。'),
    }
  }
  if (phase === null) {
    return {
      stage: 'checking',
      tone: 'neutral',
      label: tr('待检查'),
      primary: { id: 'refresh', label: tr('刷新状态') },
      reason: tr('尚未读取到该节点的 Tailscale 状态，刷新后即可查看授权与连接情况。'),
    }
  }
  return {
    stage: 'unauthorized',
    tone: 'warn',
    label: tr('未授权'),
    primary: { id: 'login', label: tr('登录或检查授权') },
    reason: tr('点击发起浏览器授权，或在节点编辑中配置入网密钥。'),
  }
}

/** Short navigation label for a stage (badges in tabs and rows stay one or two words). */
function shortLabel(stage: TailscaleStage): string {
  if (stage.stage === 'idle') return tr('待连接')
  return stage.label
}

export interface TailscaleSummaryInput {
  snap: NodeSnapshot & Pick<Snapshot, 'kernel_running' | 'packet_controller_ready' | 'settings' | 'tailscale_routing_state'>
  engine: KernelEngine
  statuses: Readonly<Record<string, TailscaleStatus>>
  /** Whether coexistence bypass applies on this platform (desktop takeover or router panel). */
  coexistenceEditable: boolean
}

export interface TailscaleSummary {
  /** A built-in node stage, or the coexistence states. */
  kind: TailscaleStageId | 'coexist' | 'conflict'
  tone: TailscaleTone
  label: string
  /** Saved coexistence bypass (`network` or a single IPv4) when coexistence applies. */
  bypass: string
}

/**
 * One-line Tailscale status for navigation pills, the phone settings row and
 * jump rows: rule conflict first, then a built-in node that is in the running
 * config, then saved coexistence, then whatever the built-in node still needs.
 */
export function tailscaleSummary(input: TailscaleSummaryInput): TailscaleSummary {
  const { snap } = input
  const bypass = input.coexistenceEditable ? (snap.settings.system_proxy.tailscale_bypass || '').trim() : ''
  if (bypass && snap.tailscale_routing_state?.conflict_with_bypass) {
    return { kind: 'conflict', tone: 'warn', label: tr('规则冲突'), bypass }
  }
  const routing = snap.settings.tailscale_routing
  const nodes = listTailscaleNodes(snap)
  const node = pickTailscaleNode(nodes, [routing?.node_name ?? ''])
  const stage = tailscaleStage({
    engine: input.engine,
    kernelRunning: snap.kernel_running,
    controllerReady: snap.packet_controller_ready,
    node,
    hasActiveProfile: Boolean(snap.active_id || snap.custom_profile_active),
    phase: node?.runtimeName ? input.statuses[node.runtimeName]?.phase ?? null : null,
    routingEnabled: Boolean(routing?.enabled),
  })
  const usable = node && stage.stage !== 'disabled' && stage.stage !== 'not-in-runtime'
  if (!usable && bypass) return { kind: 'coexist', tone: 'good', label: tr('共存中'), bypass }
  return { kind: stage.stage, tone: stage.tone, label: shortLabel(stage), bypass }
}

/** The slice of the store a Tailscale summary reads (structural, so tests and views pass the store as is). */
export interface TailscaleStoreView {
  snapshot: { readonly value: Snapshot }
  displayedKernel: { readonly value: { id: KernelEngine | string } }
  tailscaleStatuses: { readonly value: Readonly<Record<string, TailscaleStatus>> }
  isIos: { readonly value: boolean }
  isAndroid: { readonly value: boolean }
}

/** Engine whose behavior the Tailscale UI follows: the running kernel, else the displayed edition. */
export function tailscaleEngineOf(store: Pick<TailscaleStoreView, 'snapshot' | 'displayedKernel'>): KernelEngine {
  return (store.snapshot.value.running_engine ?? store.displayedKernel.value.id) === 'rust' ? 'rust' : 'mihomo'
}

/** `tailscaleSummary` for the current store state; `serverMode` is the billow-server web panel. */
export function tailscaleSummaryOf(store: TailscaleStoreView, serverMode = false): TailscaleSummary {
  const snap = store.snapshot.value
  const mobile = store.isIos.value || store.isAndroid.value
  return tailscaleSummary({
    snap,
    engine: tailscaleEngineOf(store),
    statuses: store.tailscaleStatuses.value,
    coexistenceEditable: serverMode || (!mobile && !snap.packet_tunnel),
  })
}
