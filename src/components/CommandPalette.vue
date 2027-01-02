<script setup lang="ts">
import { computed, defineComponent, nextTick, ref, useId, watch, type PropType } from 'vue'
import { autoTypeLabel, delayText, groupTypeLabel, isInfoNode, listedGroups, protocolLabel, protocolSearchTerms } from '../lib/format'
import { t, tr } from '../lib/i18n'
import { highlightTokens, matchesTokens, splitQueryTokens } from '../lib/search'
import { categoryOf, paneOf, searchSettings, SETTINGS_INDEX, visibleCategories, type PlatformContext } from '../lib/settings/catalog'
import { getFocusable, useFocusTrap } from '../lib/ui/focus'
import { getShortcut, pageShortcutCombo, shortcutKeyLabel } from '../lib/ui/shortcuts'
import { PAGES, SHORTCUT_PAGES, type PageId } from '../lib/navigation'
import { DEFAULT_BANDWIDTH_MAX_BYTES, type KernelEngine, type NodeGroup, type ProfileItem } from '../lib/types'
import Icon from './Icon.vue'

export interface PalettePage {
  id: string
  label: string
  /** Searchable, but not shown. */
  keywords?: string
}

export interface PaletteSetting {
  id: string
  label: string
  description?: string
}

export interface PaletteAction {
  id: string
  label: string
  disabled?: boolean
  /** Visible reason for a disabled action; the command never silently does nothing. */
  reason?: string
  /** State or consequence shown at the end of the row. */
  hint?: string
  /** Searchable, but not shown. */
  keywords?: string
}

const props = withDefaults(
  defineProps<{
    open?: boolean
    pages?: readonly PalettePage[]
    settings?: readonly PaletteSetting[]
    /** Override the built-in action list; it must not add destructive actions. */
    actions?: readonly PaletteAction[]
    profiles?: readonly ProfileItem[]
    nodeCatalog?: readonly NodeGroup[]
    connected?: boolean
    /** Pinning a url-test / fallback node only needs the kernel controller, not takeover (R28). */
    kernelRunning?: boolean
    hasProfiles?: boolean
    serverMode?: boolean
    systemProxy?: boolean
    tun?: boolean
    currentPage?: string
    mode?: string | null
    sidebarCollapsed?: boolean
    /** Compact/narrow viewport hides the desktop sidebar, so toggle-sidebar is omitted. */
    compact?: boolean
    /** Android hides the TUN category in settings, so the palette must skip it too. */
    packetTunnel?: boolean
    /** Backend capability: a temporary probe kernel can test latency while disconnected. Null keeps the platform fallback. */
    offlineNodeTest?: boolean | null
    platform?: 'desktop' | 'android' | 'ios'
    /** Feature visibility flags (R7, R8): hide disabled features from cluttering default results. */
    tailscaleEnabled?: boolean
    customNodesEnabled?: boolean
    /** The tabs 代理集 and 规则集 exist. */
    proxySets?: boolean
    ruleSets?: boolean
    edition?: KernelEngine | null
    debugLogging?: boolean
    os?: 'macos' | 'windows' | 'linux' | null
  }>(),
  {
    open: true,
    offlineNodeTest: null,
    tailscaleEnabled: true,
    customNodesEnabled: true,
    proxySets: true,
    ruleSets: true,
    edition: null,
    debugLogging: undefined,
    os: null,
    pages: () =>
      // Pages first, then the tabs that used to be pages. Traffic stats is an action, with its periods.
      [
        ...PAGES.map((page) => ({ id: page.id as string, get label() { return page.label } })),
        { id: 'connections', get label() { return tr('连接') } },
        { id: 'logs', get label() { return tr('日志') } },
        // Both were on the Resources page before it was split.
        { id: 'proxy-providers', get label() { return tr('代理集') }, get keywords() { return tr('资源') } },
        { id: 'rule-providers', get label() { return tr('规则集') }, get keywords() { return `${tr('资源')} GEO` } },
      ],
    profiles: () => [],
    nodeCatalog: () => [],
    connected: false,
    kernelRunning: false,
    hasProfiles: true,
    systemProxy: false,
    tun: false,
    sidebarCollapsed: false,
    compact: false,
    platform: 'desktop',
  },
)
const emit = defineEmits<{
  navigate: [page: string]
  'open-settings': [tab: string, focus?: string]
  action: [id: string]
  'select-profile': [id: string]
  'open-group': [group: string]
  'select-node': [group: string, node: string]
  close: []
}>()

type EntryKind = 'page' | 'setting' | 'action' | 'profile' | 'group' | 'node'

interface PaletteEntry {
  key: string
  kind: EntryKind
  id: string
  /** Optional `data-setting` id to scroll to and highlight when opening settings (R7). */
  focusId?: string
  /** Settings catalog entries that launch NetworkCheckDialog directly instead of a settings row. */
  opensNetworkCheck?: 'services' | 'leak'
  groupName?: string
  label: string
  hint?: string
  disabled?: boolean
  reason?: string
  index: number
}

const panel = ref<HTMLElement | null>(null)
const inputEl = ref<HTMLInputElement | null>(null)
const titleId = useId()
const listId = useId()
const query = ref('')
const active = ref(0)
const availablePages = computed(() =>
  props.pages.filter((page) => {
    if (page.id === 'proxy-providers') return props.proxySets
    if (page.id === 'rule-providers') return props.ruleSets
    return page.id !== 'apps' || props.platform === 'android'
  }),
)
const platformCtx = computed<PlatformContext>(() => ({
  server: Boolean(props.serverMode),
  android: props.platform === 'android',
  ios: props.platform === 'ios',
  packetTunnel: Boolean(props.packetTunnel),
  windows: props.os === 'windows',
  linux: props.os === 'linux',
  mac: props.os === 'macos' || (props.platform === 'desktop' && !props.os),
  compact: Boolean(props.compact),
  edition: props.edition ?? null,
  debugLogging: props.debugLogging,
  tailscaleEnabled: Boolean(props.tailscaleEnabled),
}))
const settings = computed<PaletteSetting[]>(() => {
  if (props.settings) {
    return props.settings.filter((item) => {
      if (props.serverMode && item.id === 'proxy') return false
      if ((props.platform !== 'desktop' || props.packetTunnel) && (item.id === 'tun' || item.id === 'proxy')) return false
      if (!props.tailscaleEnabled && item.id === 'tailscale') return false
      return true
    })
  }
  return visibleCategories(platformCtx.value).map((category) => ({
    id: category.id,
    label: category.label(),
    description: category.description(platformCtx.value),
  }))
})

/** Config `hidden: true` groups are not offered here (R29). */
const listedCatalog = computed(() => listedGroups(props.nodeCatalog))

/** Prefer the backend capability; fall back to platform only when a standalone caller omits it. */
const offlineProbe = computed(() => props.offlineNodeTest ?? (props.platform !== 'ios' && !props.packetTunnel))

const primaryManualGroup = computed(() => {
  const manual = listedCatalog.value.filter((group) => group.kind === 'manual')
  if (props.mode === 'global') {
    return listedCatalog.value.find((group) => group.name === 'GLOBAL') ?? manual[0] ?? null
  }
  return manual.find((group) => Boolean(group.now)) ?? manual[0] ?? null
})

const defaultActions = computed<PaletteAction[]>(() => [
  {
    id: 'connect',
    get label() { return t('action.connect') },
    disabled: props.connected,
    reason: props.connected ? tr('已连接') : undefined,
  },
  {
    id: 'disconnect',
    get label() { return tr('断开') },
    disabled: !props.connected,
    reason: !props.connected ? tr('连接后可断开') : undefined,
  },
  {
    id: 'test-active-group',
    get label() { return tr('测速当前分组') },
    hint: primaryManualGroup.value?.name,
    disabled: (!props.connected && !offlineProbe.value) || !primaryManualGroup.value,
    reason: !props.connected && !offlineProbe.value ? tr('连接后可测速') : tr('没有代理组'),
  },
  {
    id: 'test-all',
    get label() { return tr('全部测速') },
    disabled: !props.connected && !offlineProbe.value,
    reason: !props.connected && !offlineProbe.value ? tr('连接后可测速') : undefined,
  },
  {
    id: 'refresh-profiles',
    get label() { return tr('更新全部订阅') },
    disabled: !props.hasProfiles,
    reason: !props.hasProfiles ? tr('先添加配置') : undefined,
  },
  { id: 'add-profile', get label() { return tr('添加配置') } },
  { id: 'visual-rules', get label() { return tr('分流规则') }, get keywords() { return `${tr('自定义规则')} ${tr('可视化分流规则')}` } },
  { id: 'override-library', get label() { return tr('覆写库') }, keywords: 'YAML / JS' },
  { id: 'snapshots', get label() { return tr('快照') }, get keywords() { return tr('配置快照与回滚') } },
  ...(props.customNodesEnabled === false
    ? []
    : [{ id: 'custom-nodes', get label() { return tr('自建节点') }, keywords: 'VLESS / Trojan / SS' }]),
  { id: 'rule-matcher', get label() { return tr('打开规则测试') }, keywords: 'Rule Matcher' },
  {
    id: 'mode-rule',
    get label() { return tr('切换为规则模式') },
    hint: props.mode === 'rule' ? tr('当前') : undefined,
    keywords: 'Rule',
  },
  {
    id: 'mode-global',
    get label() { return tr('切换为全局模式') },
    hint: props.mode === 'global' ? tr('当前') : undefined,
    keywords: 'Global',
  },
  {
    id: 'mode-direct',
    get label() { return tr('切换为直连模式') },
    hint: props.mode === 'direct' ? tr('当前') : undefined,
    keywords: 'Direct',
  },
  ...(props.platform !== 'desktop' || props.packetTunnel
    ? []
    : [
        {
          id: 'toggle-system-proxy',
          label: props.systemProxy ? tr('关闭系统代理') : tr('开启系统代理'),
          hint: props.systemProxy ? tr('已开启') : undefined,
          keywords: 'HTTP / SOCKS',
        },
        {
          id: 'toggle-tun',
          label: props.tun ? tr('关闭 TUN 模式') : tr('开启 TUN 模式'),
          hint: props.tun ? tr('已开启') : undefined,
          keywords: tr('虚拟网卡'),
        },
      ]),
  ...(props.platform !== 'desktop'
    ? []
    : [
        ...(props.compact
          ? []
          : [
              {
                id: 'toggle-sidebar',
                label: props.sidebarCollapsed ? tr('展开侧边栏') : tr('收起侧边栏'),
                hint: shortcutKeyLabel(getShortcut('sidebar').combo),
              },
            ]),
        { id: 'copy-proxy-env', get label() { return tr('复制终端环境变量') }, keywords: 'HTTP / SOCKS5' },
        { id: 'open-shortcuts', get label() { return tr('查看快捷键说明') }, hint: '?' },
      ]),
  {
    id: 'open-config',
    get label() { return tr('查看生效配置') },
    keywords: 'YAML',
    disabled: !props.hasProfiles,
    reason: !props.hasProfiles ? tr('先添加配置') : undefined,
  },
  {
    id: 'flush-fakeip',
    get label() { return tr('刷新 FakeIP 缓存') },
    disabled: !props.connected,
    reason: !props.connected ? tr('连接后可用') : undefined,
  },
  {
    id: 'flush-dns',
    get label() { return tr('刷新 DNS 缓存') },
    disabled: !props.connected,
    reason: !props.connected ? tr('连接后可用') : undefined,
  },
  // Opens even while the kernel is down: the dialog itself says why it cannot query (R31).
  { id: 'dns-query', get label() { return tr('DNS 查询') }, keywords: 'A / AAAA / MX' },
  // Opens TrafficStatsDialog directly rather than jumping to settings (R7).
  {
    id: 'traffic-stats',
    get label() { return t('traffic.title') },
    get keywords() { return t('settings.traffic.title') },
  },
  { id: 'traffic-day', get label() { return tr('流量统计：今天') } },
  { id: 'traffic-week', get label() { return tr('流量统计：本周') } },
  { id: 'traffic-month', get label() { return tr('流量统计：本月') } },
  // On-demand exit IP sheet regardless of auto_exit_ip (R7); offline it explains and offers to connect.
  {
    id: 'query-exit-ip',
    get label() { return t('exitIp.query') },
    hint: props.connected ? undefined : t('exitIp.offline'),
    keywords: 'IP',
  },
  // Network check dialog (R1, R2): opens while disconnected too and explains why it cannot run.
  { id: 'service-check', get label() { return tr('服务可用性检测') }, keywords: 'ChatGPT / Netflix' },
  { id: 'leak-test', get label() { return tr('泄漏检测') }, keywords: 'DNS / IPv6 / WebRTC' },
  {
    id: 'bandwidth-test',
    get label() { return tr('打开带宽测速') },
    keywords: tr('下载与上传速度'),
  },
  {
    id: 'bandwidth-start',
    get label() { return tr('开始带宽测速') },
    hint: tr('当前出口，最多消耗 {0}', { 0: `${DEFAULT_BANDWIDTH_MAX_BYTES / 1024 / 1024} MB` }),
    disabled: !props.connected,
    reason: !props.connected ? tr('连接后可测速') : undefined,
  },
  // Offline it still opens: kernel and takeover are judged without a connection.
  { id: 'troubleshooting', get label() { return tr('一键排障') }, get keywords() { return tr('检查接管、DNS、出口与服务') } },
  ...(!props.serverMode && props.platform === 'desktop' && !props.packetTunnel && props.os === 'windows'
    ? [
        {
          id: 'emergency-unlock-all',
          get label() { return tr('紧急解除网络锁') },
          get hint() { return tr('Windows WFP') },
          get keywords() { return 'unlock-all emergency wfp kill switch 解锁 网络锁 恢复联网' },
        },
      ]
    : []),
  { id: 'toggle-theme', get label() { return tr('切换主题') } },
  { id: 'cycle-palette', get label() { return tr('切换配色方案') } },
  { id: 'open-logs', get label() { return tr('打开日志') } },
])

type PrefixScope = 'all' | 'action' | 'proxy' | 'setting'
const parsedQuery = computed<{ scope: PrefixScope; text: string }>(() => {
  const raw = query.value.trim()
  if (raw.startsWith('>')) return { scope: 'action', text: raw.slice(1).trim() }
  if (raw.startsWith('@')) return { scope: 'proxy', text: raw.slice(1).trim() }
  if (raw.startsWith('#')) return { scope: 'setting', text: raw.slice(1).trim() }
  return { scope: 'all', text: raw }
})
const prefixScope = computed(() => parsedQuery.value.scope)
const cleanQuery = computed(() => parsedQuery.value.text)
const normalized = computed(() => cleanQuery.value.toLowerCase())
const queryTokens = computed(() => splitQueryTokens(cleanQuery.value))

/** Concise high-frequency actions shown in the empty-query preview (R7). */
const PREVIEW_ACTION_IDS = new Set([
  'connect',
  'disconnect',
  'test-all',
  'mode-rule',
  'mode-global',
  'toggle-system-proxy',
  'toggle-tun',
  'dns-query',
  'traffic-stats',
  'query-exit-ip',
  'troubleshooting',
])
/** Concise settings categories shown in the empty-query preview (R7). */
const PREVIEW_SETTING_IDS = new Set(['general', 'proxy', 'tun', 'network', 'dns', 'kernel'])

function pageKeyHint(id: string): string | undefined {
  if (props.platform !== 'desktop') return undefined
  if (id === 'settings') return shortcutKeyLabel(getShortcut('settings').combo)
  const combo = pageShortcutCombo(SHORTCUT_PAGES.indexOf(id as PageId))
  return combo ? shortcutKeyLabel(combo) : undefined
}

// The palette never offers irreversible actions, whatever a caller passes in (R25).
const DESTRUCTIVE_ACTION = /(^|:)(delete|remove|clear|reset)(:|$)|删除|清空|重置/

const RECENT_STORAGE_KEY = 'billow:palette-recent'
const MAX_RECENT = 4
const VALID_KINDS = new Set<EntryKind>(['page', 'setting', 'action', 'profile', 'group', 'node'])

interface RecentRecord {
  kind: EntryKind
  id: string
  groupName?: string
}

function readRecent(): RecentRecord[] | null {
  try {
    if (typeof localStorage === 'undefined') return null
    const raw = localStorage.getItem(RECENT_STORAGE_KEY)
    if (!raw) return []
    const parsed: unknown = JSON.parse(raw)
    if (!Array.isArray(parsed)) return []
    const result: RecentRecord[] = []
    for (const item of parsed) {
      if (!item || typeof item !== 'object') continue
      const rec = item as Record<string, unknown>
      if (typeof rec.kind !== 'string' || !VALID_KINDS.has(rec.kind as EntryKind)) continue
      if (typeof rec.id !== 'string' || !rec.id) continue
      if (rec.groupName !== undefined && typeof rec.groupName !== 'string') continue
      result.push({
        kind: rec.kind as EntryKind,
        // The resources page is split now; its rule sets are the closest match.
        id: rec.kind === 'page' && rec.id === 'resources' ? 'rule-providers' : rec.id,
        ...(rec.groupName ? { groupName: rec.groupName } : {}),
      })
      if (result.length >= MAX_RECENT) break
    }
    return result
  } catch {
    return null
  }
}

function writeRecent(items: readonly RecentRecord[]) {
  try {
    if (typeof localStorage === 'undefined') return
    localStorage.setItem(RECENT_STORAGE_KEY, JSON.stringify(items.slice(0, MAX_RECENT)))
  } catch {
    /* degrade silently to in-memory recent list */
  }
}

const recentRecords = ref<RecentRecord[]>(readRecent() ?? [])

function recordRecent(entry: PaletteEntry) {
  if (DESTRUCTIVE_ACTION.test(`${entry.id} ${entry.label}`)) return
  const nextRecord: RecentRecord = {
    kind: entry.kind,
    id: entry.id,
    ...(entry.groupName ? { groupName: entry.groupName } : {}),
  }
  const deduped = recentRecords.value.filter(
    (item) =>
      !(
        item.kind === nextRecord.kind &&
        item.id === nextRecord.id &&
        (item.groupName ?? '') === (nextRecord.groupName ?? '')
      ),
  )
  const updated = [nextRecord, ...deduped].slice(0, MAX_RECENT)
  recentRecords.value = updated
  writeRecent(updated)
}

function matches(label: string, hint?: string): boolean {
  if (!queryTokens.value.length) return true
  return matchesTokens(`${label} ${hint ?? ''}`, queryTokens.value)
}

function groupHint(group: NodeGroup): string {
  const typeLabel = autoTypeLabel(group)
  const now = [typeLabel, group.now].filter(Boolean).join(' · ') || tr('未选择节点')
  return group.fixed ? tr('{0} · 已固定', { 0: now }) : now
}

const MAX_NODE_RESULTS = 30

const paletteResult = computed(() => {
  let index = 0
  let nodeOverflowCount = 0
  const build = <T extends PalettePage | PaletteSetting | PaletteAction>(
    kind: EntryKind,
    title: string,
    items: readonly T[],
    hint: (item: T) => string | undefined,
    disabled: (item: T) => boolean,
    reason: (item: T) => string | undefined,
    keywords: (item: T) => string | undefined = () => undefined,
  ) => {
    const entries: PaletteEntry[] = []
    for (const item of items) {
      const itemHint = hint(item)
      if (!matches(item.label, [itemHint, keywords(item)].filter(Boolean).join(' '))) continue
      const isDisabled = disabled(item)
      entries.push({
        key: `${kind}:${item.id}`,
        kind,
        id: item.id,
        label: item.label,
        hint: itemHint,
        disabled: isDisabled,
        reason: isDisabled ? (reason(item) ?? tr('当前不可用')) : undefined,
        index: index++,
      })
    }
    return { id: kind, label: title, entries }
  }

  const scope = prefixScope.value
  const isEmptyAll = scope === 'all' && !normalized.value

  const actionItems = (props.actions ?? defaultActions.value).filter(
    (item) => !(props.serverMode && ['toggle-system-proxy', 'copy-proxy-env'].includes(item.id))
      && !DESTRUCTIVE_ACTION.test(`${item.id} ${item.label}`),
  )

  const visibleGroups = props.mode === 'global'
    ? listedCatalog.value
    : listedCatalog.value.filter((group) => group.name !== 'GLOBAL')
  const groupNames = new Set(props.nodeCatalog.map((group) => group.name))

  const recentEntries: PaletteEntry[] = []
  const quickEntries: PaletteEntry[] = []
  const profileEntries: PaletteEntry[] = []
  const proxyEntries: PaletteEntry[] = []
  const fineSettingEntries: PaletteEntry[] = []

  if (isEmptyAll) {
    for (const rec of recentRecords.value) {
      const recentKey = `recent:${rec.kind}:${rec.id}${rec.groupName ? `:${rec.groupName}` : ''}`
      if (rec.kind === 'page') {
        const page = availablePages.value.find((item) => item.id === rec.id)
        if (!page) continue
        recentEntries.push({
          key: recentKey,
          kind: 'page',
          id: page.id,
          label: page.label,
          hint: props.currentPage && page.id === props.currentPage ? tr('当前') : pageKeyHint(page.id),
          index: 0,
        })
      } else if (rec.kind === 'setting') {
        const setting = settings.value.find((item) => item.id === rec.id)
        if (!setting) continue
        recentEntries.push({
          key: recentKey,
          kind: 'setting',
          id: setting.id,
          label: setting.label,
          index: 0,
        })
      } else if (rec.kind === 'action') {
        const action = actionItems.find((item) => item.id === rec.id)
        if (!action) continue
        const isDisabled = Boolean(action.disabled)
        recentEntries.push({
          key: recentKey,
          kind: 'action',
          id: action.id,
          label: action.label,
          hint: action.hint,
          disabled: isDisabled,
          reason: isDisabled ? (action.reason ?? tr('当前不可用')) : undefined,
          index: 0,
        })
      } else if (rec.kind === 'profile') {
        const profile = props.profiles.find((item) => item.id === rec.id)
        if (!profile) continue
        recentEntries.push({
          key: recentKey,
          kind: 'profile',
          id: profile.id,
          label: profile.name,
          hint: profile.current
            ? tr('当前')
            : profile.proxy_count
              ? tr('{0} 个节点', { 0: profile.proxy_count })
              : undefined,
          index: 0,
        })
      } else if (rec.kind === 'group') {
        const group = visibleGroups.find((item) => item.name === rec.id)
        if (!group) continue
        recentEntries.push({
          key: recentKey,
          kind: 'group',
          id: group.name,
          label: group.name,
          hint: groupHint(group),
          index: 0,
        })
      } else if (rec.kind === 'node' && rec.groupName) {
        const targetGroup = visibleGroups.find((item) => item.name === rec.groupName)
        if (!targetGroup || (targetGroup.kind !== 'manual' && !targetGroup.pinnable)) continue
        const node = targetGroup.nodes.find((item) => item.name === rec.id)
        if (!node || groupNames.has(node.name) || isInfoNode(node.name)) continue
        const proto = protocolLabel(node.node_type)
        const delay = props.connected ? delayText(node.delay_ms, node.failed) : ''
        const pinned = targetGroup.pinnable && targetGroup.fixed === node.name
        const pinOffline = targetGroup.pinnable && !props.kernelRunning
        recentEntries.push({
          key: recentKey,
          kind: 'node',
          id: node.name,
          groupName: targetGroup.name,
          label: node.name,
          hint: [targetGroup.name, pinned ? tr('已固定') : node.selected ? tr('当前') : delay || proto]
            .filter(Boolean)
            .join(' · '),
          disabled: pinOffline || undefined,
          reason: pinOffline ? tr('内核没有运行') : undefined,
          index: 0,
        })
      }
    }

    const currentProfile = props.profiles.find((item) => item.current) ?? null
    if (currentProfile) {
      quickEntries.push({
        key: `profile:${currentProfile.id}`,
        kind: 'profile',
        id: currentProfile.id,
        label: currentProfile.name,
        hint: tr('当前配置'),
        index: 0,
      })
    }
    const primary = primaryManualGroup.value
    if (primary) {
      quickEntries.push({
        key: `group:${primary.name}`,
        kind: 'group',
        id: primary.name,
        label: primary.name,
        hint: groupHint(primary),
        index: 0,
      })
    }
  } else {
    if (scope === 'all') {
      for (const item of props.profiles) {
        const itemHint = item.current ? tr('当前') : item.proxy_count ? tr('{0} 个节点', { 0: item.proxy_count }) : undefined
        if (!matches(item.name, itemHint)) continue
        profileEntries.push({
          key: `profile:${item.id}`,
          kind: 'profile',
          id: item.id,
          label: item.name,
          hint: itemHint,
          index: 0,
        })
      }
    }

    if (scope === 'all' || scope === 'proxy') {
      for (const group of visibleGroups) {
        if (normalized.value && !matches(group.name, [groupTypeLabel(group), ...protocolSearchTerms(group.group_type)].join(' '))) continue
        proxyEntries.push({
          key: `group:${group.name}`,
          kind: 'group',
          id: group.name,
          label: group.name,
          hint: groupHint(group),
          index: 0,
        })
      }

      const primary = primaryManualGroup.value
      // url-test / fallback come after select groups: picking there fixes the node (R28).
      const manualGroups = [
        ...(primary && primary.kind === 'manual' ? [primary] : []),
        ...visibleGroups.filter((group) => group.kind === 'manual' && group.name !== primary?.name),
        ...visibleGroups.filter((group) => group.pinnable),
      ]
      let added = 0
      for (const targetGroup of manualGroups) {
        for (const node of targetGroup.nodes) {
          if (groupNames.has(node.name) || isInfoNode(node.name)) continue
          const proto = protocolLabel(node.node_type)
          const tagText = [targetGroup.name, ...protocolSearchTerms(node.node_type), ...node.tags].filter(Boolean).join(' ')
          if (normalized.value && !matches(node.name, tagText)) continue
          if (added >= MAX_NODE_RESULTS) {
            nodeOverflowCount += 1
            continue
          }
          const delay = props.connected ? delayText(node.delay_ms, node.failed) : ''
          const pinned = targetGroup.pinnable && targetGroup.fixed === node.name
          const pinOffline = targetGroup.pinnable && !props.kernelRunning
          proxyEntries.push({
            key: `node:${targetGroup.name}:${node.name}`,
            kind: 'node',
            id: node.name,
            groupName: targetGroup.name,
            label: node.name,
            hint: [targetGroup.name, pinned ? tr('已固定') : node.selected ? tr('当前') : delay || proto].filter(Boolean).join(' · '),
            disabled: pinOffline || undefined,
            reason: pinOffline ? tr('内核没有运行') : undefined,
            index: 0,
          })
          added += 1
        }
      }
    }

    if (scope === 'all' || scope === 'setting') {
      const ctx = platformCtx.value
      const catalogHits = normalized.value
        ? searchSettings(cleanQuery.value, ctx)
        : SETTINGS_INDEX.filter((entry) => {
            const pane = paneOf(entry.tab)
            if (pane.when && !pane.when(ctx)) return false
            if (entry.when && !entry.when(ctx)) return false
            if (!props.tailscaleEnabled && entry.tab === 'tailscale') return false
            return true
          }).slice(0, 24)
      for (const entry of catalogHits) {
        // Avoid shadowing direct diagnostic or emergency actions when searching across all scopes.
        if (
          scope === 'all' &&
          (entry.id === 'dns-query' || entry.id === 'emergency-unlock-all' || entry.opensNetworkCheck)
        ) {
          continue
        }
        const cat = categoryOf(entry.tab)
        fineSettingEntries.push({
          key: `setting-row:${entry.id}`,
          kind: 'setting',
          id: entry.tab,
          focusId: entry.id,
          opensNetworkCheck: entry.opensNetworkCheck,
          label: entry.title(),
          hint: cat.label(),
          index: 0,
        })
      }
    }
  }

  const pageSection =
    scope === 'all'
      ? build(
          'page',
          tr('页面'),
          availablePages.value,
          (item) => (props.currentPage && item.id === props.currentPage ? tr('当前') : pageKeyHint(item.id)),
          () => false,
          () => undefined,
          (item) => item.keywords,
        )
      : { id: 'page', label: tr('页面'), entries: [] }

  const settingCategories =
    scope === 'all' || scope === 'setting'
      ? build(
          'setting',
          tr('设置'),
          isEmptyAll ? settings.value.filter((item) => PREVIEW_SETTING_IDS.has(item.id)) : settings.value,
          () => undefined,
          () => false,
          () => undefined,
          (item) => item.description,
        )
      : { id: 'setting', label: tr('设置'), entries: [] }

  // Combine coarse setting categories with fine-grained SETTINGS_INDEX matches (R7).
  const mergedSettingEntries = [...settingCategories.entries, ...fineSettingEntries]

  const shownActions = isEmptyAll && !props.actions
    ? actionItems.filter((item) => PREVIEW_ACTION_IDS.has(item.id))
    : actionItems

  const actionSection =
    scope === 'all' || scope === 'action'
      ? build(
          'action',
          isEmptyAll ? tr('常用动作') : tr('动作'),
          shownActions,
          (item) => item.hint,
          (item) => Boolean(item.disabled),
          (item) => item.reason,
          (item) => item.keywords,
        )
      : { id: 'action', label: tr('动作'), entries: [] }

  const sections = [
    { id: 'recent', get label() { return tr('最近使用') }, entries: recentEntries },
    { id: 'quick', get label() { return tr('快捷访问') }, entries: quickEntries },
    pageSection,
    ...(isEmptyAll
      ? [
          { id: 'setting', label: tr('设置'), entries: mergedSettingEntries },
          actionSection,
        ]
      : [
          actionSection,
          { id: 'setting', label: tr('设置'), entries: mergedSettingEntries },
        ]),
    { id: 'profile', get label() { return tr('配置') }, entries: profileEntries },
    { id: 'proxy', get label() { return tr('代理组与节点') }, entries: proxyEntries },
  ].filter((group) => group.entries.length > 0)

  let finalIndex = 0
  for (const section of sections) {
    for (const entry of section.entries) {
      entry.index = finalIndex++
    }
  }
  return { sections, nodeOverflowCount }
})

const groups = computed(() => paletteResult.value.sections)
const nodeOverflowCount = computed(() => paletteResult.value.nodeOverflowCount)

const entries = computed(() => groups.value.flatMap((group) => group.entries))
const activeEntry = computed(
  () => entries.value[Math.min(active.value, Math.max(entries.value.length - 1, 0))] ?? null,
)

function reasonId(entry: PaletteEntry): string {
  return `${entry.key}-reason`
}

function setActive(index: number) {
  const count = entries.value.length
  if (!count) return
  active.value = Math.min(Math.max(index, 0), count - 1)
}

function onKeydown(event: KeyboardEvent) {
  const count = entries.value.length
  if (!count) return
  const current = activeEntry.value?.index ?? 0
  if (event.key === 'ArrowDown') {
    event.preventDefault()
    setActive((current + 1) % count)
  } else if (event.key === 'ArrowUp') {
    event.preventDefault()
    setActive((current - 1 + count) % count)
  } else if (event.key === 'Home' && event.target !== inputEl.value) {
    event.preventDefault()
    setActive(0)
  } else if (event.key === 'End' && event.target !== inputEl.value) {
    event.preventDefault()
    setActive(count - 1)
  } else if (event.key === 'Enter') {
    event.preventDefault()
    if (activeEntry.value) choose(activeEntry.value)
  }
}

function choose(entry: PaletteEntry) {
  if (entry.disabled) return
  if (!entry.focusId) recordRecent(entry)
  if (entry.opensNetworkCheck) {
    emit('action', entry.opensNetworkCheck === 'services' ? 'service-check' : 'leak-test')
  } else if (entry.kind === 'action' && entry.id === 'emergency-unlock-all') {
    emit('open-settings', 'tun', 'emergency-unlock-all')
  } else if (entry.kind === 'page') emit('navigate', entry.id)
  else if (entry.kind === 'setting') {
    if (entry.focusId) emit('open-settings', entry.id, entry.focusId)
    else emit('open-settings', entry.id)
  } else if (entry.kind === 'profile') emit('select-profile', entry.id)
  else if (entry.kind === 'group') emit('open-group', entry.id)
  else if (entry.kind === 'node' && entry.groupName) emit('select-node', entry.groupName, entry.id)
  else emit('action', entry.id)
  emit('close')
}

watch(query, () => {
  active.value = 0
})

watch(
  () => entries.value.length,
  (length) => {
    if (active.value >= length) active.value = Math.max(length - 1, 0)
  },
)

watch(active, () => {
  void nextTick(() => {
    const target = activeEntry.value
    if (target) document.getElementById(target.key)?.scrollIntoView?.({ block: 'nearest' })
  })
})

const PaletteTrap = defineComponent({
  name: 'PaletteTrap',
  props: {
    getPanel: { type: Function as PropType<() => HTMLElement | null>, required: true },
    onClose: { type: Function as PropType<() => void>, required: true },
    initialFocus: { type: Function as PropType<() => HTMLElement | null | undefined>, required: true },
  },
  setup(trapProps) {
    useFocusTrap(trapProps.getPanel, {
      onClose: trapProps.onClose,
      initialFocus: trapProps.initialFocus,
    })
    return () => null
  },
})

watch(
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      const stored = readRecent()
      if (stored !== null) recentRecords.value = stored
      query.value = ''
      active.value = 0
    }
  },
)

function requestClose() {
  if (!props.open) return
  emit('close')
}

function getPanel(): HTMLElement | null {
  return panel.value
}

function resolveInitialFocus(): HTMLElement | null {
  return inputEl.value ?? getFocusable(panel.value)[0] ?? null
}
</script>

<template>
  <Teleport to="body">
    <Transition name="overlay-fade" appear>
      <div v-if="open" class="overlay palette-overlay" @mousedown.self="requestClose">
        <section
          ref="panel"
          class="palette"
          role="dialog"
          aria-modal="true"
          :aria-labelledby="titleId"
          @keydown="onKeydown"
        >
          <h2 :id="titleId" class="sr-only">{{ tr('命令面板') }}</h2>
          <div class="palette-search">
            <Icon name="search" :size="16" />
            <input
              ref="inputEl"
              v-model="query"
              type="search"
              role="combobox"
              aria-autocomplete="list"
              aria-expanded="true"
              :aria-controls="listId"
              :aria-activedescendant="activeEntry?.key"
              :aria-label="tr('搜索命令')"
              :placeholder="tr('搜索页面、设置、节点或动作')"
              autocomplete="off"
              spellcheck="false"
              @input="active = 0"
            />
            <button
              v-if="query"
              type="button"
              class="icon-btn sm"
              :aria-label="tr('清空搜索')"
              data-testid="palette-clear"
              @click="query = ''; inputEl?.focus()"
            >
              <Icon name="x" :size="15" />
            </button>
            <button v-else type="button" class="icon-btn sm" :aria-label="tr('关闭')" @click="requestClose">
              <Icon name="x" :size="15" />
            </button>
          </div>

          <div :id="listId" class="palette-list" role="listbox" :aria-label="tr('命令')">
            <div v-for="group in groups" :key="group.id" class="palette-group" role="group" :aria-label="group.label">
              <p class="palette-group-label" aria-hidden="true">{{ group.label }}</p>
              <div
                v-for="entry in group.entries"
                :id="entry.key"
                :key="entry.key"
                class="palette-option"
                :class="{ active: activeEntry?.index === entry.index, disabled: entry.disabled }"
                role="option"
                :aria-selected="activeEntry?.index === entry.index"
                :aria-disabled="entry.disabled ? 'true' : undefined"
                :aria-describedby="entry.disabled && entry.reason ? reasonId(entry) : undefined"
                :data-command="entry.key"
                @mousedown.prevent
                @mousemove="setActive(entry.index)"
                @click="choose(entry)"
              >
                <span class="palette-label">
                  <template v-for="(part, idx) in highlightTokens(entry.label, cleanQuery)" :key="idx">
                    <mark v-if="part.hit">{{ part.text }}</mark><template v-else>{{ part.text }}</template>
                  </template>
                </span>
                <span v-if="entry.disabled && entry.reason" :id="reasonId(entry)" class="palette-reason">
                  {{ entry.reason }}
                </span>
                <span v-else-if="entry.hint" class="palette-hint" :class="{ current: entry.hint === tr('当前') || entry.hint.endsWith(tr('· 当前')) }">{{ entry.hint }}</span>
              </div>
              <p
                v-if="group.id === 'proxy' && nodeOverflowCount > 0"
                class="palette-overflow small muted"
                role="status"
                data-testid="palette-node-overflow"
              >
                {{ tr('还有 {0} 个匹配节点，请输入更精确关键词缩小范围', { 0: nodeOverflowCount }) }}
              </p>
            </div>
            <p v-if="!groups.length" class="palette-empty">{{ tr('没有匹配的命令') }}</p>
          </div>

          <footer class="palette-foot">
            <span>{{ tr('> 动作 · @ 节点 · # 设置') }}</span>
          </footer>
        </section>
      </div>
    </Transition>
  </Teleport>
  <PaletteTrap
    v-if="open"
    :get-panel="getPanel"
    :on-close="requestClose"
    :initial-focus="resolveInitialFocus"
  />
</template>

<style scoped>
.palette-overflow {
  margin: 4px 12px 6px;
  font-size: 12px;
}

/* One tint marks the active row; no second frame or bar around it. */
.palette-option.active {
  background: var(--accent-soft);
  box-shadow: none;
}

.palette-option.active::before {
  content: none;
}

.palette-foot {
  border-top: 0;
  padding-block: 6px 10px;
}
</style>
