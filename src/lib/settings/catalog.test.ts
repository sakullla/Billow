import { describe, expect, it } from 'vitest'
import { resolveSettingsTab } from '../store'
import {
  categoryOf,
  groupedCategories,
  paneOf,
  searchSettings,
  SETTINGS_CATEGORIES,
  SETTINGS_INDEX,
  SETTINGS_PANES,
  type PlatformContext,
} from './catalog'

const CONTEXTS: Record<string, PlatformContext> = {
  android: { android: true, windows: false, linux: false, mac: false, compact: true, tailscaleEnabled: true },
  ios: { android: false, ios: true, windows: false, linux: false, mac: false, compact: true, edition: 'rust', tailscaleEnabled: true },
  macPacketTunnel: { android: false, packetTunnel: true, windows: false, linux: false, mac: true, tailscaleEnabled: true },
  mac: { android: false, windows: false, linux: false, mac: true, debugLogging: false, tailscaleEnabled: true },
  windows: { android: false, windows: true, linux: false, mac: false, autostartAvailable: false, tailscaleEnabled: true },
  linuxRust: { android: false, windows: false, linux: true, mac: false, edition: 'rust', debugLogging: true, tailscaleEnabled: true },
}

const DESKTOP_TAKEOVER_ONLY = [
  'system-proxy', 'proxy-guard', 'proxy-mode', 'pac-script', 'proxy-host', 'proxy-bypass',
  'tun', 'tun-stack', 'tun-auto-route', 'tun-strict-route', 'tun-auto-detect',
  'tun-device', 'tun-route-include', 'kill-switch', 'uwp', 'win-service', 'tun-linux-auth',
]
const APPLE_TUNNEL_SHARED = ['tun-dns-hijack', 'tun-mtu', 'tun-route-exclude']
const DESKTOP_ONLY = ['shortcuts', 'density', 'autostart', 'silent-start', 'close-to-tray', 'release-ui', 'tray-speed', 'extra-ports', 'keep-alive', 'process-mode', 'desktop-app-split']

/** Rows hidden per platform: Android hides all TUN/desktop rows, while iOS and macOS Packet Tunnel expose Apple tunnel tuning (R6). */
const HIDDEN_BY_PLATFORM: Record<string, string[]> = {
  android: [...DESKTOP_ONLY, ...DESKTOP_TAKEOVER_ONLY, ...APPLE_TUNNEL_SHARED],
  ios: ['kernel-channel', 'kernel-update', ...DESKTOP_ONLY, ...DESKTOP_TAKEOVER_ONLY],
  macPacketTunnel: [...DESKTOP_TAKEOVER_ONLY, 'process-mode'],
  mac: ['kill-switch-vpn', 'kernel-gc', 'uwp', 'win-service', 'tun-linux-auth'],
  windows: ['kill-switch-vpn', 'autostart', 'silent-start', 'tray-speed', 'tun-linux-auth'],
  linuxRust: ['kill-switch-vpn', 'kernel-channel', 'kernel-update', 'tray-speed', 'uwp', 'win-service'],
}

/** Whether a row is reachable: its page, its pane and the row itself all exist on the platform. */
function reachable(id: string, ctx: PlatformContext): boolean {
  const entry = SETTINGS_INDEX.find((item) => item.id === id)!
  const pane = paneOf(entry.tab)
  const category = categoryOf(entry.tab)
  if (category.when && !category.when(ctx)) return false
  if (pane.when && !pane.when(ctx)) return false
  return !entry.when || entry.when(ctx)
}

/** Every row id that existed before the seven-category layout; none may disappear. */
const LEGACY_ROW_IDS = (
  'theme palette language shortcuts auto-connect autostart silent-start close-to-tray release-ui tray-speed ' +
  'custom-nodes tailscale-feature system-proxy proxy-guard proxy-mode pac-script proxy-host proxy-bypass uwp ' +
  'tun win-service tun-linux-auth tun-stack tun-auto-route tun-strict-route tun-auto-detect tun-dns-hijack ' +
  'tun-mtu tun-device tun-route-exclude tun-route-include desktop-app-split kill-switch kill-switch-vpn ' +
  'tailscale tailscale-routing tailscale-peers tailscale-coexistence mixed-port extra-ports allow-lan ' +
  'lan-access ipv6 tcp-concurrent keep-alive wifi-scene node-switch test-url test-timeout unified-delay sniffer ' +
  'sniffer-options process-mode subscription-ua insecure-node-marks node-probe dns-override dns-mode ' +
  'dns-nameserver dns-default-nameserver dns-proxy-nameserver dns-proxy-nameserver-policy dns-direct-nameserver ' +
  'dns-fallback dns-fallback-filter dns-policy dns-respect-rules dns-direct-follow dns-use-hosts ' +
  'dns-system-hosts dns-hosts dns-fake-ip-range dns-fake-ip-range6 dns-filter-mode dns-fake-ip-filter ' +
  'dns-listen dns-ipv6 dns-prefer-h3 dns-cache-algorithm dns-flush-fakeip dns-flush dns-query kernel-engine ' +
  'kernel-channel kernel-update log-level effective-config kernel-restart kernel-gc kernel-reset exit-ip ' +
  'exit-ip-details traffic-history traffic-insights home-today-usage service-check leak-test backup-file webdav ' +
  'webdav-auto-sync app-update data-dir about'
).split(' ')

describe('settings catalog (seven categories & opt-in Tailscale)', () => {
  it('has the ADR-1 categories in three groups owning all twelve panes, hiding Tailscale when disabled', () => {
    expect(SETTINGS_CATEGORIES.map((category) => [category.id, category.label(), category.group, [...category.panes]])).toEqual([
      ['general', '通用', 'app', ['general']],
      ['appearance', '外观与首页', 'app', ['appearance', 'stats']],
      ['proxy', '代理与接管', 'connection', ['proxy', 'tun']],
      ['network', '网络与 DNS', 'connection', ['network', 'dns']],
      ['nodes', '节点与订阅', 'connection', ['nodes']],
      ['tailscale', 'Tailscale', 'connection', ['tailscale']],
      ['kernel', '内核', 'system', ['kernel']],
      ['backup', '备份与关于', 'system', ['backup', 'about']],
    ])
    expect(SETTINGS_PANES).toHaveLength(12)

    const grouped = (ctx: PlatformContext) => groupedCategories(ctx).map((group) => [group.id, group.items.map((item) => item.id)])
    const rest = [['app', ['general', 'appearance']], ['system', ['kernel', 'backup']]]
    expect(grouped({ ...CONTEXTS.mac!, tailscaleEnabled: false })).toEqual([['connection', ['proxy', 'network', 'nodes']], ...rest])
    expect(grouped(CONTEXTS.mac!)).toEqual([['connection', ['proxy', 'network', 'nodes', 'tailscale']], ...rest])
    expect(grouped({ ...CONTEXTS.android!, tailscaleEnabled: false })).toEqual([['connection', ['network', 'nodes']], ...rest])
    expect(grouped(CONTEXTS.android!)).toEqual([['connection', ['network', 'nodes', 'tailscale']], ...rest])
  })

  it('keeps all 103 earlier row ids and only adds the density row', () => {
    expect(LEGACY_ROW_IDS).toHaveLength(103)
    const ids = SETTINGS_INDEX.map((entry) => entry.id)
    expect(ids.filter((id) => !LEGACY_ROW_IDS.includes(id))).toEqual(['density'])
    expect(LEGACY_ROW_IDS.filter((id) => !ids.includes(id))).toEqual([])
  })

  it('finds interface density in both languages on desktop only', () => {
    for (const query of ['密度', 'density', '紧凑']) {
      expect(searchSettings(query, CONTEXTS.mac!).map((entry) => entry.id), query).toEqual(['density'])
      expect(searchSettings(query, CONTEXTS.android!), query).toEqual([])
      expect(searchSettings(query, CONTEXTS.ios!), query).toEqual([])
    }
  })

  it('puts every SETTINGS_INDEX row in exactly one category, keeping ids unique and visibility unchanged', () => {
    const paneIds = new Set(SETTINGS_PANES.map((pane) => pane.id))
    expect(new Set(SETTINGS_INDEX.map((entry) => entry.id)).size).toBe(SETTINGS_INDEX.length)
    for (const entry of SETTINGS_INDEX) {
      expect(paneIds.has(entry.tab), entry.id).toBe(true)
      const owners = SETTINGS_CATEGORIES.filter((category) => category.panes.includes(entry.tab))
      expect(owners.map((category) => category.id), entry.id).toHaveLength(1)
      expect(categoryOf(entry.tab).id).toBe(owners[0]!.id)
    }
    // Every pane belongs to exactly one category.
    for (const pane of SETTINGS_PANES) {
      expect(SETTINGS_CATEGORIES.filter((category) => category.panes.includes(pane.id)), pane.id).toHaveLength(1)
    }
    for (const [name, ctx] of Object.entries(CONTEXTS)) {
      const hidden = SETTINGS_INDEX.filter((entry) => !reachable(entry.id, ctx)).map((entry) => entry.id).sort()
      expect(hidden, name).toEqual([...HIDDEN_BY_PLATFORM[name]!].sort())
    }
  })

  it('moves rows to the page named for their job', () => {
    const tabOf = (id: string) => SETTINGS_INDEX.find((entry) => entry.id === id)?.tab
    expect(['theme', 'palette'].map(tabOf)).toEqual(['appearance', 'appearance'])
    expect(['exit-ip', 'exit-ip-details', 'traffic-history', 'traffic-insights', 'home-today-usage'].map(tabOf)).toEqual(Array(5).fill('stats'))
    expect(tabOf('wifi-scene')).toBe('network')
    expect(['node-switch', 'test-url', 'test-timeout', 'unified-delay', 'subscription-ua', 'insecure-node-marks', 'node-probe'].map(tabOf)).toEqual(Array(7).fill('nodes'))
    expect(['sniffer', 'sniffer-options'].map(tabOf)).toEqual(['dns', 'dns'])
    expect(tabOf('process-mode')).toBe('network')
    expect(['tailscale', 'tailscale-routing', 'tailscale-peers', 'tailscale-coexistence'].map(tabOf)).toEqual([
      'tailscale', 'tailscale', 'tailscale', 'tailscale',
    ])
    expect(['backup-file', 'webdav', 'webdav-auto-sync'].map(tabOf)).toEqual(['backup', 'backup', 'backup'])
    expect(['about', 'app-update', 'data-dir'].map(tabOf)).toEqual(['about', 'about', 'about'])
    expect(SETTINGS_INDEX.some((entry) => (entry.tab as string) === 'behavior')).toBe(false)
  })

  it('keeps the legacy behavior tab and old openSettings(tab, focus) callers landing on the right page', () => {
    expect(categoryOf('behavior').id).toBe('nodes')
    expect(paneOf('behavior').id).toBe('nodes')
    expect(resolveSettingsTab('behavior')).toBe('nodes')
    // A focus id wins over an outdated tab.
    expect(resolveSettingsTab('behavior', 'sniffer')).toBe('dns')
    expect(resolveSettingsTab('behavior', 'process-mode')).toBe('network')
    expect(resolveSettingsTab('behavior', 'test-url')).toBe('nodes')
    expect(resolveSettingsTab('general', 'theme')).toBe('appearance')
    expect(resolveSettingsTab('general', 'exit-ip')).toBe('stats')
    expect(resolveSettingsTab('general', 'wifi-scene')).toBe('network')
    expect(resolveSettingsTab('network', 'tailscale')).toBe('tailscale')
    expect(resolveSettingsTab('tailscale')).toBe('tailscale')
    expect(categoryOf('tailscale').id).toBe('tailscale')
    expect(resolveSettingsTab('backup', 'app-update')).toBe('about')
    expect(resolveSettingsTab('general', 'custom-nodes')).toBe('general')
    expect(resolveSettingsTab('general', 'tailscale-feature')).toBe('general')
    expect(resolveSettingsTab('backup', 'webdav-auto-sync')).toBe('backup')
    expect(resolveSettingsTab('tun', 'kill-switch')).toBe('tun')
    expect(categoryOf(resolveSettingsTab('tun')).id).toBe('proxy')
    expect(categoryOf('appearance').id).toBe('appearance')
    expect(categoryOf('stats').id).toBe('appearance')
    expect(categoryOf('dns').id).toBe('network')
    expect(categoryOf('nodes').id).toBe('nodes')
    expect(categoryOf('backup').id).toBe('backup')
    expect(categoryOf('about').id).toBe('backup')
  })

  it('finds rows by their new category name', () => {
    const ids = (query: string, ctx: PlatformContext = CONTEXTS.mac!) => searchSettings(query, ctx).map((entry) => entry.id)
    expect(ids('外观')).toEqual(expect.arrayContaining(['theme', 'palette']))
    expect(ids('嗅探')).toEqual(expect.arrayContaining(['sniffer', 'sniffer-options']))
    expect(ids('VPN 断开', CONTEXTS.android)).toEqual(['kill-switch-vpn'])
    // R6: Apple Packet Tunnel exposes route-exclude, MTU, and dns-hijack on iOS and macOS Packet Tunnel.
    expect(ids('route-exclude-address', CONTEXTS.ios)).toEqual(['tun-route-exclude'])
    expect(ids('mtu', CONTEXTS.ios)).toContain('tun-mtu')
    expect(ids('dns-hijack', CONTEXTS.macPacketTunnel)).toEqual(['tun-dns-hijack'])
    expect(ids('分应用', CONTEXTS.mac)).toEqual(['desktop-app-split'])
    expect(ids('分应用', CONTEXTS.macPacketTunnel)).toEqual(['desktop-app-split'])
    expect(ids('分应用', CONTEXTS.ios)).toEqual([])
    expect(ids('分应用', CONTEXTS.android)).toEqual([])
    // R7: DNS advanced entries are searchable across platforms.
    expect(ids('fallback-filter', CONTEXTS.mac)).toEqual(['dns-fallback-filter'])
    expect(ids('fake-ip-range6', CONTEXTS.mac)).toEqual(['dns-fake-ip-range6'])
    expect(ids('proxy-server-nameserver-policy', CONTEXTS.mac)).toEqual(['dns-proxy-nameserver-policy'])
    // R1 / R3 / R4 / R8: Tailscale feature toggle and workspace entries remain searchable even when Tailscale is disabled.
    const disabledMac = { ...CONTEXTS.mac!, tailscaleEnabled: false }
    expect(ids('tailscale', disabledMac)).toEqual(
      expect.arrayContaining(['tailscale-feature', 'tailscale', 'tailscale-routing', 'tailscale-peers', 'tailscale-coexistence']),
    )
    expect(ids('MagicDNS', CONTEXTS.ios)).toEqual(expect.arrayContaining(['tailscale-feature', 'tailscale', 'tailscale-routing']))
    expect(ids('官方客户端共存', CONTEXTS.android)).toContain('tailscale-coexistence')
    for (const term of ['Tailscale', 'MagicDNS', '共存']) {
      const hits = searchSettings(term, CONTEXTS.mac!)
      expect(hits.length, term).toBeGreaterThan(0)
      expect(
        hits.every((entry) => entry.id === 'tailscale-feature' || categoryOf(entry.tab).id === 'tailscale'),
        term,
      ).toBe(true)
    }
    for (const id of ['tailscale', 'tailscale-routing', 'tailscale-peers', 'tailscale-coexistence']) {
      const entry = SETTINGS_INDEX.find((item) => item.id === id)!
      expect(entry.requires?.setting).toBe('tailscale-feature')
    }
  })
})
