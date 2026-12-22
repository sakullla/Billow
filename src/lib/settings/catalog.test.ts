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
const DESKTOP_ONLY = ['shortcuts', 'autostart', 'silent-start', 'close-to-tray', 'release-ui', 'tray-speed', 'extra-ports', 'keep-alive', 'process-mode', 'desktop-app-split']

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

describe('settings catalog (5-category consolidation & opt-in Tailscale)', () => {
  it('has five cohesive categories in three groups owning all twelve panes, hiding Tailscale when disabled', () => {
    expect(SETTINGS_CATEGORIES.map((category) => category.id)).toEqual([
      'general', 'proxy', 'network', 'tailscale', 'kernel',
    ])
    expect(SETTINGS_PANES).toHaveLength(12)
    expect(SETTINGS_INDEX).toHaveLength(103)
    expect(SETTINGS_CATEGORIES.find((c) => c.id === 'general')?.panes).toEqual(['general', 'appearance', 'stats'])
    expect(SETTINGS_CATEGORIES.find((c) => c.id === 'proxy')?.panes).toEqual(['proxy', 'tun'])
    expect(SETTINGS_CATEGORIES.find((c) => c.id === 'network')?.panes).toEqual(['network', 'dns', 'nodes'])
    expect(SETTINGS_CATEGORIES.find((c) => c.id === 'tailscale')).toMatchObject({ panes: ['tailscale'], group: 'connection' })
    expect(SETTINGS_CATEGORIES.find((c) => c.id === 'kernel')?.panes).toEqual(['kernel', 'backup', 'about'])

    // Default (Tailscale off): 4 desktop categories, 3 Android categories.
    const desktopDefault = groupedCategories({ ...CONTEXTS.mac!, tailscaleEnabled: false })
    expect(desktopDefault.map((group) => [group.id, group.items.map((item) => item.id)])).toEqual([
      ['connection', ['proxy', 'network']],
      ['app', ['general']],
      ['system', ['kernel']],
    ])
    const androidDefault = groupedCategories({ ...CONTEXTS.android!, tailscaleEnabled: false })
    expect(androidDefault.map((group) => [group.id, group.items.map((item) => item.id)])).toEqual([
      ['connection', ['network']],
      ['app', ['general']],
      ['system', ['kernel']],
    ])

    // With Tailscale enabled: 5 desktop categories, 4 Android categories.
    const desktop = groupedCategories(CONTEXTS.mac!)
    expect(desktop.map((group) => [group.id, group.items.map((item) => item.id)])).toEqual([
      ['connection', ['proxy', 'network', 'tailscale']],
      ['app', ['general']],
      ['system', ['kernel']],
    ])
    const android = groupedCategories(CONTEXTS.android!)
    expect(android.map((group) => [group.id, group.items.map((item) => item.id)])).toEqual([
      ['connection', ['network', 'tailscale']],
      ['app', ['general']],
      ['system', ['kernel']],
    ])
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
    expect(tabOf('wifi-scene')).toBe('general')
    expect(['node-switch', 'test-url', 'test-timeout', 'unified-delay', 'subscription-ua', 'insecure-node-marks', 'node-probe'].map(tabOf)).toEqual(Array(7).fill('nodes'))
    expect(['sniffer', 'sniffer-options', 'process-mode'].map(tabOf)).toEqual(['dns', 'dns', 'dns'])
    expect(['tailscale', 'tailscale-routing', 'tailscale-peers', 'tailscale-coexistence'].map(tabOf)).toEqual([
      'tailscale', 'tailscale', 'tailscale', 'tailscale',
    ])
    expect(['backup-file', 'webdav', 'webdav-auto-sync'].map(tabOf)).toEqual(['backup', 'backup', 'backup'])
    expect(['about', 'app-update', 'data-dir'].map(tabOf)).toEqual(['about', 'about', 'about'])
    expect(SETTINGS_INDEX.some((entry) => (entry.tab as string) === 'behavior')).toBe(false)
  })

  it('keeps the legacy behavior tab and old openSettings(tab, focus) callers landing on the right page', () => {
    expect(categoryOf('behavior').id).toBe('network')
    expect(paneOf('behavior').id).toBe('nodes')
    expect(resolveSettingsTab('behavior')).toBe('nodes')
    // A focus id wins over an outdated tab.
    expect(resolveSettingsTab('behavior', 'sniffer')).toBe('dns')
    expect(resolveSettingsTab('behavior', 'process-mode')).toBe('dns')
    expect(resolveSettingsTab('behavior', 'test-url')).toBe('nodes')
    expect(resolveSettingsTab('general', 'theme')).toBe('appearance')
    expect(resolveSettingsTab('general', 'exit-ip')).toBe('stats')
    expect(resolveSettingsTab('network', 'wifi-scene')).toBe('general')
    expect(resolveSettingsTab('network', 'tailscale')).toBe('tailscale')
    expect(resolveSettingsTab('tailscale')).toBe('tailscale')
    expect(categoryOf('tailscale').id).toBe('tailscale')
    expect(resolveSettingsTab('backup', 'app-update')).toBe('about')
    expect(resolveSettingsTab('general', 'custom-nodes')).toBe('general')
    expect(resolveSettingsTab('general', 'tailscale-feature')).toBe('general')
    expect(resolveSettingsTab('backup', 'webdav-auto-sync')).toBe('backup')
    expect(resolveSettingsTab('tun', 'kill-switch')).toBe('tun')
    expect(categoryOf(resolveSettingsTab('tun')).id).toBe('proxy')
    expect(categoryOf('appearance').id).toBe('general')
    expect(categoryOf('stats').id).toBe('general')
    expect(categoryOf('dns').id).toBe('network')
    expect(categoryOf('nodes').id).toBe('network')
    expect(categoryOf('backup').id).toBe('kernel')
    expect(categoryOf('about').id).toBe('kernel')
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
