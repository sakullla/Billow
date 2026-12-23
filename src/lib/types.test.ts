import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  CUSTOM_PROFILE_ID,
  HOTKEY_ACTIONS,
  PROBE_SERVICES,
  VISUAL_RULE_TYPES,
  formatVisualRuleLine,
  isCidrEntry,
  isPortEntry,
  isValidDnsName,
  parseDnsInput,
  normalizeBackupDiffSummary,
  bandwidthCapability,
  normalizeBandwidthTestProgress,
  normalizeBandwidthTestResult,
  normalizeCustomNodesImportResult,
  normalizeDesktopProcessList,
  normalizeDnsCompareResult,
  normalizeDnsQueryResult,
  normalizeFullOverridePreview,
  normalizeIcon,
  normalizeKernel,
  normalizeLeakCheck,
  normalizeLeakReport,
  normalizeLeakTestItemEvent,
  normalizeNodeDetailView,
  normalizeNodeServiceProbeResults,
  normalizeOverridePreview,
  normalizeParseNodesResult,
  normalizeRuleMatchResult,
  normalizeRuleRow,
  normalizeServiceProbeItemEvent,
  normalizeSnapshot,
  normalizeSnapshotDiffView,
  normalizeSnapshotMeta,
  normalizeSyncStatus,
  normalizeTrafficDetail,
  normalizeTrafficHistory,
  normalizeVisualRulesPreview,
  normalizeWifiSceneStatus,
  normalizeWinServiceStatus,
  visualRuleSupportsNoResolve,
  type BandwidthTestProgress,
  type LeakTestItemEvent,
  type ServiceProbeItemEvent,
} from './types'
import { createDemoBackend } from './demo'
import { applyLocale } from './i18n'
import { leakPhaseLabel, probeCategoryLabel, probeElapsedLabel } from './i18n/diagnostics'
import { createStore, resolvePage } from './store'

describe('normalizeSnapshot', () => {
  it('reuses a catalog at the same revision and clears it when the new revision is empty', () => {
    const previous = normalizeSnapshot({
      node_catalog: [{ name: 'Group', nodes: [{ name: 'Node' }] }],
      node_catalog_revision: 'first',
    })
    const update = normalizeSnapshot({ node_catalog: [], node_catalog_revision: 'first', download: 4224 }, previous)
    expect(update.node_catalog).toBe(previous.node_catalog)
    expect(update.download).toBe(4224)

    const removed = normalizeSnapshot({ node_catalog: [], node_catalog_revision: 'second' }, update)
    expect(removed.node_catalog).toEqual([])
    expect(normalizeSnapshot({ node_catalog: [] }, update).node_catalog).toEqual([])
  })

  it('fills every field from an empty or hostile payload', () => {
    for (const raw of [undefined, null, 42, 'x', [], {}]) {
      const snapshot = normalizeSnapshot(raw)
      expect(snapshot.profiles).toEqual([])
      expect(snapshot.platform).toBe('desktop')
      expect(snapshot.settings.mixed_port).toBeNull()
      expect(snapshot.connections).toEqual([])
      expect(snapshot.kernel_memory).toBeNull()
      expect(snapshot.kernel_uptime_secs).toBeNull()
      expect(snapshot.connection_total).toBe(0)
      expect(snapshot.connections_error).toBeNull()
    }
  })

  it('keeps backend fields and drops malformed rows', () => {
    const snapshot = normalizeSnapshot({
      profiles: [{ id: 'p1', name: 'A', kind: 'local', current: true, total: 0, expire: 0, proxy_count: 4 }],
      mode: 'GLOBAL',
      platform: 'android',
      node_catalog: [{ name: 'G', kind: 'auto', nodes: [{ name: 'n', delay_ms: 30, failed: true }, { name: '' }] }, { name: '' }],
      connections: [{ id: 'c', host: 'a.com', chains: ['x', 3], upload: -1 }],
      logs: [{ level: 'trace', message: 'm', time_ms: 5 }],
      settings: { mixed_port: 7891, allow_lan: true, log_level: '' },
    })
    expect(snapshot.profiles[0]).toMatchObject({ id: 'p1', kind: 'local', total: null, expire: null, proxy_count: 4 })
    expect(snapshot.mode).toBe('global')
    expect(snapshot.platform).toBe('android')
    expect(snapshot.node_catalog).toHaveLength(1)
    expect(snapshot.node_catalog[0].nodes).toEqual([
      { name: 'n', delay_ms: null, failed: true, selected: false, node_type: '', tags: [] },
    ])
    expect(snapshot.connections[0].chains).toEqual(['x'])
    expect(snapshot.connections[0].upload).toBe(0)
    expect(snapshot.logs[0].level).toBe('info')
    expect(snapshot.settings).toMatchObject({ mixed_port: 7891, allow_lan: true, log_level: null })
  })

  it('keeps only remote and inline group icons', () => {
    const group = (icon: unknown) =>
      normalizeSnapshot({ node_catalog: [{ name: 'G', kind: 'manual', icon }] }).node_catalog[0]

    expect(group(' https://icons.example.com/a.png ').icon).toBe('https://icons.example.com/a.png')
    expect(group('HTTP://icons.example.com/a.png').icon).toBe('HTTP://icons.example.com/a.png')
    expect(group('data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=').icon).toBe(
      'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=',
    )
    for (const icon of [
      'file:///tmp/a.png',
      'javascript:alert(1)',
      'ftp://icons.example.com/a.png',
      'https://icons.example.com/a b.png',
      'data:text/html;base64,AAAA',
      '',
      null,
      42,
    ]) {
      expect(group(icon).icon).toBeNull()
    }
    expect(normalizeSnapshot({ node_catalog: [{ name: 'G', kind: 'manual' }] }).node_catalog[0].icon).toBeNull()
  })

  it('reads fixed and hidden groups and keeps a fixed node only on fixable auto groups', () => {
    const [auto, balance, manual, bare] = normalizeSnapshot({
      node_catalog: [
        { name: 'A', kind: 'auto', pinnable: true, fixed: '香港 01', hidden: true },
        { name: 'B', kind: 'auto', pinnable: false, fixed: '香港 01' },
        { name: 'C', kind: 'manual', pinnable: true, fixed: '香港 01', hidden: 'yes' },
        { name: 'D', kind: 'auto', pinnable: true, fixed: '' },
      ],
    }).node_catalog
    expect([auto.pinnable, auto.fixed, auto.hidden]).toEqual([true, '香港 01', true])
    expect([balance.pinnable, balance.fixed, balance.hidden]).toEqual([false, null, false])
    expect([manual.pinnable, manual.fixed, manual.hidden]).toEqual([false, null, false])
    expect([bare.pinnable, bare.fixed]).toEqual([true, null])
  })

  it('accepts only http(s) and image data through normalizeIcon', () => {
    expect(normalizeIcon('https://icons.example.com/a.png')).toBe('https://icons.example.com/a.png')
    expect(normalizeIcon('http://icons.example.com/a.png')).toBe('http://icons.example.com/a.png')
    expect(normalizeIcon('  data:image/png;base64,AAAA  ')).toBe('data:image/png;base64,AAAA')
    for (const rejected of [
      'ftp://icons.example.com/a.png',
      'file:///tmp/a.png',
      'javascript:alert(1)',
      'blob:https://icons.example.com/a',
      '//icons.example.com/a.png',
      'https://icons.example.com/a b.png',
      'data:text/html;base64,AAAA',
      '',
      null,
      undefined,
      42,
      { src: 'https://icons.example.com/a.png' },
    ]) {
      expect(normalizeIcon(rejected)).toBeNull()
    }
    const long = `https://icons.example.com/${'a'.repeat(4000)}.png`
    expect(normalizeIcon(long)).toHaveLength(2048)
  })

  it('keeps the reported runtime figures and leaves missing ones empty', () => {
    const live = normalizeSnapshot({
      kernel_memory: 134217728,
      kernel_uptime_secs: 90,
      connection_total: 620,
      connections: [{ id: 'c', host: 'a.com', chains: ['x'] }],
      connections_error: '连接没有读取',
    })
    expect(live.kernel_memory).toBe(134217728)
    expect(live.kernel_uptime_secs).toBe(90)
    expect(live.connection_total).toBe(620)
    expect(live.connection_total).toBeGreaterThan(live.connections.length)
    expect(live.connections_error).toBe('连接没有读取')

    const hostile = normalizeSnapshot({ kernel_memory: -1, kernel_uptime_secs: 'x', connection_total: -5 })
    expect(hostile.kernel_memory).toBeNull()
    expect(hostile.kernel_uptime_secs).toBeNull()
    expect(hostile.connection_total).toBe(0)
  })

  it('normalizes rule hit, identity and disabled fields and drops unknown ones', () => {
    expect(
      normalizeRuleRow({
        kind: 'DomainSuffix',
        payload: 'example.com',
        proxy: 'DIRECT',
        hit_count: 7,
        last_hit: '2026-11-15T10:00:00Z',
        key: 'domainsuffix|example.com|DIRECT|0',
        disabled: true,
        extra: { hitCount: 99 },
      }),
    ).toEqual({
      kind: 'DomainSuffix',
      payload: 'example.com',
      proxy: 'DIRECT',
      hit_count: 7,
      last_hit: '2026-11-15T10:00:00Z',
      key: 'domainsuffix|example.com|DIRECT|0',
      disabled: true,
    })
    expect(normalizeRuleRow({ kind: 'Match', hit_count: '7', last_hit: '', key: 7 })).toMatchObject({
      hit_count: null,
      last_hit: null,
      key: null,
      disabled: false,
    })
    expect(normalizeRuleRow({})).toEqual({
      kind: '',
      payload: '',
      proxy: '',
      hit_count: null,
      last_hit: null,
      key: null,
      disabled: false,
    })
  })

  it('reads kernel status', () => {
    expect(normalizeKernel({ channel: 'preview', ready: true, version: 'v1' })).toEqual({
      channel: 'preview',
      ready: true,
      version: 'v1',
      failure: null,
    })
    expect(normalizeKernel(null).channel).toBe('stable')
  })

  it('maps saved entries onto pages and falls back to home', () => {
    expect(resolvePage('nodes')).toBe('proxies')
    expect(resolvePage('logs')).toBe('logs')
    expect(resolvePage('diagnostics')).toBe('home')
    expect(resolvePage(null)).toBe('home')
  })

  it('normalizes system proxy, DNS policy/hosts, and GEO URL overrides safely', () => {
    const snapshot = normalizeSnapshot({
      settings: {
        geodata_mode: false,
        geodata_loader: 'memconservative',
        geo_source: 'testingcf',
        geo_urls: {
          geoip: ' https://example.com/geoip.dat ',
          asn: 'https://example.com/asn.mmdb',
        },
        system_proxy: {
          host: ' 127.0.0.2 ',
          mode: 'pac',
          pac_script: 'function FindProxyForURL() { return "DIRECT"; }',
          bypass: ['localhost', '10.*'],
        },
        dns: {
          listen: '127.0.0.1:1053',
          enhanced_mode: 'fake-ip',
          fake_ip_filter_mode: 'whitelist',
          prefer_h3: true,
          cache_algorithm: 'arc',
          use_hosts: true,
          use_system_hosts: false,
          direct_nameserver_follow_policy: true,
          nameserver_policy: {
            'geosite:cn': ['223.5.5.5', '119.29.29.29'],
            ' +.corp.local ': '10.0.0.1',
          },
          hosts: {
            'router.local': ['192.168.1.1'],
          },
        },
      },
    })
    expect(snapshot.settings.geodata_mode).toBe(false)
    expect(snapshot.settings.geodata_loader).toBe('memconservative')
    expect(snapshot.settings.geo_source).toBe('testingcf')
    expect(snapshot.settings.geo_urls).toEqual({
      geoip: 'https://example.com/geoip.dat',
      mmdb: '',
      geosite: '',
      asn: 'https://example.com/asn.mmdb',
    })
    expect(snapshot.settings.system_proxy).toEqual({
      host: '127.0.0.2',
      mode: 'pac',
      pac_script: 'function FindProxyForURL() { return "DIRECT"; }',
      bypass: ['localhost', '10.*'],
    })
    expect(snapshot.settings.dns).toMatchObject({
      listen: '127.0.0.1:1053',
      fake_ip_filter_mode: 'whitelist',
      prefer_h3: true,
      cache_algorithm: 'arc',
      use_hosts: true,
      use_system_hosts: false,
      direct_nameserver_follow_policy: true,
      nameserver_policy: {
        'geosite:cn': ['223.5.5.5', '119.29.29.29'],
        '+.corp.local': ['10.0.0.1'],
      },
      hosts: {
        'router.local': ['192.168.1.1'],
      },
    })
  })
})

describe('DNS query helpers', () => {
  it('accepts hostnames and rejects what the backend would refuse', () => {
    for (const ok of ['example.com', 'Example.COM.', '_sip._tcp.example.com', 'localhost', 'xn--fiqs8s.cn']) {
      expect(isValidDnsName(ok), ok).toBe(true)
    }
    for (const bad of ['', '   ', 'not a domain', 'a..b', '-a.com', 'a-.com', '例子.com', `${'a'.repeat(64)}.com`, 'a/b', `${'a.'.repeat(127)}a`]) {
      expect(isValidDnsName(bad), bad).toBe(false)
    }
  })

  it('reads a domain out of what people paste and names what is wrong', () => {
    for (const [raw, name] of [
      ['https://www.example.com/path?a=1', 'www.example.com'],
      ['www.example.com/path', 'www.example.com'],
      ['example.com:8443', 'example.com'],
      [' Example.com. ', 'Example.com'],
      ['wss://user:pw@chat.example.com/x', 'chat.example.com'],
      ['中国.cn', 'xn--fiqs8s.cn'],
      ['localhost', 'localhost'],
      ['1.1.1.1.example', '1.1.1.1.example'],
    ] as const) {
      expect(parseDnsInput(raw), raw).toEqual({ name, problem: null })
    }
    for (const [raw, problem] of [
      ['', 'empty'], ['  ', 'empty'], ['1.1.1.1', 'ip'], ['999.1.1.1', 'ip'], ['http://1.1.1.1:80/', 'ip'], ['10.0.0.0/8', 'ip'],
      ['2001:db8::1', 'ip'], ['::1', 'ip'], ['[2001:db8::1]:53', 'ip'], ['http://[::1]/', 'ip'], ['not a domain', 'invalid'], ['a..b', 'invalid'],
    ] as const) {
      expect(parseDnsInput(raw), raw).toEqual({ name: null, problem })
    }
  })

  it('normalizes a query result and drops malformed answers', () => {
    expect(normalizeDnsQueryResult(null)).toEqual({ name: '', qtype: '', status: null, answers: [], elapsed_ms: 0, error: null })
    expect(
      normalizeDnsQueryResult({
        name: 'example.com',
        qtype: 'A',
        status: 0,
        answers: [{ type: 'A', value: '1.2.3.4', ttl: 60 }, { type: 'A', value: '' }, 'x', { type: 'A', value: '5.6.7.8', ttl: -1 }],
        elapsed_ms: 18,
        error: '',
      }),
    ).toEqual({
      name: 'example.com',
      qtype: 'A',
      status: 0,
      answers: [
        { type: 'A', value: '1.2.3.4', ttl: 60 },
        { type: 'A', value: '5.6.7.8', ttl: 0 },
      ],
      elapsed_ms: 18,
      error: null,
    })
  })
})

describe('settings for TUN routes, sniffing and extra listeners (R32–R34)', () => {
  it('reads the new settings and profile values, treating absent or empty lists as follow', () => {
    const snapshot = normalizeSnapshot({
      settings: {
        tun: { route_exclude_address: ['192.168.0.0/16'], route_address: [] },
        sniff_ports: { tls: ['443', 8443], http: 'bad' },
        sniff_force_domain: null,
        sniff_override_destination: false,
        socks_port: 0,
        http_port: 70000,
        interface_name: ' en0 ',
        routing_mark: 255,
      },
      config_values: { sniffer: true, socks_port: 7891, tun_route_exclude_address: ['10.0.0.0/8'] },
    })
    const s = snapshot.settings
    expect(s.tun.route_exclude_address).toEqual(['192.168.0.0/16'])
    expect(s.tun.route_address).toBeNull()
    expect(s.sniff_ports).toEqual({ http: null, tls: ['443', '8443'], quic: null })
    expect(s.sniff_force_domain).toBeNull()
    expect(s.sniff_override_destination).toBe(false)
    expect(s.socks_port).toBe(0)
    expect(s.http_port).toBeNull()
    expect(s.interface_name).toBe('en0')
    expect(s.routing_mark).toBe(255)
    expect(snapshot.config_values).toMatchObject({ sniffer: true, socks_port: 7891, tun_route_exclude_address: ['10.0.0.0/8'], redir_port: null })
    expect(normalizeSnapshot({}).settings.interface_name).toBeNull()
  })

  it('accepts IP and network entries the backend accepts, and nothing else', () => {
    for (const ok of ['192.168.0.0/16', '10.0.0.5', '::1/128', 'fd00::/8', '2001:db8::1', '0.0.0.0/0']) expect(isCidrEntry(ok), ok).toBe(true)
    for (const bad of ['300.1.1.0/24', '1.2.3.4/40', 'phone', '1.2.3/24', '::1/129', '1.2.3.4/', '']) expect(isCidrEntry(bad), bad).toBe(false)
  })

  it('accepts a port or a start-end range within 1–65535', () => {
    for (const ok of ['443', '8000-9000', '1', '65535', ' 80 ']) expect(isPortEntry(ok), ok).toBe(true)
    for (const bad of ['70000', '0', '9000-8000', 'abc', '1-', '-5']) expect(isPortEntry(bad), bad).toBe(false)
  })

  it('normalizes custom_nodes, warnings, custom_profile_active, and parse results', () => {
    const snap = normalizeSnapshot({
      active_id: CUSTOM_PROFILE_ID,
      custom_nodes: {
        overlay_enabled: false,
        rules_enabled: true,
        next_node_id: 3,
        next_rule_id: 2,
        nodes: [
          {
            id: 'cn1',
            name: 'AnyTLS 落地',
            enabled: true,
            protocol: 'anytls',
            raw_yaml: 'name: AnyTLS 落地\ntype: anytls\nserver: 1.2.3.4\nport: 443',
            dialer: { kind: 'profile_group', group: '节点选择' },
          },
          { id: '', name: 'dropped' },
        ],
        rules: [
          { id: 'lr1', enabled: true, rule: { kind: 'preset', id: 'ai' }, target: { kind: 'custom_group' } },
          { id: 'lr2', enabled: true, rule: { kind: 'invalid' } },
        ],
      },
      custom_nodes_warnings: [{ code: 'missing_dialer', node_id: 'cn1', rule_id: null, message: '前置不可用' }],
    })
    expect(snap.custom_profile_active).toBe(true)
    expect(snap.custom_nodes.overlay_enabled).toBe(false)
    expect(snap.custom_nodes.nodes).toHaveLength(1)
    expect(snap.custom_nodes.nodes[0]?.dialer).toEqual({ kind: 'profile_group', group: '节点选择' })
    expect(snap.custom_nodes.rules).toHaveLength(1)
    expect(snap.custom_nodes_warnings).toHaveLength(1)
    expect(snap.landing_presets.some((p) => p.id === 'ai')).toBe(true)

    const preview = normalizeParseNodesResult({
      parsed: [
        { name: 'Node A', protocol: 'anytls', server: 'a.example.com', port: 443, raw_yaml: 'name: Node A', note: '' },
        { name: 'Bad Port', protocol: 'socks5', server: 'b.example.com', port: 70000 },
      ],
      errors: [{ index: 1, source: 'bad://x', reason: '不支持' }],
    })
    expect(preview.parsed).toHaveLength(1)
    expect(preview.errors).toHaveLength(1)

    const imported = normalizeCustomNodesImportResult({
      snapshot: { active_id: CUSTOM_PROFILE_ID },
      imported: [{ id: 'cn1', name: 'Node A', protocol: 'anytls' }],
      errors: [],
    })
    expect(imported.snapshot.custom_profile_active).toBe(true)
    expect(imported.imported[0]?.name).toBe('Node A')
  })

  it('normalizes R1–R7 override library, visual rules, snapshots, service, wifi scene, sync, and hotkeys', () => {
    const snap = normalizeSnapshot({
      profiles: [{ id: 'p1', name: 'Main', kind: 'subscription', override_ids: ['ov1', ''] }],
      override_library: [
        {
          id: 'ov1',
          name: 'Remote JS',
          source_kind: 'remote',
          global: true,
          enabled: true,
          content: 'function main(c) { return c }',
          url: 'https://example.com/o.js',
          kind: 'script',
          content_sha256: 'abc',
          needs_script_confirmation: true,
        },
        { id: '', name: 'dropped' },
      ],
      visual_rules: {
        next_id: 4,
        rules: [
          {
            id: 'vr1',
            enabled: true,
            scope: { kind: 'global' },
            rule_type: 'IP-CIDR',
            value: '10.0.0.0/8',
            policy: 'DIRECT',
            no_resolve: true,
            note: 'LAN',
          },
          {
            id: 'vr2',
            enabled: true,
            scope: { kind: 'profile', profile_id: 'p1' },
            rule_type: 'DOMAIN-SUFFIX',
            value: 'example.com',
            policy: 'Proxy',
            no_resolve: true, // stripped for non-IP rules
          },
          { id: 'vr3', rule_type: 'INVALID' },
        ],
      },
      visual_rule_warnings: [{ rule_id: 'vr2', policy: 'Proxy', reason: '目标策略不存在' }],
    })

    expect(snap.profiles[0]?.override_ids).toEqual(['ov1'])
    expect(snap.override_library).toHaveLength(1)
    expect(snap.override_library[0]?.needs_script_confirmation).toBe(true)
    expect(snap.visual_rules.rules).toHaveLength(2)
    expect(snap.visual_rules.rules[0]?.no_resolve).toBe(true)
    expect(snap.visual_rules.rules[1]?.no_resolve).toBe(false)
    expect(snap.visual_rule_warnings).toHaveLength(1)
    expect(visualRuleSupportsNoResolve('IP-CIDR')).toBe(true)
    expect(visualRuleSupportsNoResolve('DOMAIN-SUFFIX')).toBe(false)
    expect(formatVisualRuleLine(snap.visual_rules.rules[0]!)).toBe('IP-CIDR,10.0.0.0/8,DIRECT,no-resolve')
    expect(formatVisualRuleLine(snap.visual_rules.rules[1]!)).toBe('DOMAIN-SUFFIX,example.com,Proxy')

    const preview = normalizeOverridePreview({
      yaml: 'mode: rule',
      logs: ['ok'],
      steps: [{ source_id: 'ov1', name: 'Remote JS', kind: 'script', logs: [], skipped_reason: 'unconfirmed' }],
    })
    expect(preview.steps?.[0]?.skipped_reason).toBe('unconfirmed')

    const vrPreview = normalizeVisualRulesPreview({
      lines: ['DOMAIN-SUFFIX,example.com,DIRECT', 'DOMAIN-SUFFIX,fallback.example,DIRECT'],
      before_match_lines: ['DOMAIN-SUFFIX,fallback.example,DIRECT'],
      warnings: [{ rule_id: 'vr2', policy: 'Missing', reason: 'missing' }],
    })
    expect(vrPreview.lines).toEqual(['DOMAIN-SUFFIX,example.com,DIRECT', 'DOMAIN-SUFFIX,fallback.example,DIRECT'])
    expect(vrPreview.before_match_lines).toEqual(['DOMAIN-SUFFIX,fallback.example,DIRECT'])
    expect(vrPreview.warnings).toHaveLength(1)
    expect(normalizeVisualRulesPreview({ lines: ['DOMAIN,a.com,DIRECT'] }).before_match_lines).toEqual([])

    const meta = normalizeSnapshotMeta({
      id: 'snap-1',
      created_ms: 1000,
      trigger: 'yaml_edit',
      scope: { kind: 'profile', profile_id: 'p1', profile_name: 'Main' },
      content_sha256: 'deadbeef',
      byte_size: 256,
      proxy_count: 10,
      rule_count: 20,
      summary: 'Main',
    })
    expect(meta?.scope).toEqual({ kind: 'profile', profile_id: 'p1', profile_name: 'Main' })
    const diffView = normalizeSnapshotDiffView({ meta, snapshot_text: 'a', current_text: 'b' })
    expect(diffView.snapshot_text).toBe('a')
    expect(diffView.current_text).toBe('b')

    expect(normalizeWinServiceStatus({ supported: true, state: 'needs_repair', service_name: 'BillowKernelService' })).toMatchObject({
      supported: true,
      state: 'needs_repair',
    })
    expect(normalizeWifiSceneStatus({ enabled: true, trusted_ssids: ['Home'], action: 'disconnect', permission: 'denied', active: false, platform_mode: 'desktop' })).toMatchObject({
      enabled: true,
      trusted_ssids: ['Home'],
      action: 'disconnect',
      permission: 'denied',
    })
    expect(
      normalizeSyncStatus({
        enabled: true,
        phase: 'conflict',
        conflict: { remote_file: 'billow-sync-r000002-mac-20261209-000000.json', remote_rev: 2, local_hash: 'a', remote_hash: 'b' },
      }),
    ).toMatchObject({
      enabled: true,
      phase: 'conflict',
      conflict: { remote_rev: 2 },
    })

    expect(HOTKEY_ACTIONS).toContain('mode-cycle')
    expect(HOTKEY_ACTIONS).toContain('test-all')
    expect(HOTKEY_ACTIONS).toContain('refresh-all')
    expect(HOTKEY_ACTIONS).toContain('copy-proxy-env')
  })
})

describe('Network check progressive streaming bridge (R8)', () => {
  afterEach(() => {
    applyLocale('zh-CN')
    vi.useRealTimers()
  })

  it('normalizes service-probe-item, leak-test-item, and LeakCheck elapsed_ms safely', () => {
    expect(PROBE_SERVICES.filter((s) => s.category === 'ai').map((s) => s.id)).toEqual(['chatgpt', 'claude', 'gemini'])
    expect(PROBE_SERVICES.filter((s) => s.category === 'streaming').map((s) => s.id)).toEqual([
      'netflix',
      'youtube_premium',
      'disney_plus',
      'spotify',
      'tiktok',
    ])
    expect(PROBE_SERVICES.filter((s) => s.category === 'gaming').map((s) => s.id)).toEqual(['steam'])

    expect(
      normalizeServiceProbeItemEvent({
        run_id: 7,
        node: 'JP 01',
        result: { id: 'chatgpt', name: 'ChatGPT', status: 'available', region: 'JP', elapsed_ms: 145 },
      }),
    ).toEqual({
      run_id: 7,
      node: 'JP 01',
      result: { id: 'chatgpt', name: 'ChatGPT', status: 'available', region: 'JP', reason: null, elapsed_ms: 145 },
    })
    expect(normalizeServiceProbeItemEvent({ run_id: 7, result: { id: '' } })).toBeNull()
    expect(normalizeServiceProbeItemEvent(null)).toBeNull()

    const checkWithMs = normalizeLeakCheck({ status: 'safe', reason: 'dns_exit_side', elapsed_ms: 164.8 }, 'dns')
    expect(checkWithMs.elapsed_ms).toBe(164)
    const checkWithoutMs = normalizeLeakCheck({ status: 'incomplete', reason: 'cancelled' }, 'ipv6')
    expect('elapsed_ms' in checkWithoutMs).toBe(false)

    const report = normalizeLeakReport({
      dns: { status: 'safe', reason: 'dns_exit_side', elapsed_ms: 150 },
      ipv6: { status: 'risk', reason: 'ipv6_bypasses_proxy', elapsed_ms: 90 },
      webrtc: { status: 'incomplete', reason: 'cancelled' },
    })
    expect(report.dns.elapsed_ms).toBe(150)
    expect(report.ipv6.elapsed_ms).toBe(90)
    expect(report.webrtc.elapsed_ms).toBeUndefined()

    const exitEvent = normalizeLeakTestItemEvent({
      run_id: 12,
      phase: 'exit_ip',
      exit_ip: { ip: '203.0.113.42', region: 'JP', isp: 'KDDI', service: 'ip.sb', time_ms: 1000, country_code: 'JP' },
    })
    expect(exitEvent).toMatchObject({ run_id: 12, phase: 'exit_ip', exit_ip: { ip: '203.0.113.42', country_code: 'JP' } })

    const phaseEvent = normalizeLeakTestItemEvent({
      run_id: 12,
      phase: 'dns',
      check: { status: 'safe', reason: 'dns_exit_side', elapsed_ms: 111 },
    })
    expect(phaseEvent).toMatchObject({
      run_id: 12,
      phase: 'dns',
      check: { id: 'dns', status: 'safe', elapsed_ms: 111 },
    })
    expect(normalizeLeakTestItemEvent({ run_id: 12, phase: 'unknown' })).toBeNull()
  })

  it('translates diagnostic categories, leak phases, and formats latency in both languages', () => {
    applyLocale('zh-CN')
    expect(probeCategoryLabel('ai')).toBe('AI 服务')
    expect(probeCategoryLabel('streaming')).toBe('流媒体与内容')
    expect(probeCategoryLabel('gaming')).toBe('游戏平台')
    expect(leakPhaseLabel('exit_ip')).toBe('代理出口')
    expect(leakPhaseLabel('dns')).toBe('DNS 泄漏')
    expect(probeElapsedLabel(186.4)).toBe('186 ms')
    expect(probeElapsedLabel(null)).toBe('')

    applyLocale('en')
    expect(probeCategoryLabel('ai')).toBe('AI Services')
    expect(probeCategoryLabel('streaming')).toBe('Streaming & Media')
    expect(probeCategoryLabel('gaming')).toBe('Gaming')
    expect(leakPhaseLabel('exit_ip')).toBe('Proxy exit')
    expect(leakPhaseLabel('dns')).toBe('DNS leak')
  })

  it('streams demo serviceProbe & leakTest progressively and preserves completed leak phases on cancel', async () => {
    vi.useFakeTimers()
    const backend = createDemoBackend()
    const store = createStore(backend)
    try {
      await store.start()
      const connectTask = store.connect()
      await vi.advanceTimersByTimeAsync(800)
      await connectTask

      // Progressive serviceProbe streaming
      const seenServices: ServiceProbeItemEvent[] = []
      const run1 = store.nextProbeRunId()
      const offService = store.onServiceProbeItem((ev) => seenServices.push(ev), run1)
      const probePromise = store.serviceProbe(null, ['chatgpt', 'netflix', 'steam'], run1)
      await vi.advanceTimersByTimeAsync(85)
      expect(seenServices.map((e) => e.result.id)).toEqual(['chatgpt'])
      expect(seenServices[0]?.run_id).toBe(run1)
      await vi.advanceTimersByTimeAsync(200)
      const finalServices = await probePromise
      offService()
      expect(finalServices.map((r) => r.id)).toEqual(['chatgpt', 'netflix', 'steam'])
      expect(seenServices.map((e) => e.result.id)).toEqual(['chatgpt', 'netflix', 'steam'])

      // Progressive leakTest streaming + mid-run cancel preserving completed DNS phase
      const seenPhases: LeakTestItemEvent[] = []
      const run2 = store.nextProbeRunId()
      const offLeak = store.onLeakTestItem((ev) => seenPhases.push(ev), run2)
      const leakPromise = store.leakTest(null, run2)
      await vi.advanceTimersByTimeAsync(85)
      expect(seenPhases.map((e) => e.phase)).toEqual(['exit_ip'])
      expect(seenPhases[0]?.exit_ip?.ip).toBe('203.0.113.42')

      await vi.advanceTimersByTimeAsync(125)
      expect(seenPhases.map((e) => e.phase)).toEqual(['exit_ip', 'dns'])
      expect(seenPhases[1]?.check?.status).toBe('risk')
      expect(seenPhases[1]?.check?.elapsed_ms).toBeGreaterThan(0)

      // Cancel during IPv6 phase: completed DNS stays intact, IPv6 & WebRTC marked cancelled
      await store.cancelServiceProbe()
      await vi.advanceTimersByTimeAsync(50)
      const partial = await leakPromise
      offLeak()
      expect(partial.dns.status).toBe('risk')
      expect(partial.dns.elapsed_ms).toBeGreaterThan(0)
      expect(partial.ipv6).toMatchObject({ id: 'ipv6', status: 'incomplete', reason: 'cancelled' })
      expect(partial.webrtc).toMatchObject({ id: 'webrtc', status: 'incomplete', reason: 'cancelled' })
    } finally {
      store.stop()
    }
  })

  it('drops stale service-probe-item and leak-test-item events from retired run_ids', async () => {
    const hooks: {
      service: ((ev: ServiceProbeItemEvent) => void) | null
      leak: ((ev: LeakTestItemEvent) => void) | null
    } = { service: null, leak: null }
    const base = createDemoBackend()
    const backend = {
      ...base,
      async onServiceProbeItem(handler: (ev: ServiceProbeItemEvent) => void) {
        hooks.service = handler
        return () => {
          hooks.service = null
        }
      },
      async onLeakTestItem(handler: (ev: LeakTestItemEvent) => void) {
        hooks.leak = handler
        return () => {
          hooks.leak = null
        }
      },
      serviceProbe: vi.fn(
        () =>
          new Promise<never>(() => {
            /* intentionally pending while testing live filtering */
          }),
      ),
      leakTest: vi.fn(
        () =>
          new Promise<never>(() => {
            /* intentionally pending while testing live filtering */
          }),
      ),
    }
    const store = createStore(backend)
    try {
      await store.start()
      const receivedServices: number[] = []
      const receivedLeaks: number[] = []
      const offS = store.onServiceProbeItem((ev) => {
        if (ev.run_id != null) receivedServices.push(ev.run_id)
      })
      const offL = store.onLeakTestItem((ev) => {
        if (ev.run_id != null) receivedLeaks.push(ev.run_id)
      })

      const s1 = store.nextProbeRunId()
      void store.serviceProbe(null, null, s1)
      hooks.service?.({
        run_id: s1,
        node: null,
        result: { id: 'chatgpt', name: 'ChatGPT', status: 'available', region: 'US', reason: null, elapsed_ms: 100 },
      })
      await store.cancelServiceProbe()
      // Late event from cancelled s1 must be dropped.
      hooks.service?.({
        run_id: s1,
        node: null,
        result: { id: 'claude', name: 'Claude', status: 'available', region: 'US', reason: null, elapsed_ms: 110 },
      })
      const s2 = store.nextProbeRunId()
      void store.serviceProbe(null, null, s2)
      hooks.service?.({
        run_id: s1,
        node: null,
        result: { id: 'gemini', name: 'Gemini', status: 'available', region: 'US', reason: null, elapsed_ms: 120 },
      })
      hooks.service?.({
        run_id: s2,
        node: null,
        result: { id: 'chatgpt', name: 'ChatGPT', status: 'available', region: 'US', reason: null, elapsed_ms: 95 },
      })
      expect(receivedServices).toEqual([s1, s2])

      const l1 = store.nextProbeRunId()
      void store.leakTest(null, l1)
      hooks.leak?.({ run_id: l1, phase: 'exit_ip', exit_ip: null })
      await store.cancelServiceProbe()
      hooks.leak?.({
        run_id: l1,
        phase: 'dns',
        check: { id: 'dns', status: 'safe', reason: 'dns_exit_side', evidence: [], suggestions: [], elapsed_ms: 50 },
      })
      const l2 = store.nextProbeRunId()
      void store.leakTest(null, l2)
      hooks.leak?.({ run_id: l1, phase: 'ipv6', check: { id: 'ipv6', status: 'safe', reason: 'ipv6_no_egress', evidence: [], suggestions: [] } })
      hooks.leak?.({ run_id: l2, phase: 'exit_ip', exit_ip: null })
      expect(receivedLeaks).toEqual([l1, l2])

      offS()
      offL()
    } finally {
      store.stop()
    }
  })

  it('streams all nodes when sequential multi-node serviceProbe calls share one run_id and drops stale events after cancel', async () => {
    vi.useFakeTimers()
    const backend = createDemoBackend()
    const store = createStore(backend)
    try {
      await store.start()
      const connectTask = store.connect()
      await vi.advanceTimersByTimeAsync(800)
      await connectTask
      const saveTask = store.saveSettings({ node_probe: true })
      await vi.advanceTimersByTimeAsync(300)
      await saveTask

      const sharedRunId = store.nextProbeRunId()
      const streamed: { node: string | null; id: string }[] = []
      const off = store.onServiceProbeItem((ev) => {
        streamed.push({ node: ev.node, id: ev.result.id })
      }, sharedRunId)

      const firstNode = store.serviceProbe('日本 01', ['chatgpt', 'netflix'], sharedRunId)
      await vi.advanceTimersByTimeAsync(200)
      await firstNode

      const secondNode = store.serviceProbe('美国 01', ['chatgpt', 'netflix'], sharedRunId)
      await vi.advanceTimersByTimeAsync(200)
      await secondNode

      expect(streamed).toEqual([
        { node: '日本 01', id: 'chatgpt' },
        { node: '日本 01', id: 'netflix' },
        { node: '美国 01', id: 'chatgpt' },
        { node: '美国 01', id: 'netflix' },
      ])

      // Cancelling retires sharedRunId: any further events emitted during/after cancel are dropped.
      const thirdNode = store.serviceProbe('香港 01', ['chatgpt', 'netflix'], sharedRunId)
      await vi.advanceTimersByTimeAsync(50)
      await store.cancelServiceProbe()
      await vi.advanceTimersByTimeAsync(200)
      await thirdNode
      expect(streamed).toHaveLength(4)

      off()
    } finally {
      store.stop()
    }
  })
})

describe('T7 competitive parity contracts (R1–R9)', () => {
  it('supports RULE-SET and IP-ASN no-resolve plus all 16 visual rule types and position', () => {
    expect(VISUAL_RULE_TYPES).toEqual([
      'DOMAIN',
      'DOMAIN-SUFFIX',
      'DOMAIN-KEYWORD',
      'DOMAIN-REGEX',
      'DOMAIN-WILDCARD',
      'IP-CIDR',
      'IP-CIDR6',
      'SRC-IP-CIDR',
      'GEOIP',
      'GEOSITE',
      'IP-ASN',
      'RULE-SET',
      'PROCESS-NAME',
      'PROCESS-PATH',
      'DST-PORT',
      'NETWORK',
    ])
    expect(visualRuleSupportsNoResolve('RULE-SET')).toBe(true)
    expect(visualRuleSupportsNoResolve('IP-ASN')).toBe(true)
    expect(visualRuleSupportsNoResolve('IP-CIDR')).toBe(true)
    expect(visualRuleSupportsNoResolve('IP-CIDR6')).toBe(true)
    expect(visualRuleSupportsNoResolve('GEOIP')).toBe(true)
    expect(visualRuleSupportsNoResolve('DOMAIN-REGEX')).toBe(false)
    expect(visualRuleSupportsNoResolve('NETWORK')).toBe(false)

    expect(
      formatVisualRuleLine({ rule_type: 'RULE-SET', value: 'ads', policy: 'REJECT', no_resolve: true }),
    ).toBe('RULE-SET,ads,REJECT,no-resolve')
    expect(
      formatVisualRuleLine({ rule_type: 'IP-ASN', value: '13335', policy: 'DIRECT', no_resolve: true }),
    ).toBe('IP-ASN,13335,DIRECT,no-resolve')
    expect(
      formatVisualRuleLine({ rule_type: 'DOMAIN-REGEX', value: '^.*\\.example\\.com$', policy: 'Proxy', no_resolve: true }),
    ).toBe('DOMAIN-REGEX,^.*\\.example\\.com$,Proxy')

    const snap = normalizeSnapshot({
      visual_rules: {
        next_id: 3,
        rules: [
          {
            id: 'vr1',
            rule_type: 'RULE-SET',
            value: 'cn-ip',
            policy: 'DIRECT',
            no_resolve: true,
            position: 'before_match',
          },
          {
            id: 'vr2',
            rule_type: 'NETWORK',
            value: 'udp',
            policy: 'REJECT',
            no_resolve: true,
          },
        ],
      },
    })
    expect(snap.visual_rules.rules[0]).toMatchObject({
      rule_type: 'RULE-SET',
      no_resolve: true,
      position: 'before_match',
    })
    expect(snap.visual_rules.rules[1]).toMatchObject({
      rule_type: 'NETWORK',
      no_resolve: false,
      position: 'prepend',
    })
  })

  it('normalizes composite profiles, desktop app split, DNS advanced fields, linux proxy status, and new views', () => {
    const snap = normalizeSnapshot({
      profiles: [
        {
          id: 'c1',
          name: 'Merged',
          kind: 'composite',
          composite: {
            member_ids: ['p1', 'p2'],
            include_custom_nodes: true,
            include_keywords: ['HK'],
            exclude_keywords: ['过期'],
            dedup: 'append_index',
            auto_resync: false,
            missing_members: ['p3'],
          },
        },
      ],
      settings: {
        desktop_app_split: { enabled: true, mode: 'include', processes: ['firefox', 'curl'] },
        dns: {
          fake_ip_range6: 'fc00::/18',
          fallback_filter: { geoip: false, geoip_code: 'us', ipcidr: ['240.0.0.0/4'], domain: ['+.google.com'], geosite: ['gfw'] },
          proxy_server_nameserver_policy: { '+.sub.example.com': ['223.5.5.5'] },
        },
      },
      linux_system_proxy: {
        desktop: 'unsupported_wm',
        wm_name: 'Hyprland',
        supported: false,
        reason: 'no system proxy protocol',
        env_command: 'export https_proxy=http://127.0.0.1:7890',
      },
    })
    expect(snap.profiles[0]).toMatchObject({
      kind: 'composite',
      composite: {
        member_ids: ['p1', 'p2'],
        include_custom_nodes: true,
        dedup: 'append_index',
        auto_resync: false,
        missing_members: ['p3'],
      },
    })
    expect(snap.settings.desktop_app_split).toEqual({
      enabled: true,
      mode: 'include',
      processes: ['firefox', 'curl'],
    })
    expect(snap.settings.dns.fake_ip_range6).toBe('fc00::/18')
    expect(snap.settings.dns.fallback_filter).toEqual({
      geoip: false,
      geoip_code: 'US',
      ipcidr: ['240.0.0.0/4'],
      domain: ['+.google.com'],
      geosite: ['gfw'],
    })
    expect(snap.settings.dns.proxy_server_nameserver_policy).toEqual({
      '+.sub.example.com': ['223.5.5.5'],
    })
    expect(snap.linux_system_proxy).toMatchObject({
      desktop: 'unsupported_wm',
      wm_name: 'Hyprland',
      supported: false,
    })

    expect(normalizeSnapshotMeta({ id: 's1', trigger: 'manual_checkpoint', scope: { kind: 'workspace' } })?.trigger).toBe(
      'manual_checkpoint',
    )
    expect(
      normalizeNodeDetailView({
        name: 'HK 01',
        protocol: 'vless',
        source: 'provider_cache',
        server: 'hk.example.com',
        port: 443,
        fields: [{ key: 'uuid', value: 'secret', sensitive: true }],
        share_uri: 'vless://secret@hk.example.com:443#HK',
      }),
    ).toMatchObject({
      source: 'provider_cache',
      has_sensitive_fields: true,
      share_uri: 'vless://secret@hk.example.com:443#HK',
    })
    expect(
      normalizeFullOverridePreview({
        profile_id: 'p1',
        profile_name: 'Main',
        stages: [{ stage: 'raw', label: 'Raw', counts: { proxies: 2, proxy_groups: 1, rules: 5, lines: 20 }, total_lines: 20 }],
        final_yaml: 'mode: rule',
        final_total_lines: 1,
      }),
    ).toMatchObject({ profile_id: 'p1', stages: [{ stage: 'raw', counts: { proxies: 2 } }] })
    expect(
      normalizeBackupDiffSummary({
        has_changes: true,
        categories: [{ category: 'profiles', changed: true, local_count: 1, remote_count: 2, added: ['B'], name_conflicts: ['A'] }],
      }),
    ).toMatchObject({ has_changes: true, categories: [{ category: 'profiles', added: ['B'], name_conflicts: ['A'] }] })
    expect(
      normalizeDnsCompareResult({
        name: 'example.com',
        qtype: 'A',
        direct: { name: 'example.com', qtype: 'A', answers: [{ type: 'A', value: '93.184.215.14', ttl: 60 }] },
        proxy: { name: 'example.com', qtype: 'A', answers: [{ type: 'A', value: '198.18.0.10', ttl: 1 }] },
        direct_server: '223.5.5.5:53',
        differs: true,
        fake_ip_detected: true,
      }),
    ).toMatchObject({ differs: true, fake_ip_detected: true, direct_server: '223.5.5.5:53' })
    expect(
      normalizeRuleMatchResult({
        normalized_host: 'example.cn',
        effective_src_ip: '192.168.1.10',
        effective_network: 'tcp',
        dns_used: true,
        resolved_ips: ['114.114.114.114'],
        fake_ip_detected: false,
      }),
    ).toMatchObject({
      effective_src_ip: '192.168.1.10',
      effective_network: 'tcp',
      dns_used: true,
      resolved_ips: ['114.114.114.114'],
    })
    expect(normalizeDesktopProcessList({ supported: true, processes: [{ name: 'Billow', protected: true }] })).toEqual({
      supported: true,
      reason: null,
      processes: [{ name: 'Billow', path: null, protected: true }],
    })
    const traffic = normalizeTrafficHistory({
      today: '2026-12-20',
      hourly_today: [{ hour: 9, upload: 100, download: 500 }],
    })
    expect(traffic.hourly_today).toHaveLength(24)
    expect(traffic.hourly_today?.[9]).toEqual({ hour: 9, upload: 100, download: 500 })
    // Missing hours are unavailable, not 24 slots of zero.
    expect(traffic).toMatchObject({ hourly: [], hourly_available: false, recorded_since: null })
    const day = normalizeTrafficHistory({
      today: '2026-12-20',
      from: '2026-12-18',
      to: '2026-12-18',
      hourly: [{ hour: 3, upload: 1, download: 2 }, { hour: 24, upload: 9, download: 9 }],
      hourly_available: true,
      recorded_since: '2026-12-01',
    })
    expect(day.hourly).toHaveLength(24)
    expect(day.hourly?.[3]).toEqual({ hour: 3, upload: 1, download: 2 })
    expect(day).toMatchObject({ hourly_available: true, recorded_since: '2026-12-01' })

    const detail = normalizeTrafficDetail({
      enabled: true,
      kind: 'node',
      name: '*direct*',
      from: '2026-12-19',
      to: '2026-12-20',
      retention_days: 30,
      links_since: '2026-12-20',
      folded_kinds: ['node', 'domain', 'group', 1],
      upload: 1,
      download: 2,
      direct: 3,
      daily: [{ date: '2026-12-19', recorded: false }, { date: '2026-12-20', upload: 1, download: 2, recorded: true }, null],
      apps: [{ name: 'curl', upload: 1, download: 2, direct: 3 }, { upload: 4 }],
    })
    expect(detail).toMatchObject({ kind: 'node', links_since: '2026-12-20', proxy: 0, direct: 3, domains: [], nodes: [] })
    expect(detail.folded_kinds).toEqual(['domain', 'node'])
    expect(detail.daily).toEqual([
      { date: '2026-12-19', upload: 0, download: 0, recorded: false },
      { date: '2026-12-20', upload: 1, download: 2, recorded: true },
    ])
    expect(detail.apps).toEqual([{ name: 'curl', upload: 1, download: 2, proxy: 0, direct: 3 }])
    expect(normalizeTrafficDetail(null)).toMatchObject({ links_since: null, folded_kinds: [], daily: [], apps: [] })
    expect(
      normalizeNodeServiceProbeResults([{ node: 'JP 01', results: [{ id: 'chatgpt', name: 'ChatGPT', status: 'available', elapsed_ms: 80 }] }]),
    ).toMatchObject([{ node: 'JP 01', error: null }])
    const progress: BandwidthTestProgress | null = normalizeBandwidthTestProgress({
      run_id: 3,
      url: 'https://speed.cloudflare.com/__down?bytes=26214400',
      bytes_received: 1024,
      avg_bps: 2048,
      peak_bps: 4096,
      done: true,
      stop_reason: 'max_bytes',
    })
    expect(progress).toMatchObject({ run_id: 3, test_id: null, done: true, stop_reason: 'max_bytes' })
    expect(
      normalizeBandwidthTestResult({ url: 'https://speed.cloudflare.com', bytes_received: 1024, elapsed_ms: 500, avg_bps: 2048, peak_bps: 4096, stop_reason: 'max_duration' }),
    ).toMatchObject({ stop_reason: 'max_duration', avg_bps: 2048 })
  })

  it('keeps unmeasured speed test figures apart from zero and tells what a source supports', () => {
    const bare = normalizeBandwidthTestResult({ url: 'https://example.com/a', bytes_received: 5, stop_reason: 'completed' })
    expect(bare).toMatchObject({
      upload: null,
      upload_error: null,
      idle_latency_ms: null,
      jitter_ms: null,
      download_latency_ms: null,
      upload_latency_ms: null,
      total_bytes: 5,
    })
    expect(
      normalizeBandwidthTestProgress({
        url: 'https://example.com/a',
        phase: 'upload',
        phase_max_bytes: 30,
        upload_current_bps: 9,
        upload: { bytes_sent: 10, elapsed_ms: 2, avg_bps: 5, peak_bps: 6 },
        idle_latency_ms: 0.4,
        download_error: 'http_403',
      }),
    ).toMatchObject({
      phase: 'upload',
      phase_max_bytes: 30,
      upload_current_bps: 9,
      upload: { bytes_sent: 10, stop_reason: null },
      idle_latency_ms: 0.4,
      download_error: 'http_403',
      done: false,
    })
    expect(bandwidthCapability('cloudflare')).toEqual({ upload: true, latency: true })
    for (const source of ['hetzner', 'cachefly', 'custom', null]) {
      expect(bandwidthCapability(source)).toEqual({ upload: false, latency: false })
    }
  })
})
