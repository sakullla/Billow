import { describe, expect, it } from 'vitest'
import {
  HOTKEY_ACTIONS,
  formatVisualRuleLine,
  isValidDnsName,
  normalizeBackupDiffSummary,
  normalizeBandwidthBatchProgress,
  normalizeBandwidthBatchResult,
  normalizeBandwidthTestProgress,
  normalizeBandwidthTestResult,
  normalizeDesktopProcessList,
  normalizeDnsCompareResult,
  normalizeFullOverridePreview,
  normalizeNodeDetailView,
  normalizeNodeServiceProbeResults,
  normalizeOverridePreview,
  normalizeRuleMatchResult,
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
} from './types'

describe('normalizeSnapshot', () => {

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
})

describe('settings for TUN routes, sniffing and extra listeners (R32–R34)', () => {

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

    const ruleWarnings = ['rules[0]: Missing → DIRECT', 'sub-rules[branch][2]: Old → DIRECT']
    const preview = normalizeOverridePreview({
      yaml: 'mode: rule',
      logs: ['ok'],
      rule_warnings: ruleWarnings,
      steps: [{ source_id: 'ov1', name: 'Remote JS', kind: 'script', logs: [], skipped_reason: 'unconfirmed' }],
    })
    expect(preview.steps?.[0]?.skipped_reason).toBe('unconfirmed')
    expect(preview.rule_warnings).toEqual(ruleWarnings)
    expect(normalizeFullOverridePreview({ rule_warnings: ruleWarnings }).rule_warnings).toEqual(ruleWarnings)
    expect(normalizeOverridePreview({ yaml: 'mode: rule' }).rule_warnings).toEqual([])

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

describe('T7 competitive parity contracts (R1–R9)', () => {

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

  it('normalizes R10 latency test settings, delay_kind, batch bandwidth progress/result, and R11 multi-rule wifi scene status', () => {
    const snap = normalizeSnapshot({
      settings: {
        test_mode: 'http_fallback_tcping',
        test_concurrency: 99,
        group_test_urls: { AI: ' https://chat.example/204 ', '': 'https://ignored.example' },
      },
      node_catalog: [
        {
          name: 'Proxy',
          kind: 'manual',
          now: 'HK-01',
          sort: 'default',
          group_type: 'select',
          nodes: [
            { name: 'HK-01', delay_ms: 42, delay_kind: 'tcping', failed: false, selected: true, node_type: 'vless', tags: [] },
            { name: 'JP-01', delay_ms: 80, delay_kind: 'tcping', failed: true, selected: false, node_type: 'ss', tags: [] },
          ],
        },
      ],
    })
    expect(snap.settings.test_mode).toBe('http_fallback_tcping')
    expect(snap.settings.test_concurrency).toBe(32)
    expect(snap.settings.group_test_urls).toEqual({ AI: 'https://chat.example/204' })
    expect(snap.node_catalog[0]?.nodes[0]).toMatchObject({ delay_ms: 42, delay_kind: 'tcping' })
    expect(snap.node_catalog[0]?.nodes[1]?.delay_ms).toBeNull()
    expect(snap.node_catalog[0]?.nodes[1]?.delay_kind).toBeUndefined()

    const batchProg = normalizeBandwidthBatchProgress({
      run_id: 3,
      batch_id: 'b-1',
      completed: 1,
      total: 3,
      current_node: 'JP-01',
      current_bps: 5_000_000,
      total_bytes: 2_000_000,
      max_total_bytes: 200_000_000,
      latest_item: { node: 'HK-01', status: 'done', avg_bps: 8_000_000, peak_bps: 9_000_000, bytes_received: 2_000_000, elapsed_ms: 250, idle_latency_ms: 30, stop_reason: 'completed' },
      done: false,
      cancelled: false,
    })
    expect(batchProg).toMatchObject({
      batch_id: 'b-1',
      completed: 1,
      total: 3,
      current_node: 'JP-01',
      latest_item: { node: 'HK-01', status: 'done', avg_bps: 8_000_000 },
    })

    const batchRes = normalizeBandwidthBatchResult({
      batch_id: 'b-1',
      url: 'https://speed.cloudflare.com/__down',
      total: 2,
      completed: 1,
      total_bytes: 2_000_000,
      cancelled: false,
      budget_exhausted: true,
      items: [
        { node: 'HK-01', status: 'done', avg_bps: 8_000_000, peak_bps: 9_000_000, bytes_received: 2_000_000, elapsed_ms: 250 },
        { node: 'JP-01', status: 'skipped', avg_bps: 0, peak_bps: 0, bytes_received: 0, elapsed_ms: 0, error: 'budget' },
      ],
    })
    expect(batchRes.budget_exhausted).toBe(true)
    expect(batchRes.items.map((i) => i.status)).toEqual(['done', 'skipped'])

    // Legacy wifi scene status automatically migrates trusted_ssids + action into rules.
    const legacyWifi = normalizeWifiSceneStatus({
      enabled: true,
      trusted_ssids: ['Home'],
      action: 'disconnect',
      permission: 'granted',
      platform_mode: 'ios_on_demand',
    })
    expect(legacyWifi.rules).toHaveLength(1)
    expect(legacyWifi.rules?.[0]).toMatchObject({
      id: 'legacy-trusted-wifi',
      condition: 'wifi_ssid',
      ssids: ['Home'],
      actions: { disconnect: true },
    })
    expect(legacyWifi.capabilities?.conditions).toEqual(['wifi_ssid'])
    expect(legacyWifi.capabilities?.background_full_actions).toBe(false)
    expect(legacyWifi.capabilities?.background_actions).toEqual(['disconnect'])
    expect(legacyWifi.capabilities?.limitation_note).toContain('NEOnDemandRule')
    expect(legacyWifi.capabilities?.limitation_note).not.toContain('前台支持全部')

    // Explicit `rules: []` clears rules and mirrored trusted_ssids without resurrecting legacy-trusted-wifi.
    const clearedWifi = normalizeWifiSceneStatus({
      enabled: true,
      trusted_ssids: ['Home'],
      action: 'disconnect',
      rules: [],
      permission: 'granted',
      platform_mode: 'desktop',
    })
    expect(clearedWifi.rules).toEqual([])
    expect(clearedWifi.trusted_ssids).toEqual([])
  })
})
