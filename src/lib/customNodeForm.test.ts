import { describe, expect, it } from 'vitest'
import {
  CUSTOM_NODE_PROTOCOLS,
  defaultCustomNodeForm,
  defaultTailscaleAuthMode,
  hasTailscaleAdvancedValues,
  isServerlessProtocol,
  normalizeFormProtocol,
  parseCustomNodeYaml,
  parseTailscaleNodeMeta,
  quoteYamlScalar,
  serializeCustomNodeForm,
  uniqueCustomNodeName,
  validateCustomNodeForm,
  validateTailscaleFormFields,
} from './customNodeForm'

describe('customNodeForm', () => {
  it('supports all 10 protocols including tailscale and normalizes common aliases', () => {
    expect(CUSTOM_NODE_PROTOCOLS).toEqual([
      'socks5',
      'http',
      'ss',
      'trojan',
      'vmess',
      'vless',
      'hysteria2',
      'tuic',
      'anytls',
      'tailscale',
    ])
    expect(normalizeFormProtocol('hy2')).toBe('hysteria2')
    expect(normalizeFormProtocol('https')).toBe('http')
    expect(normalizeFormProtocol('socks5h')).toBe('socks5')
    expect(normalizeFormProtocol('shadowsocks')).toBe('ss')
    expect(normalizeFormProtocol('Tailscale')).toBe('tailscale')
    expect(normalizeFormProtocol('wireguard')).toBeNull()
    expect(isServerlessProtocol('tailscale')).toBe(true)
    expect(isServerlessProtocol('socks5')).toBe(false)
  })

  it('round-trips VLESS Reality + WS/extra nested and top-level YAML keys without data loss', () => {
    const yaml = [
      'name: VLESS Reality 落地',
      'type: vless',
      'server: vless.example.com',
      'port: 443',
      'uuid: 22222222-2222-2222-2222-222222222222',
      'flow: xtls-rprx-vision',
      'tls: true',
      'servername: www.microsoft.com',
      'client-fingerprint: chrome',
      'alpn: [h2, http/1.1]',
      'reality-opts:',
      '  public-key: PUBKEY123',
      '  short-id: abcd',
      '  support-x25519mlkem768: true',
      'smux:',
      '  enabled: true',
      '  protocol: h2mux',
      'tfo: true',
      'dialer-proxy: 节点选择',
    ].join('\n')

    const parsed = parseCustomNodeYaml(yaml)
    expect(parsed.form).not.toBeNull()
    expect(parsed.form?.protocol).toBe('vless')
    expect(parsed.form?.uuid).toBe('22222222-2222-2222-2222-222222222222')
    expect(parsed.form?.flow).toBe('xtls-rprx-vision')
    expect(parsed.form?.sni).toBe('www.microsoft.com')
    expect(parsed.form?.reality_public_key).toBe('PUBKEY123')
    expect(parsed.form?.reality_short_id).toBe('abcd')
    expect(parsed.form?.alpn).toBe('h2, http/1.1')
    expect(parsed.extraNested.realityOpts).toEqual(['support-x25519mlkem768: true'])
    expect(parsed.extraLines).toEqual(['smux:', '  enabled: true', '  protocol: h2mux', 'tfo: true'])
    expect(parsed.extraFieldCount).toBe(3)

    // Edit one field and re-serialize: all unmapped keys stay intact and dialer-proxy stays omitted.
    parsed.form!.port = 8443
    const out = serializeCustomNodeForm(parsed.form!, parsed.extraLines, parsed.extraNested)
    expect(out).toContain('port: 8443')
    expect(out).toContain('public-key: PUBKEY123')
    expect(out).toContain('short-id: abcd')
    expect(out).toContain('  support-x25519mlkem768: true')
    expect(out).toContain('smux:\n  enabled: true\n  protocol: h2mux')
    expect(out).toContain('tfo: true')
    expect(out).not.toContain('dialer-proxy')

    // Re-parse the serialized output and verify idempotence.
    const reparsed = parseCustomNodeYaml(out)
    expect(reparsed.form).toEqual(parsed.form)
    expect(reparsed.extraLines).toEqual(parsed.extraLines)
    expect(reparsed.extraNested).toEqual(parsed.extraNested)
  })

  it('round-trips VMess WS, Trojan gRPC, Shadowsocks, Hysteria2, TUIC, AnyTLS, SOCKS5, and HTTP', () => {
    const cases: { name: string; yaml: string; assert: (f: NonNullable<ReturnType<typeof parseCustomNodeYaml>['form']>) => void }[] = [
      {
        name: 'ss',
        yaml: 'name: SS-01\ntype: ss\nserver: ss.example.com\nport: 8388\ncipher: 2022-blake3-aes-128-gcm\npassword: key123\nplugin: obfs\nplugin-opts:\n  mode: tls',
        assert: (f) => {
          expect(f.protocol).toBe('ss')
          expect(f.cipher).toBe('2022-blake3-aes-128-gcm')
          expect(f.password).toBe('key123')
        },
      },
      {
        name: 'vmess',
        yaml: 'name: VMess-WS\ntype: vmess\nserver: vm.example.com\nport: 443\nuuid: 11111111-1111-1111-1111-111111111111\nalterId: 0\ncipher: auto\ntls: true\nservername: cdn.example.com\nnetwork: ws\nws-opts:\n  path: /vm\n  max-early-data: 2048\n  headers:\n    Host: cdn.example.com\n    X-Custom: abc',
        assert: (f) => {
          expect(f.protocol).toBe('vmess')
          expect(f.network).toBe('ws')
          expect(f.ws_path).toBe('/vm')
          expect(f.ws_host).toBe('cdn.example.com')
        },
      },
      {
        name: 'trojan',
        yaml: 'name: Trojan-gRPC\ntype: trojan\nserver: tr.example.com\nport: 443\npassword: trpw\nsni: tr.example.com\nnetwork: grpc\ngrpc-opts:\n  grpc-service-name: gun\n  extra-grpc: 1',
        assert: (f) => {
          expect(f.protocol).toBe('trojan')
          expect(f.network).toBe('grpc')
          expect(f.grpc_service_name).toBe('gun')
        },
      },
      {
        name: 'hysteria2',
        yaml: 'name: Hy2-US\ntype: hysteria2\nserver: hy2.example.com\nport: 8443\npassword: hy2pw\nsni: hy2.example.com\nobfs: salamander\nobfs-password: obfspw\nup: 50 Mbps\ndown: 200 Mbps\nskip-cert-verify: true',
        assert: (f) => {
          expect(f.protocol).toBe('hysteria2')
          expect(f.obfs).toBe('salamander')
          expect(f.obfs_password).toBe('obfspw')
          expect(f.up).toBe('50 Mbps')
          expect(f.down).toBe('200 Mbps')
        },
      },
      {
        name: 'tuic',
        yaml: 'name: TUIC-UK\ntype: tuic\nserver: tuic.example.com\nport: 443\nuuid: 33333333-3333-3333-3333-333333333333\npassword: tuicpw\ncongestion-controller: cubic\nudp-relay-mode: quic\nalpn:\n  - h3',
        assert: (f) => {
          expect(f.protocol).toBe('tuic')
          expect(f.congestion_controller).toBe('cubic')
          expect(f.udp_relay_mode).toBe('quic')
          expect(f.alpn).toBe('h3')
        },
      },
      {
        name: 'anytls',
        yaml: 'name: AnyTLS-JP\ntype: anytls\nserver: any.example.com\nport: 443\npassword: anypw\nsni: any.example.com\nclient-fingerprint: chrome\nidle-session-check-interval: 30',
        assert: (f) => {
          expect(f.protocol).toBe('anytls')
          expect(f.password).toBe('anypw')
          expect(f.client_fingerprint).toBe('chrome')
        },
      },
      {
        name: 'socks5-flow',
        yaml: '- { name: "Socks Flow", type: socks5, server: 1.2.3.4, port: 1080, username: alice, password: bob, udp: false, ip-version: ipv4 }',
        assert: (f) => {
          expect(f.protocol).toBe('socks5')
          expect(f.username).toBe('alice')
          expect(f.password).toBe('bob')
          expect(f.udp).toBe(false)
        },
      },
      {
        name: 'http',
        yaml: 'name: HTTPS Proxy\ntype: http\nserver: proxy.example.com\nport: 8443\ntls: true\nskip-cert-verify: true',
        assert: (f) => {
          expect(f.protocol).toBe('http')
          expect(f.tls).toBe(true)
          expect(f.skip_cert_verify).toBe(true)
        },
      },
    ]

    for (const item of cases) {
      const parsed = parseCustomNodeYaml(item.yaml)
      expect(parsed.form, item.name).not.toBeNull()
      item.assert(parsed.form!)
      const serialized = serializeCustomNodeForm(parsed.form!, parsed.extraLines, parsed.extraNested)
      const again = parseCustomNodeYaml(serialized)
      expect(again.form, item.name).toEqual(parsed.form)
      expect(again.extraLines, item.name).toEqual(parsed.extraLines)
      expect(again.extraNested, item.name).toEqual(parsed.extraNested)
    }

    // Specifically verify preserved extras survive serialization
    const vmess = parseCustomNodeYaml(cases[1]!.yaml)
    const vmessOut = serializeCustomNodeForm(vmess.form!, vmess.extraLines, vmess.extraNested)
    expect(vmessOut).toContain('max-early-data: 2048')
    expect(vmessOut).toContain('X-Custom: abc')

    const anytls = parseCustomNodeYaml(cases[5]!.yaml)
    expect(anytls.extraLines).toEqual(['idle-session-check-interval: 30'])
    expect(serializeCustomNodeForm(anytls.form!, anytls.extraLines, anytls.extraNested)).toContain(
      'idle-session-check-interval: 30',
    )
  })

  it('rejects unsupported protocols gracefully and validates required fields per protocol', () => {
    const wg = parseCustomNodeYaml('name: WG\ntype: wireguard\nserver: 1.2.3.4\nport: 51820\nprivate-key: abc')
    expect(wg.form).toBeNull()
    expect(wg.protocol).toBe('wireguard')

    const vless = defaultCustomNodeForm('vless')
    expect(validateCustomNodeForm(vless)).toBeTruthy()
    vless.server = 'vless.example.com'
    expect(validateCustomNodeForm(vless)).toBeTruthy() // missing UUID
    vless.uuid = '11111111-1111-1111-1111-111111111111'
    expect(validateCustomNodeForm(vless)).toBeNull()
  })

  it('preserves non-TLS VLESS nodes when YAML omits both tls and reality-opts', () => {
    const plainVlessYaml = [
      'name: Plain VLESS',
      'type: vless',
      'server: plain.example.com',
      'port: 80',
      'uuid: 22222222-2222-2222-2222-222222222222',
      'network: ws',
      'ws-opts:',
      '  path: /ws',
    ].join('\n')

    const parsed = parseCustomNodeYaml(plainVlessYaml)
    expect(parsed.form).not.toBeNull()
    expect(parsed.form?.protocol).toBe('vless')
    expect(parsed.form?.tls).toBe(false)

    const out = serializeCustomNodeForm(parsed.form!, parsed.extraLines, parsed.extraNested)
    expect(out).toContain('tls: false')
    expect(out).not.toContain('tls: true')

    const reparsed = parseCustomNodeYaml(out)
    expect(reparsed.form?.tls).toBe(false)
  })

  it('quotes scientific notation, radix numbers, YAML 1.1/1.2 keywords, block indicators, and control chars safely', () => {
    for (const tricky of [
      '1e04',
      '1E-5',
      '0x1a',
      '0o10',
      '0b10',
      '0012',
      'yes',
      'no',
      'on',
      'off',
      '.inf',
      '-.inf',
      '.nan',
      '- secret',
      '---',
      '...',
      '? key',
      'line1\ninjected: true',
      'tab\there',
    ]) {
      expect(quoteYamlScalar(tricky), tricky).toBe(JSON.stringify(tricky))
    }

    // Round-trip a VLESS Reality node with hex short-id `1e04` and a `- secret` name / newline-free fields
    const form = defaultCustomNodeForm('vless')
    form.name = '- Leading Dash'
    form.server = '1.2.3.4'
    form.port = 443
    form.uuid = '22222222-2222-2222-2222-222222222222'
    form.tls = true
    form.reality_public_key = 'PUBKEY123'
    form.reality_short_id = '1e04'
    const out = serializeCustomNodeForm(form)
    expect(out).toContain('name: "- Leading Dash"')
    expect(out).toContain('short-id: "1e04"')
    expect(out).toContain('server: 1.2.3.4')
    const reparsed = parseCustomNodeYaml(out)
    expect(reparsed.form?.name).toBe('- Leading Dash')
    expect(reparsed.form?.reality_short_id).toBe('1e04')
  })

  it('round-trips tailscale YAML losslessly without server/port and strips dialer-proxy', () => {
    const yaml = [
      'name: Office Tailnet',
      'type: tailscale',
      'hostname: work-laptop',
      'auth-key: tskey-auth-demo-123',
      'control-url: https://headscale.example.com:8443',
      'state-dir: ts-office',
      'ephemeral: true',
      'udp: false',
      'accept-routes: true',
      'exit-node: 100.64.0.32',
      'exit-node-allow-lan-access: true',
      'dialer-proxy: 节点选择',
      'custom-ext: keep-me',
    ].join('\n')

    const parsed = parseCustomNodeYaml(yaml)
    expect(parsed.form).not.toBeNull()
    expect(parsed.form?.protocol).toBe('tailscale')
    expect(parsed.form?.hostname).toBe('work-laptop')
    expect(parsed.form?.auth_mode).toBe('key')
    expect(parsed.form?.auth_key).toBe('tskey-auth-demo-123')
    expect(parsed.form?.control_url).toBe('https://headscale.example.com:8443')
    expect(parsed.form?.state_dir).toBe('ts-office')
    expect(parsed.form?.ephemeral).toBe(true)
    expect(parsed.form?.udp).toBe(false)
    expect(parsed.form?.accept_routes).toBe(true)
    expect(parsed.form?.exit_node).toBe('100.64.0.32')
    expect(parsed.form?.exit_node_allow_lan_access).toBe(true)
    expect(parsed.extraLines).toEqual(['custom-ext: keep-me'])

    const out = serializeCustomNodeForm(parsed.form!, parsed.extraLines, parsed.extraNested)
    expect(out).toContain('type: tailscale')
    expect(out).not.toContain('server:')
    expect(out).not.toContain('port:')
    expect(out).not.toContain('dialer-proxy')
    expect(out).toContain('custom-ext: keep-me')

    const reparsed = parseCustomNodeYaml(out)
    expect(reparsed.form).toEqual(parsed.form)
    expect(reparsed.extraLines).toEqual(['custom-ext: keep-me'])

    const meta = parseTailscaleNodeMeta(out)
    expect(meta).toEqual({
      hostname: 'work-laptop',
      controlUrl: 'https://headscale.example.com:8443',
      controlHost: 'headscale.example.com:8443',
      hasAuthKey: true,
      acceptRoutes: true,
      exitNode: '100.64.0.32',
      ephemeral: true,
    })

    // Browser auth mode omits auth-key when serialized even if stale text exists
    parsed.form!.auth_mode = 'browser'
    const browserOut = serializeCustomNodeForm(parsed.form!)
    expect(browserOut).not.toContain('auth-key')
  })

  it('validates tailscale hostname, HTTPS control-url origin, relative state-dir, and auth-key mode', () => {
    const form = defaultCustomNodeForm('tailscale')
    expect(validateCustomNodeForm(form)).toBeNull()

    // Invalid hostnames
    for (const badHost of ['-leading', 'trailing-', 'has.dot', 'has space', 'a'.repeat(64)]) {
      form.hostname = badHost
      expect(validateTailscaleFormFields(form).hostname, badHost).toBeTruthy()
      expect(validateCustomNodeForm(form), badHost).toBeTruthy()
    }
    form.hostname = 'my-node-01'
    expect(validateTailscaleFormFields(form).hostname).toBeNull()

    // Invalid control URLs (plaintext HTTP non-loopback, credentials, path, query, fragment, port 0)
    for (const badUrl of [
      'not-a-url',
      'http://headscale.example.com',
      'https://user:pass@headscale.example.com',
      'https://headscale.example.com/api',
      'https://headscale.example.com/?a=1',
      'https://headscale.example.com/#frag',
      'https://headscale.example.com:0',
    ]) {
      form.control_url = badUrl
      expect(validateTailscaleFormFields(form).control_url, badUrl).toBeTruthy()
    }
    // Valid HTTPS origin and loopback HTTP test origins
    for (const goodUrl of [
      'https://headscale.example.com',
      'https://headscale.example.com:8443',
      'http://127.0.0.1:8080',
      'http://[::1]:8080',
    ]) {
      form.control_url = goodUrl
      expect(validateTailscaleFormFields(form).control_url, goodUrl).toBeNull()
    }

    // Invalid state-dir paths
    for (const badDir of ['/etc/ts', '../escape', 'a/../b', 'a\\b', 'C:ts']) {
      form.state_dir = badDir
      expect(validateTailscaleFormFields(form).state_dir, badDir).toBeTruthy()
    }
    form.state_dir = 'tailscale/office'
    expect(validateTailscaleFormFields(form).state_dir).toBeNull()

    // Key mode requires non-empty auth-key
    form.auth_mode = 'key'
    form.auth_key = ''
    expect(validateTailscaleFormFields(form).auth_key).toBeTruthy()
    expect(validateCustomNodeForm(form)).toBeTruthy()
    form.auth_key = 'tskey-auth-ok'
    expect(validateCustomNodeForm(form)).toBeNull()
  })

  it('defaults Tailscale auth mode by engine and blocks browser auth under Mihomo only', () => {
    expect(defaultTailscaleAuthMode('mihomo')).toBe('key')
    expect(defaultTailscaleAuthMode('rust')).toBe('browser')
    expect(defaultTailscaleAuthMode()).toBe('browser')
    expect(defaultCustomNodeForm('tailscale', { engine: 'mihomo' }).auth_mode).toBe('key')
    expect(defaultCustomNodeForm('tailscale', { engine: 'rust' }).auth_mode).toBe('browser')

    const rust = defaultCustomNodeForm('tailscale', { engine: 'rust' })
    expect(validateTailscaleFormFields(rust, { engine: 'rust' }).auth_mode).toBeNull()
    expect(validateCustomNodeForm(rust, { engine: 'rust' })).toBeNull()

    const browserOnMihomo = defaultCustomNodeForm('tailscale', { engine: 'mihomo' })
    browserOnMihomo.auth_mode = 'browser'
    const reason = validateTailscaleFormFields(browserOnMihomo, { engine: 'mihomo' }).auth_mode
    expect(reason).toContain('Mihomo')
    expect(reason).toContain('Billow Rust')
    expect(validateCustomNodeForm(browserOnMihomo, { engine: 'mihomo' })).toBe(reason)

    // Mihomo + key: the existing auth-key requirement still applies
    const keyOnMihomo = defaultCustomNodeForm('tailscale', { engine: 'mihomo' })
    expect(validateCustomNodeForm(keyOnMihomo, { engine: 'mihomo' })).toBeTruthy()
    keyOnMihomo.auth_key = 'tskey-auth-ok'
    expect(validateCustomNodeForm(keyOnMihomo, { engine: 'mihomo' })).toBeNull()

    // Editing keeps the saved auth mode: YAML parsing does not depend on the engine
    expect(parseCustomNodeYaml('name: A\ntype: tailscale\nhostname: a', 'A').form?.auth_mode).toBe('browser')
    expect(
      parseCustomNodeYaml('name: B\ntype: tailscale\nauth-key: tskey-x', 'B').form?.auth_mode,
    ).toBe('key')

    // Non-Tailscale protocols ignore the engine
    const vless = defaultCustomNodeForm('vless', { engine: 'mihomo' })
    vless.server = 'a.example.com'
    vless.uuid = '11111111-1111-1111-1111-111111111111'
    expect(validateCustomNodeForm(vless, { engine: 'mihomo' })).toBeNull()
  })

  it('detects non-default Tailscale advanced values', () => {
    const form = defaultCustomNodeForm('tailscale')
    expect(hasTailscaleAdvancedValues(form)).toBe(false)
    expect(hasTailscaleAdvancedValues({ ...form, control_url: 'https://hs.example.com' })).toBe(true)
    expect(hasTailscaleAdvancedValues({ ...form, state_dir: 'ts' })).toBe(true)
    expect(hasTailscaleAdvancedValues({ ...form, ephemeral: true })).toBe(true)
    expect(hasTailscaleAdvancedValues({ ...form, accept_routes: true, exit_node: 'auto:any' })).toBe(false)
  })

  it('generates node names that do not collide with existing custom nodes', () => {
    expect(uniqueCustomNodeName('Tailscale', [])).toBe('Tailscale')
    expect(uniqueCustomNodeName('Tailscale', ['HK'])).toBe('Tailscale')
    expect(uniqueCustomNodeName('Tailscale', ['Tailscale'])).toBe('Tailscale 2')
    expect(uniqueCustomNodeName('Tailscale', ['tailscale ', 'Tailscale 2'])).toBe('Tailscale 3')
    expect(uniqueCustomNodeName('  ', ['Tailscale'])).toBe('Tailscale 2')
    expect(uniqueCustomNodeName('work-mac', ['work-mac'])).toBe('work-mac 2')
  })
})
