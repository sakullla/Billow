import { describe, expect, it } from 'vitest'
import {
  CUSTOM_NODE_PROTOCOLS,
  defaultCustomNodeForm,
  normalizeFormProtocol,
  parseCustomNodeYaml,
  quoteYamlScalar,
  serializeCustomNodeForm,
  validateCustomNodeForm,
} from './customNodeForm'

describe('customNodeForm', () => {
  it('supports all 9 mainstream protocols and normalizes common aliases', () => {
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
    ])
    expect(normalizeFormProtocol('hy2')).toBe('hysteria2')
    expect(normalizeFormProtocol('https')).toBe('http')
    expect(normalizeFormProtocol('socks5h')).toBe('socks5')
    expect(normalizeFormProtocol('shadowsocks')).toBe('ss')
    expect(normalizeFormProtocol('wireguard')).toBeNull()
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
})
