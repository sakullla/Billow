import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h, provide, ref } from 'vue'
import { createDemoBackend } from '../lib/demo'
import { createStore, STORE } from '../lib/store'
import type { CustomNode } from '../lib/types'
import NodeShareModal from './NodeShareModal.vue'

const cleanups: (() => void)[] = []

afterEach(() => {
  cleanups.splice(0).forEach((stop) => stop())
  document.body.innerHTML = ''
  localStorage.clear()
  vi.restoreAllMocks()
})

async function setupShareModal() {
  const backend = createDemoBackend()
  const store = createStore(backend)
  await store.start()

  const open = ref(false)
  const node = ref<CustomNode | null>(null)

  const Harness = defineComponent({
    setup() {
      provide(STORE, store)
      return () =>
        h(NodeShareModal, {
          open: open.value,
          node: node.value,
          onClose: () => {
            open.value = false
          },
        })
    },
  })

  const wrapper = mount(Harness, { attachTo: document.body })
  await flushPromises()
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })

  return { backend, store, open, node, wrapper }
}

function find<T extends Element = HTMLElement>(selector: string): T {
  const el = document.querySelector<T>(selector)
  if (!el) throw new Error(`missing ${selector}`)
  return el
}

describe('NodeShareModal (R7, R10)', () => {
  it('coordinates with backend auth-key redaction so Tailscale registration keys never leak in preview or copy', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })

    const { backend, store, open, node } = await setupShareModal()
    await store.importCustomNodes('name: office\ntype: tailscale\nauth-key: tskey-auth-example', { kind: 'direct' })
    node.value = store.customNodes.value.nodes[0]!
    open.value = true
    await vi.waitFor(() => {
      const yaml = find('[data-testid="node-share-yaml"]')
      expect(yaml.textContent).toContain('auth-key: ••••')
      expect(yaml.textContent).not.toContain('tskey-auth-example')
    })

    expect(find('[data-testid="node-share-secret-banner"]').textContent).toContain('脱敏')
    expect(document.querySelector('[data-testid="node-share-toggle-secrets"]')).toBeNull()

    const copy = find<HTMLButtonElement>('[data-testid="node-share-copy-yaml"]')
    expect(copy.disabled).toBe(false)
    copy.click()
    await flushPromises()
    expect(writeText).toHaveBeenCalledTimes(1)
    expect(writeText.mock.calls[0]![0]).toContain('auth-key: ••••')
    expect(writeText.mock.calls[0]![0]).not.toContain('tskey-auth-example')

    // Defense-in-depth: even if an older backend returned unredacted auth-key / auth_key, NodeShareModal redacts both preview and copy
    open.value = false
    await flushPromises()
    vi.spyOn(backend, 'exportNodeShare').mockResolvedValueOnce({
      id: node.value.id,
      name: 'office',
      protocol: 'tailscale',
      uri: null,
      reason: 'Tailscale 协议暂不支持导出为标准 URI',
      yaml: 'name: office\ntype: tailscale\nauth_key: preauth-headscale-secret-42\n# token tskey-auth-raw-999',
      has_secret: false,
    })
    open.value = true
    await vi.waitFor(() => {
      expect(find('[data-testid="node-share-yaml"]').textContent).toContain('auth_key: ••••')
    })
    const rawPreview = find('[data-testid="node-share-yaml"]').textContent ?? ''
    expect(rawPreview).not.toContain('preauth-headscale-secret-42')
    expect(rawPreview).not.toContain('tskey-auth-raw-999')
    expect(find('[data-testid="node-share-secret-banner"]').textContent).toContain('脱敏')

    find<HTMLButtonElement>('[data-testid="node-share-copy-yaml"]').click()
    await flushPromises()
    const copied = writeText.mock.calls[1]![0] as string
    expect(copied).not.toContain('preauth-headscale-secret-42')
    expect(copied).not.toContain('tskey-auth-raw-999')
    expect(copied).toContain('auth_key: ••••')
  })

  it('lazily renders a QR SVG and copies URI or YAML for supported protocols', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })

    const { store, open, node } = await setupShareModal()
    await store.importCustomNodes(
      'anytls://secret-pass@relay.example.com:443?sni=relay.example.com#Share-AnyTLS',
      { kind: 'direct' },
    )
    const target = store.customNodes.value.nodes[0]!

    node.value = target
    open.value = true
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="node-share-qr-svg"]')).not.toBeNull()
    })

    const qrSvg = find<SVGSVGElement>('[data-testid="node-share-qr-svg"]')
    const path = qrSvg.querySelector('path')
    expect(path?.getAttribute('d')).toBeTruthy()
    expect(qrSvg.getAttribute('viewBox')).toMatch(/^0 0 \d+ \d+$/)

    const uriBox = find('[data-testid="node-share-uri"]')
    expect(uriBox.textContent).toContain('anytls://')
    expect(uriBox.textContent).toContain('relay.example.com:443')
    expect(document.querySelector('[data-testid="node-share-fallback"]')).toBeNull()

    find<HTMLButtonElement>('[data-testid="node-share-copy-uri"]').click()
    await flushPromises()
    expect(writeText).toHaveBeenCalledWith(uriBox.textContent?.trim())
    expect(store.toasts.value.some((toast) => toast.text.includes('已复制节点分享链接'))).toBe(true)

    find<HTMLButtonElement>('[data-testid="node-share-copy-yaml"]').click()
    await flushPromises()
    expect(writeText).toHaveBeenLastCalledWith(target.raw_yaml)
    expect(store.toasts.value.some((toast) => toast.text.includes('已复制节点 YAML'))).toBe(true)

    // Closing clears rendered QR & modal content cleanly
    open.value = false
    await flushPromises()
    expect(document.querySelector('[data-testid="node-share-qr-svg"]')).toBeNull()
  })

  it('gracefully falls back to YAML copy for protocols without standard URI export (e.g., WireGuard)', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })

    const { store, open, node } = await setupShareModal()
    const wgYaml = [
      'name: WG-Office',
      'type: wireguard',
      'server: wg.example.com',
      'port: 51820',
      'ip: 10.0.0.2',
      'private-key: secret-wg-key',
      'public-key: peer-wg-key',
    ].join('\n')
    await store.saveCustomNode({
      name: 'WG-Office',
      enabled: true,
      note: '',
      dialer: { kind: 'direct' },
      raw_yaml: wgYaml,
    })
    const wgNode = store.customNodes.value.nodes[0]!

    node.value = wgNode
    open.value = true
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="node-share-fallback"]')).not.toBeNull()
    })

    expect(document.querySelector('[data-testid="node-share-qr"]')).toBeNull()
    expect(document.querySelector('[data-testid="node-share-copy-uri"]')).toBeNull()

    const fallback = find('[data-testid="node-share-fallback"]')
    expect(fallback.textContent).toContain('无法导出为标准 URI')
    expect(fallback.textContent).toContain('wireguard')

    const yamlEl = find('[data-testid="node-share-yaml"]')
    expect(yamlEl.textContent).toContain('type: wireguard')

    const copyYamlBtn = find<HTMLButtonElement>('[data-testid="node-share-copy-yaml"]')
    expect(copyYamlBtn.classList.contains('primary')).toBe(true)
    copyYamlBtn.click()
    await flushPromises()
    expect(writeText).toHaveBeenCalledWith(wgNode.raw_yaml)
  })

  it('keeps URI copy working if QR matrix encoding fails', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })

    const qrEncode = await import('../lib/qrEncode')
    vi.spyOn(qrEncode, 'encodeQrMatrix').mockRejectedValueOnce(new Error('encode boom'))

    const { store, open, node } = await setupShareModal()
    await store.importCustomNodes('trojan://secret@tr.example.com:443#Trojan-HK', { kind: 'direct' })
    node.value = store.customNodes.value.nodes[0]!
    open.value = true

    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="node-share-qr-error"]')).not.toBeNull()
    })
    expect(find('[data-testid="node-share-qr-error"]').textContent).toContain('二维码生成失败')
    expect(find('[data-testid="node-share-uri"]').textContent).toContain('trojan://')
    find<HTMLButtonElement>('[data-testid="node-share-copy-uri"]').click()
    await flushPromises()
    expect(writeText).toHaveBeenCalledWith(find('[data-testid="node-share-uri"]').textContent?.trim())
  })

  it('supports QR image save/copy, on-demand YAML toggle, chained proxy note, and error retry (T6)', async () => {
    const write = vi.fn().mockResolvedValue(undefined)
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { write, writeText },
    })
    class MockClipboardItem {
      items: Record<string, Blob>
      constructor(items: Record<string, Blob>) {
        this.items = items
      }
    }
    vi.stubGlobal('ClipboardItem', MockClipboardItem)
    vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:qr-test')
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {})
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})

    const { store, open, node } = await setupShareModal()
    await store.importCustomNodes(
      'anytls://secret@chain.example.com:443?sni=chain.example.com#Chain-Node',
      { kind: 'profile_group', group: null },
    )
    const target = store.customNodes.value.nodes[0]!

    // First export attempt fails -> retry button recovers cleanly
    const origExport = store.backend.exportNodeShare.bind(store.backend)
    let shouldFail = true
    vi.spyOn(store.backend, 'exportNodeShare').mockImplementation(async (id) => {
      if (shouldFail) {
        shouldFail = false
        throw new Error('temporary export error')
      }
      return origExport(id)
    })

    node.value = target
    open.value = true
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="node-share-error"]')).not.toBeNull()
    })
    find<HTMLButtonElement>('[data-testid="node-share-retry"]').click()
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="node-share-qr-svg"]')).not.toBeNull()
    })

    // Chained node shows omission note
    expect(find('[data-testid="node-share-chain-note"]').textContent).toContain('链式代理')

    // On-demand YAML preview toggles open & closed
    expect(document.querySelector('[data-testid="node-share-yaml"]')).toBeNull()
    find<HTMLButtonElement>('[data-testid="node-share-toggle-yaml"]').click()
    await flushPromises()
    expect(find('[data-testid="node-share-yaml"]').textContent).toContain('type: anytls')
    find<HTMLButtonElement>('[data-testid="node-share-toggle-yaml"]').click()
    await flushPromises()
    expect(document.querySelector('[data-testid="node-share-yaml"]')).toBeNull()

    // Save QR triggers download and toast
    find<HTMLButtonElement>('[data-testid="node-share-save-qr"]').click()
    await flushPromises()
    expect(store.toasts.value.some((toast) => toast.text.includes('已保存二维码图片'))).toBe(true)

    // Copy QR button is available and handles canvas/clipboard gracefully
    find<HTMLButtonElement>('[data-testid="node-share-copy-qr"]').click()
    await flushPromises()
    expect(store.toasts.value.some((toast) => toast.text.includes('二维码'))).toBe(true)

    vi.unstubAllGlobals()
  })

  it('renders subscription node detail, masks secrets by default, toggles reveal, and handles unsupported protocols (R2)', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })

    const backend = createDemoBackend()
    const store = createStore(backend)
    await store.start()

    const open = ref(false)
    const nodeName = ref<string | null>(null)

    const Harness = defineComponent({
      setup() {
        provide(STORE, store)
        return () =>
          h(NodeShareModal, {
            open: open.value,
            nodeName: nodeName.value,
            onClose: () => {
              open.value = false
            },
          })
      },
    })

    const wrapper = mount(Harness, { attachTo: document.body })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    vi.spyOn(backend, 'nodeDetail').mockResolvedValueOnce({
      name: 'HK-Sub-01',
      protocol: 'vless',
      source: 'provider_cache',
      provider: 'AirportA',
      server: 'hk.example.com',
      port: 443,
      transport: 'ws',
      tls: true,
      sni: 'cdn.example.com',
      udp: true,
      dialer_proxy: 'Relay-01',
      tags: ['UDP', 'WS'],
      insecure: ['cert_unverified'],
      fields: [
        { key: 'server', value: 'hk.example.com', sensitive: false },
        { key: 'uuid', value: '11111111-2222-3333-4444-555555555555', sensitive: true },
      ],
      share_uri: 'vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?security=tls#HK-Sub-01',
      share_unsupported_reason: null,
      has_sensitive_fields: true,
      stripped_keys: ['dialer-proxy'],
      raw_yaml: 'name: HK-Sub-01\ntype: vless\nserver: hk.example.com\nport: 443',
    })

    nodeName.value = 'HK-Sub-01'
    open.value = true
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="node-share-qr-svg"]')).not.toBeNull()
    })

    expect(find('[data-testid="node-detail-basic"]').textContent).toContain('hk.example.com:443')
    expect(find('[data-testid="node-detail-basic"]').textContent).toContain('Relay-01')
    expect(find('[data-testid="node-detail-insecure"]').textContent).toContain('安全风险')
    expect(find('[data-testid="node-detail-stripped"]').textContent).toContain('dialer-proxy')

    // Sensitive fields and URI userinfo are masked by default
    expect(find('[data-testid="node-field-uuid"]').textContent?.trim()).toBe('••••••••')
    expect(find('[data-testid="node-share-uri"]').textContent).not.toContain('11111111-2222-3333-4444-555555555555')
    expect(find('[data-testid="node-share-uri"]').textContent).toContain('••••••@hk.example.com:443')

    // Copy URI still copies the real share URI
    find<HTMLButtonElement>('[data-testid="node-share-copy-uri"]').click()
    await flushPromises()
    expect(writeText).toHaveBeenCalledWith(
      'vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?security=tls#HK-Sub-01',
    )

    // Toggle reveals secrets and hides them again
    find<HTMLButtonElement>('[data-testid="node-share-toggle-secrets"]').click()
    await flushPromises()
    expect(find('[data-testid="node-field-uuid"]').textContent?.trim()).toBe('11111111-2222-3333-4444-555555555555')
    expect(find('[data-testid="node-share-uri"]').textContent).toContain('11111111-2222-3333-4444-555555555555')
    find<HTMLButtonElement>('[data-testid="node-share-toggle-secrets"]').click()
    await flushPromises()
    expect(find('[data-testid="node-field-uuid"]').textContent?.trim()).toBe('••••••••')

    // Unsupported URI protocol falls back gracefully with reason and no QR
    vi.spyOn(backend, 'nodeDetail').mockResolvedValueOnce({
      name: 'WG-Runtime',
      protocol: 'wireguard',
      source: 'runtime_only',
      provider: null,
      server: null,
      port: null,
      transport: null,
      tls: null,
      sni: null,
      udp: true,
      dialer_proxy: null,
      tags: ['UDP'],
      insecure: [],
      fields: [{ key: 'type', value: 'wireguard', sensitive: false }],
      share_uri: null,
      share_unsupported_reason: 'WireGuard 协议暂不支持标准 URI 分享',
      has_sensitive_fields: false,
      stripped_keys: [],
      raw_yaml: null,
    })

    nodeName.value = 'WG-Runtime'
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="node-share-fallback"]')).not.toBeNull()
    })
    expect(find('[data-testid="node-share-fallback"]').textContent).toContain('该协议不支持标准 URI 分享')
    expect(document.querySelector('[data-testid="node-share-qr"]')).toBeNull()
    expect(document.querySelector('[data-testid="node-share-copy-yaml"]')).toBeNull()
  })

  it('masks WireGuard raw_yaml immediately by default, reveals on toggle, and masks expanded URI-protocol YAML (R2, R9)', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })

    const backend = createDemoBackend()
    const store = createStore(backend)
    await store.start()

    const open = ref(false)
    const nodeName = ref<string | null>(null)

    const Harness = defineComponent({
      setup() {
        provide(STORE, store)
        return () =>
          h(NodeShareModal, {
            open: open.value,
            nodeName: nodeName.value,
            onClose: () => {
              open.value = false
            },
          })
      },
    })

    const wrapper = mount(Harness, { attachTo: document.body })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    const wgRawYaml = [
      'name: WG Office',
      'type: wireguard',
      'server: 198.51.100.20',
      'port: 51820',
      'ip: 10.0.0.2/32',
      'private-key: super-secret-private-key',
      'public-key: peer-public-key-secret',
      'preshared-key: peer-psk-secret',
    ].join('\n')

    vi.spyOn(backend, 'nodeDetail').mockResolvedValueOnce({
      name: 'WG Office',
      protocol: 'wireguard',
      source: 'profile',
      provider: null,
      server: '198.51.100.20',
      port: 51820,
      transport: null,
      tls: null,
      sni: null,
      udp: true,
      dialer_proxy: null,
      tags: ['UDP'],
      insecure: [],
      fields: [
        { key: 'server', value: '198.51.100.20', sensitive: false },
        { key: 'private-key', value: 'super-secret-private-key', sensitive: true },
        { key: 'public-key', value: 'peer-public-key-secret', sensitive: true },
        { key: 'preshared-key', value: 'peer-psk-secret', sensitive: true },
      ],
      share_uri: null,
      share_unsupported_reason: 'wireguard 协议不支持标准 URI 分享',
      has_sensitive_fields: true,
      stripped_keys: [],
      raw_yaml: wgRawYaml,
    })

    nodeName.value = 'WG Office'
    open.value = true
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="node-share-yaml"]')).not.toBeNull()
    })

    // WireGuard raw_yaml is shown immediately in fallback mode, but all secrets MUST be masked by default
    const wgYamlEl = find('[data-testid="node-share-yaml"]')
    expect(wgYamlEl.textContent).toContain('server: 198.51.100.20')
    expect(wgYamlEl.textContent).not.toContain('super-secret-private-key')
    expect(wgYamlEl.textContent).not.toContain('peer-public-key-secret')
    expect(wgYamlEl.textContent).not.toContain('peer-psk-secret')
    expect(wgYamlEl.textContent).toContain('private-key: ••••••••')
    expect(wgYamlEl.textContent).toContain('preshared-key: ••••••••')

    // Copy YAML still copies real YAML
    find<HTMLButtonElement>('[data-testid="node-share-copy-yaml"]').click()
    await flushPromises()
    expect(writeText).toHaveBeenCalledWith(wgRawYaml)

    // Revealing secrets unmasks raw_yaml, hiding masks it again
    find<HTMLButtonElement>('[data-testid="node-share-toggle-secrets"]').click()
    await flushPromises()
    expect(find('[data-testid="node-share-yaml"]').textContent).toContain('super-secret-private-key')
    expect(find('[data-testid="node-share-yaml"]').textContent).toContain('peer-psk-secret')
    find<HTMLButtonElement>('[data-testid="node-share-toggle-secrets"]').click()
    await flushPromises()
    expect(find('[data-testid="node-share-yaml"]').textContent).not.toContain('super-secret-private-key')

    // URI-supported protocol: expanded YAML AND sensitive query parameters must be masked by default
    const realityYaml = [
      'name: Tokyo Reality',
      'type: vless',
      'server: jp.example.com',
      'port: 443',
      'uuid: 11111111-2222-3333-4444-555555555555',
      'reality-opts:',
      '  public-key: pubkey-secret-value',
      '  short-id: 0123abcd',
    ].join('\n')
    const realityUri =
      'vless://11111111-2222-3333-4444-555555555555@jp.example.com:443?security=reality&pbk=pubkey-secret-value&sid=0123abcd&obfs-password=salamander-pw&auth=hy-auth-secret&token=tok-123&sni=www.microsoft.com#Tokyo-Reality'

    vi.spyOn(backend, 'nodeDetail').mockResolvedValueOnce({
      name: 'Tokyo Reality',
      protocol: 'vless',
      source: 'profile',
      provider: null,
      server: 'jp.example.com',
      port: 443,
      transport: 'tcp',
      tls: true,
      sni: 'www.microsoft.com',
      udp: true,
      dialer_proxy: null,
      tags: ['UDP'],
      insecure: [],
      fields: [
        { key: 'uuid', value: '11111111-2222-3333-4444-555555555555', sensitive: true },
        { key: 'reality-opts.public-key', value: 'pubkey-secret-value', sensitive: true },
        { key: 'reality-opts.short-id', value: '0123abcd', sensitive: true },
      ],
      share_uri: realityUri,
      share_unsupported_reason: null,
      has_sensitive_fields: true,
      stripped_keys: [],
      raw_yaml: realityYaml,
    })

    nodeName.value = 'Tokyo Reality'
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="node-share-uri"]')).not.toBeNull()
    })

    const uriText = find('[data-testid="node-share-uri"]').textContent ?? ''
    expect(uriText).toContain('vless://••••••@jp.example.com:443?')
    expect(uriText).toContain('security=reality')
    expect(uriText).toContain('sni=www.microsoft.com')
    expect(uriText).toContain('pbk=••••••••')
    expect(uriText).toContain('sid=••••••••')
    expect(uriText).toContain('obfs-password=••••••••')
    expect(uriText).toContain('auth=••••••••')
    expect(uriText).toContain('token=••••••••')
    expect(uriText).not.toContain('pubkey-secret-value')
    expect(uriText).not.toContain('0123abcd')
    expect(uriText).not.toContain('salamander-pw')
    expect(uriText).not.toContain('hy-auth-secret')
    expect(uriText).not.toContain('tok-123')

    // Expanding YAML while secretsRevealed is false masks secrets in YAML
    find<HTMLButtonElement>('[data-testid="node-share-toggle-yaml"]').click()
    await flushPromises()
    const expandedYaml = find('[data-testid="node-share-yaml"]').textContent ?? ''
    expect(expandedYaml).toContain('server: jp.example.com')
    expect(expandedYaml).not.toContain('11111111-2222-3333-4444-555555555555')
    expect(expandedYaml).not.toContain('pubkey-secret-value')
    expect(expandedYaml).not.toContain('0123abcd')
    expect(expandedYaml).toContain('uuid: ••••••••')
    expect(expandedYaml).toContain('public-key: ••••••••')
    expect(expandedYaml).toContain('short-id: ••••••••')

    // Revealing unmasks both URI query params and expanded YAML
    find<HTMLButtonElement>('[data-testid="node-share-toggle-secrets"]').click()
    await flushPromises()
    expect(find('[data-testid="node-share-uri"]').textContent).toContain('pbk=pubkey-secret-value')
    expect(find('[data-testid="node-share-yaml"]').textContent).toContain('pubkey-secret-value')
  })

  it('masks legacy base64 ss:// payloads without @ and sensitive query parameters by default (R2, R9)', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    await store.start()

    const open = ref(false)
    const nodeName = ref<string | null>(null)

    const Harness = defineComponent({
      setup() {
        provide(STORE, store)
        return () =>
          h(NodeShareModal, {
            open: open.value,
            nodeName: nodeName.value,
            onClose: () => {
              open.value = false
            },
          })
      },
    })

    const wrapper = mount(Harness, { attachTo: document.body })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    const legacyPayload = 'YWVzLTI1Ni1nY206c3VwZXItc2VjcmV0QDEuMi4zLjQ6ODM4OA=='
    const legacyUri = `ss://${legacyPayload}?auth-str=extra-auth#Legacy@Node`

    vi.spyOn(backend, 'nodeDetail').mockResolvedValueOnce({
      name: 'Legacy@Node',
      protocol: 'ss',
      source: 'profile',
      provider: null,
      server: '1.2.3.4',
      port: 8388,
      transport: null,
      tls: null,
      sni: null,
      udp: true,
      dialer_proxy: null,
      tags: ['UDP'],
      insecure: [],
      fields: [{ key: 'password', value: 'super-secret', sensitive: true }],
      share_uri: legacyUri,
      share_unsupported_reason: null,
      has_sensitive_fields: true,
      stripped_keys: [],
      raw_yaml: 'name: Legacy@Node\ntype: ss\nserver: 1.2.3.4\nport: 8388\npassword: super-secret',
    })

    nodeName.value = 'Legacy@Node'
    open.value = true
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="node-share-uri"]')).not.toBeNull()
    })

    // Legacy base64 ss:// payload must be masked even though '#' fragment contains '@'
    const masked = find('[data-testid="node-share-uri"]').textContent ?? ''
    expect(masked).toBe('ss://••••••••?auth-str=••••••••#Legacy@Node')
    expect(masked).not.toContain(legacyPayload)
    expect(masked).not.toContain('extra-auth')

    // Toggling reveal restores full legacy URI
    find<HTMLButtonElement>('[data-testid="node-share-toggle-secrets"]').click()
    await flushPromises()
    expect(find('[data-testid="node-share-uri"]').textContent).toBe(legacyUri)
  })

  it('masks SIP002 plugin= nested passwords, canonical pre-shared-key YAML, and keeps hide toggle on YAML-only secret nodes', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    await store.start()

    const open = ref(false)
    const nodeName = ref<string | null>(null)

    const Harness = defineComponent({
      setup() {
        provide(STORE, store)
        return () =>
          h(NodeShareModal, {
            open: open.value,
            nodeName: nodeName.value,
            onClose: () => {
              open.value = false
            },
          })
      },
    })

    const wrapper = mount(Harness, { attachTo: document.body })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    // 1. SIP002 ss:// plugin= nested password must be masked
    const sip002Uri =
      'ss://YWVzLTEyOC1nY206cGFzcw==@ss.example.com:443/?plugin=shadow-tls%3Bhost%3Dcdn.example.com%3Bpassword%3Dstls-secret-pw%3Bversion%3D3#SS-Plugin'
    vi.spyOn(backend, 'nodeDetail').mockResolvedValueOnce({
      name: 'SS-Plugin',
      protocol: 'ss',
      source: 'profile',
      provider: null,
      server: 'ss.example.com',
      port: 443,
      transport: null,
      tls: null,
      sni: null,
      udp: true,
      dialer_proxy: null,
      tags: ['UDP'],
      insecure: [],
      fields: [{ key: 'plugin-opts.password', value: 'stls-secret-pw', sensitive: true }],
      share_uri: sip002Uri,
      share_unsupported_reason: null,
      has_sensitive_fields: true,
      stripped_keys: [],
      raw_yaml: 'name: SS-Plugin\ntype: ss\nplugin: shadow-tls\nplugin-opts:\n  password: stls-secret-pw',
    })

    nodeName.value = 'SS-Plugin'
    open.value = true
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="node-share-uri"]')).not.toBeNull()
    })
    const maskedUri = find('[data-testid="node-share-uri"]').textContent ?? ''
    expect(maskedUri).not.toContain('stls-secret-pw')
    expect(decodeURIComponent(maskedUri)).toContain('password=••••••••')
    expect(decodeURIComponent(maskedUri)).toContain('host=cdn.example.com')

    // 2. WireGuard canonical pre-shared-key YAML masking + banner stays visible after reveal even when has_sensitive_fields is false
    open.value = false
    await flushPromises()
    vi.spyOn(backend, 'nodeDetail').mockResolvedValueOnce({
      name: 'WG-Canonical',
      protocol: 'wireguard',
      source: 'profile',
      provider: null,
      server: '198.51.100.3',
      port: 51820,
      transport: null,
      tls: null,
      sni: null,
      udp: true,
      dialer_proxy: null,
      tags: ['UDP'],
      insecure: [],
      fields: [],
      share_uri: null,
      share_unsupported_reason: '当前协议暂不支持分享 URI',
      has_sensitive_fields: false,
      stripped_keys: [],
      raw_yaml: 'name: WG-Canonical\ntype: wireguard\npre-shared-key: WG_CANONICAL_PSK\nport: 51820',
    })

    nodeName.value = 'WG-Canonical'
    open.value = true
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="node-share-yaml"]')).not.toBeNull()
    })
    expect(find('[data-testid="node-share-yaml"]').textContent).not.toContain('WG_CANONICAL_PSK')
    expect(find('[data-testid="node-share-yaml"]').textContent).toContain('pre-shared-key: ••••••••')
    expect(document.querySelector('[data-testid="node-share-secret-banner"]')).not.toBeNull()

    // Clicking Reveal exposes PSK and keeps the banner + Hide toggle mounted
    find<HTMLButtonElement>('[data-testid="node-share-toggle-secrets"]').click()
    await flushPromises()
    expect(find('[data-testid="node-share-yaml"]').textContent).toContain('WG_CANONICAL_PSK')
    expect(document.querySelector('[data-testid="node-share-secret-banner"]')).not.toBeNull()
    find<HTMLButtonElement>('[data-testid="node-share-toggle-secrets"]').click()
    await flushPromises()
    expect(find('[data-testid="node-share-yaml"]').textContent).not.toContain('WG_CANONICAL_PSK')
  })
})
