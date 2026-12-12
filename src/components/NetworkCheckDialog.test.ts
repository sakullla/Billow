import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import NetworkCheckDialog from './NetworkCheckDialog.vue'
import { createDemoBackend } from '../lib/demo'
import { applyLocale } from '../lib/i18n'
import {
  INSECURE_REASON_LABELS,
  INSIGHT_NAME_LABELS,
  IP_RISK_LABELS,
  IP_TYPE_LABELS,
  KILL_SWITCH_REASON_LABELS,
  LEAK_CHECK_LABELS,
  LEAK_EVIDENCE_LABELS,
  LEAK_FACT_LABELS,
  LEAK_REASON_LABELS,
  LEAK_STATUS_LABELS,
  PROBE_REASON_LABELS,
  PROBE_STATUS_LABELS,
  probeReasonLabel,
} from '../lib/i18n/diagnostics'
import { createStore, STORE, type Store } from '../lib/store'

const mounted: { unmount: () => void }[] = []
const stores: Store[] = []

afterEach(() => {
  mounted.splice(0).forEach((wrapper) => wrapper.unmount())
  stores.splice(0).forEach((store) => store.stop())
  document.body.innerHTML = ''
  applyLocale('zh-CN')
  vi.useRealTimers()
})

const body = () => document.body

async function settle(ms = 0) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

async function setup(options: Parameters<typeof createDemoBackend>[0] = {}, connect = true) {
  vi.useFakeTimers()
  const backend = createDemoBackend(options)
  const store = createStore(backend)
  stores.push(store)
  void store.start()
  await settle(50)
  if (connect) {
    void store.connect()
    await settle(800)
    expect(store.snapshot.value.connected).toBe(true)
  }
  return { backend, store }
}

function open(store: Store) {
  const wrapper = mount(NetworkCheckDialog, {
    attachTo: document.body,
    global: { provide: { [STORE]: store } },
  })
  mounted.push(wrapper)
  return wrapper
}

describe('NetworkCheckDialog (R1, R2)', () => {
  it('checks every built-in service through the current exit and shows each verdict with its region', async () => {
    const { backend, store } = await setup()
    const probe = vi.spyOn(backend, 'serviceProbe')
    store.openNetworkCheck('services')
    open(store)
    await settle(600)

    expect(probe).toHaveBeenCalledTimes(1)
    expect(probe).toHaveBeenCalledWith(null, null)
    const rows = body().querySelectorAll('[data-service]')
    expect([...rows].map((row) => row.getAttribute('data-service'))).toEqual([
      'chatgpt', 'claude', 'gemini', 'netflix', 'youtube_premium', 'disney_plus', 'spotify', 'tiktok', 'steam',
    ])
    const chatgpt = body().querySelector('[data-service="chatgpt"]')!
    expect(chatgpt.getAttribute('data-status')).toBe('unavailable')
    expect(chatgpt.textContent).toContain('不可用')
    expect(chatgpt.textContent).toContain('HK')
    expect(chatgpt.textContent).toContain('该地区不提供服务')
    expect(body().querySelector('[data-service="netflix"]')!.textContent).toContain('受限')
    expect(body().querySelector('[data-service="tiktok"]')!.textContent).toContain('检测失败')
    expect(body().querySelector('[data-service="tiktok"]')!.textContent).toContain('请求超时')
    expect(body().querySelector('[data-service="spotify"]')!.textContent).toContain('可用')
  })

  it('explains it needs a connection instead of probing while disconnected', async () => {
    const { backend, store } = await setup({}, false)
    const probe = vi.spyOn(backend, 'serviceProbe')
    const leak = vi.spyOn(backend, 'leakTest')
    store.openNetworkCheck('services')
    open(store)
    await settle(600)
    expect(body().querySelector('[data-testid="network-check-offline"]')!.textContent).toContain('连接后才能检测')
    expect((body().querySelector('[data-testid="network-check-run-services"]') as HTMLButtonElement).disabled).toBe(true)
    expect(probe).not.toHaveBeenCalled()
    expect(leak).not.toHaveBeenCalled()
  })

  it('cancels a running check and lets the user run it again', async () => {
    const { backend, store } = await setup()
    const cancel = vi.spyOn(backend, 'cancelServiceProbe')
    store.openNetworkCheck('services')
    open(store)
    await settle(50)
    const stop = body().querySelector<HTMLButtonElement>('[data-testid="network-check-cancel"]')!
    stop.click()
    await settle(600)
    expect(cancel).toHaveBeenCalled()
    const rows = [...body().querySelectorAll('[data-service]')]
    expect(rows.length).toBeGreaterThan(0)
    expect(rows.every((row) => row.getAttribute('data-status') === 'failed')).toBe(true)
    expect(rows[0]!.textContent).toContain('已取消')
    expect(body().querySelector('[data-testid="network-check-run-services"]')!.textContent).toContain('重新检测')
  })

  it('probes the nodes of a group one by one without touching the selection', async () => {
    const { backend, store } = await setup()
    void store.saveSettings({ node_probe: true })
    await settle(600)
    expect(store.snapshot.value.settings.node_probe).toBe(true)
    const before = store.snapshot.value.node_catalog.map((group) => group.now)
    const probe = vi.spyOn(backend, 'serviceProbe')
    const select = vi.spyOn(backend, 'selectNode')
    store.openNetworkCheck('services', { nodes: ['日本 01', '美国 01'], label: '节点选择' })
    open(store)
    await settle(1200)

    expect(probe.mock.calls.map((call) => call[0])).toEqual(['日本 01', '美国 01'])
    expect(select).not.toHaveBeenCalled()
    expect(store.snapshot.value.node_catalog.map((group) => group.now)).toEqual(before)
    expect(body().querySelector('.modal')!.textContent).toContain('网络检测 · 节点选择')
    const groups = [...body().querySelectorAll('[data-testid="network-check-node"]')]
    expect(groups.map((group) => group.getAttribute('data-node'))).toEqual(['日本 01', '美国 01'])
    expect(groups[0]!.querySelector('[data-service="chatgpt"]')!.getAttribute('data-status')).toBe('available')
    expect(groups[1]!.querySelector('[data-service="netflix"]')!.getAttribute('data-status')).toBe('available')
  })

  it('reports why a node check is unavailable while per-node checks are off', async () => {
    const { store } = await setup()
    store.openNetworkCheck('services', { nodes: ['日本 01'] })
    open(store)
    await settle(600)
    expect(body().querySelector('[data-testid="network-check-error"]')!.textContent).toContain('允许按节点检测')
  })

  it('shows the measured verdict, the evidence behind each item and links to the suggested settings', async () => {
    const { backend, store } = await setup()
    const leak = vi.spyOn(backend, 'leakTest')
    store.openNetworkCheck('leak')
    open(store)
    await settle(800)

    expect(leak).toHaveBeenCalledWith(null)
    const verdict = body().querySelector('[data-testid="leak-verdict"]')!
    expect(verdict.getAttribute('data-status')).toBe('risk')
    expect(verdict.textContent).toContain('2 项有风险')
    const dns = body().querySelector('[data-check="dns"]')!
    expect(dns.getAttribute('data-status')).toBe('risk')
    expect(dns.querySelector('[data-testid="leak-status"]')!.textContent).toContain('有风险')
    expect(dns.textContent).toContain('有解析器位于出口之外')
    const resolver = dns.querySelector('[data-kind="resolver"]')!
    expect(resolver.textContent).toContain('DNS 解析器')
    expect(resolver.textContent).toContain('223.5.5.5')
    expect(resolver.textContent).toContain('CN · AS4134 Chinanet')
    expect(dns.querySelector('[data-kind="exit"]')!.textContent).toContain('203.0.113.42')
    expect(dns.querySelector('[data-kind="fact"]')!.textContent).toContain('已同时经系统解析器检测')
    expect(body().querySelector('[data-check="ipv6"]')!.getAttribute('data-status')).toBe('safe')
    // Without WebView WebRTC the backend measured a direct STUN Binding instead.
    const webrtc = body().querySelector('[data-check="webrtc"]')!
    expect(webrtc.getAttribute('data-status')).toBe('risk')
    expect(webrtc.querySelector('[data-kind="stun_mapped"]')!.textContent).toContain('58.217.10.3')
    expect(body().textContent).not.toContain('按配置判断')

    const suggestion = dns.querySelector<HTMLButtonElement>('[data-suggestion="tun"]')!
    expect(suggestion.textContent).toContain('启用 TUN')
    suggestion.click()
    await settle(0)
    expect(store.page.value).toBe('settings')
    expect(store.settingsTab.value).toBe('tun')
    expect(store.settingsFocus.value).toBe('tun')
  })

  it('sends the gathered WebRTC addresses and flags one that differs from the exit', async () => {
    class FakePeer {
      onicecandidate: ((event: { candidate: { address?: string; candidate: string } | null }) => void) | null = null
      createDataChannel() {}
      async createOffer() {
        return {}
      }
      async setLocalDescription() {
        queueMicrotask(() => {
          this.onicecandidate?.({ candidate: { candidate: 'candidate:1 1 udp 1 abcd.local 5000 typ host' } })
          this.onicecandidate?.({ candidate: { address: '198.51.100.7', candidate: 'candidate:2 1 udp 1 198.51.100.7 5000 typ srflx' } })
          this.onicecandidate?.({ candidate: null })
        })
      }
      close() {}
    }
    vi.stubGlobal('RTCPeerConnection', FakePeer)
    try {
      const { backend, store } = await setup()
      const leak = vi.spyOn(backend, 'leakTest')
      store.openNetworkCheck('leak')
      open(store)
      await settle(800)
      expect(leak).toHaveBeenCalledWith(['198.51.100.7'])
      const webrtc = body().querySelector('[data-check="webrtc"]')!
      expect(webrtc.getAttribute('data-status')).toBe('risk')
      expect(webrtc.querySelector('[data-kind="webrtc_candidate"]')!.textContent).toContain('198.51.100.7')
      expect(webrtc.querySelector('[data-suggestion="tun-strict-route"]')).not.toBeNull()
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('stops a leak test cancelled during WebRTC gathering without sending it afterwards', async () => {
    // A peer that never finishes gathering on its own, so only the timeout or cancel ends it.
    class SilentPeer {
      onicecandidate: ((event: { candidate: unknown }) => void) | null = null
      createDataChannel() {}
      async createOffer() {
        return {}
      }
      async setLocalDescription() {}
      close() {}
    }
    vi.stubGlobal('RTCPeerConnection', SilentPeer)
    try {
      const { backend, store } = await setup()
      const leak = vi.spyOn(backend, 'leakTest')
      store.openNetworkCheck('leak')
      open(store)
      await settle(100)
      body().querySelector<HTMLButtonElement>('[data-testid="network-check-cancel"]')!.click()
      await settle(3000)
      expect(leak).not.toHaveBeenCalled()
      expect(body().querySelector('[data-check]')).toBeNull()
      expect(body().querySelector('[data-testid="network-check-leak"]')!.textContent).toContain('已取消')
      expect(body().querySelector('[data-testid="network-check-cancel"]')).toBeNull()
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('measures Android for real, shows the device IPv6 the VPN skips and only offers settings that exist there', async () => {
    const { backend, store } = await setup({ platform: 'android' })
    const leak = vi.spyOn(backend, 'leakTest')
    store.openNetworkCheck('leak')
    open(store)
    await settle(800)
    // The kernel runs STUN over SOCKS5 here, so the WebView is not asked.
    expect(leak).toHaveBeenCalledWith(null)
    expect(body().textContent).not.toContain('按配置判断')
    const dns = body().querySelector('[data-check="dns"]')!
    expect(dns.getAttribute('data-status')).toBe('safe')
    expect(dns.querySelector('[data-kind="resolver"]')!.textContent).toContain('203.0.113.53')
    const ipv6 = body().querySelector('[data-check="ipv6"]')!
    expect(ipv6.getAttribute('data-status')).toBe('risk')
    expect(ipv6.textContent).toContain('VPN 没有接管')
    expect(ipv6.querySelector('[data-kind="ipv6_device"]')!.textContent).toContain('2408:8207:18a1::42')
    expect(ipv6.querySelector('[data-suggestion="ipv6"]')).not.toBeNull()
    expect(body().querySelector('[data-suggestion="tun"]')).toBeNull()
    const webrtc = body().querySelector('[data-check="webrtc"]')!
    expect(webrtc.getAttribute('data-status')).toBe('safe')
    expect(webrtc.querySelector('[data-kind="stun_mapped"]')!.textContent).toContain('203.0.113.42')
    expect(body().querySelector('[data-testid="leak-verdict"]')!.textContent).toContain('1 项有风险')
  })

  it('reports an incomplete verdict when the checks fail on the network', async () => {
    const { backend, store } = await setup({ os: 'ios' })
    const incomplete = (id: 'dns' | 'ipv6' | 'webrtc', reason: string) =>
      ({ id, status: 'incomplete' as const, reason, evidence: [], suggestions: [] })
    vi.spyOn(backend, 'leakTest').mockResolvedValue({
      dns: incomplete('dns', 'request_failed'),
      ipv6: { id: 'ipv6', status: 'safe', reason: 'ipv6_no_egress', evidence: [], suggestions: [] },
      webrtc: incomplete('webrtc', 'request_failed'),
    })
    store.openNetworkCheck('leak')
    open(store)
    await settle(800)
    const verdict = body().querySelector('[data-testid="leak-verdict"]')!
    expect(verdict.getAttribute('data-status')).toBe('incomplete')
    expect(verdict.textContent).toContain('检测未完成')
    const dns = body().querySelector('[data-check="dns"]')!
    expect(dns.getAttribute('data-status')).toBe('incomplete')
    expect(dns.textContent).toContain('未完成')
    expect(dns.textContent).toContain('检测请求失败')
    expect(body().querySelector('[data-testid="network-check-run-leak"]')!.textContent).toContain('重新检测')
  })

  it('reports a clean verdict when every item leaves through the exit (iOS Packet Tunnel)', async () => {
    const { backend, store } = await setup({ os: 'ios' })
    const leak = vi.spyOn(backend, 'leakTest')
    store.openNetworkCheck('leak')
    open(store)
    await settle(800)
    expect(leak).toHaveBeenCalledWith(null)
    const verdict = body().querySelector('[data-testid="leak-verdict"]')!
    expect(verdict.getAttribute('data-status')).toBe('safe')
    expect(verdict.textContent).toContain('未发现泄漏')
    expect([...body().querySelectorAll('[data-check]')].map((row) => row.getAttribute('data-status'))).toEqual(['safe', 'safe', 'safe'])
    expect(body().querySelector('[data-suggestion]')).toBeNull()
  })

  it('cancels a running check when the dialog closes', async () => {
    const { backend, store } = await setup()
    const cancel = vi.spyOn(backend, 'cancelServiceProbe')
    store.openNetworkCheck('services')
    const wrapper = open(store)
    await settle(50)
    wrapper.unmount()
    mounted.splice(0)
    expect(cancel).toHaveBeenCalled()
    await settle(600)
  })
})

describe('diagnostic code labels', () => {
  const groups = {
    PROBE_STATUS_LABELS,
    PROBE_REASON_LABELS,
    LEAK_CHECK_LABELS,
    LEAK_STATUS_LABELS,
    LEAK_REASON_LABELS,
    LEAK_EVIDENCE_LABELS,
    LEAK_FACT_LABELS,
    INSECURE_REASON_LABELS,
    IP_TYPE_LABELS,
    IP_RISK_LABELS,
    INSIGHT_NAME_LABELS,
    KILL_SWITCH_REASON_LABELS,
  }

  it('translates every backend code in both languages', () => {
    for (const [group, labels] of Object.entries(groups)) {
      for (const [code, label] of Object.entries(labels)) {
        applyLocale('zh-CN')
        const zh = label()
        applyLocale('en')
        const en = label()
        expect(zh.trim(), `${group}.${code}`).not.toBe('')
        expect(en.trim(), `${group}.${code}`).not.toBe('')
        expect(/[\u3400-\u9fff]/.test(en), `${group}.${code} English: ${en}`).toBe(false)
      }
    }
    applyLocale('en')
    expect(probeReasonLabel('http_503')).toBe('Server error (HTTP 503)')
    // A transport message the backend sent stays readable instead of blank.
    expect(probeReasonLabel('connection reset')).toBe('connection reset')
  })

  it('covers the codes the backend currently emits', () => {
    for (const code of ['unsupported_region', 'vpn_blocked', 'originals_only', 'blocked', 'timeout', 'cancelled', 'no_response', 'rate_limited', 'no_region', 'unrecognized']) {
      expect(PROBE_REASON_LABELS[code], code).toBeDefined()
    }
    // Mirrors the reason, evidence and fact codes of src-tauri/src/probe.rs.
    for (const code of ['dns_hijacked', 'dns_no_resolvers', 'exit_unknown', 'dns_exit_side', 'dns_resolver_outside_exit', 'ipv6_no_egress', 'ipv6_bad_response', 'ipv6_via_exit', 'ipv6_bypasses_proxy', 'ipv6_captured', 'ipv6_not_captured', 'webrtc_no_public_candidate', 'webrtc_matches_exit', 'webrtc_exposes_address', 'webrtc_udp_rejected', 'webrtc_no_response', 'request_failed', 'cancelled']) {
      expect(LEAK_REASON_LABELS[code], code).toBeDefined()
    }
    for (const code of ['app_excluded_from_vpn', 'platform_config_only', 'platform_app_excluded', 'webrtc_udp_blocked']) {
      expect(LEAK_REASON_LABELS[code], `${code} is gone with the config-only path`).toBeUndefined()
    }
    for (const code of ['safe', 'risk', 'incomplete']) expect(LEAK_STATUS_LABELS[code], code).toBeDefined()
    for (const code of ['exit', 'resolver', 'ipv6_exit', 'ipv6_device', 'stun_mapped', 'webrtc_candidate', 'fact']) {
      expect(LEAK_EVIDENCE_LABELS[code], code).toBeDefined()
    }
    for (const code of ['vpn_routes_ipv6', 'vpn_skips_ipv6', 'udp_rejected', 'udp_no_response', 'system_resolver_checked']) {
      expect(LEAK_FACT_LABELS[code], code).toBeDefined()
    }
    for (const code of ['cert_unverified', 'plaintext', 'weak_cipher']) expect(INSECURE_REASON_LABELS[code], code).toBeDefined()
    for (const code of ['*other*', '*unknown*']) expect(INSIGHT_NAME_LABELS[code], code).toBeDefined()
    for (const code of ['service_required', 'mihomo_linux', 'macos_setuid', 'platform']) expect(KILL_SWITCH_REASON_LABELS[code], code).toBeDefined()
  })
})
