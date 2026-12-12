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
  LEAK_DETAIL_LABELS,
  LEAK_LEVEL_LABELS,
  LEAK_REASON_LABELS,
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

  it('runs the leak test, reports unknown WebRTC without RTCPeerConnection and links to the suggested settings', async () => {
    const { backend, store } = await setup()
    const leak = vi.spyOn(backend, 'leakTest')
    store.openNetworkCheck('leak')
    open(store)
    await settle(800)

    expect(leak).toHaveBeenCalledWith(null)
    const dns = body().querySelector('[data-check="dns"]')!
    expect(dns.getAttribute('data-level')).toBe('risk')
    expect(dns.textContent).toContain('有解析器位于出口之外')
    expect(dns.textContent).toContain('223.5.5.5')
    expect(body().querySelector('[data-check="ipv6"]')!.getAttribute('data-level')).toBe('safe')
    const webrtc = body().querySelector('[data-check="webrtc"]')!
    expect(webrtc.getAttribute('data-level')).toBe('unknown')
    expect(webrtc.textContent).toContain('不支持 WebRTC 检测')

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
      expect(webrtc.getAttribute('data-level')).toBe('risk')
      expect(webrtc.textContent).toContain('198.51.100.7')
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

  it('judges Android from the configuration and only offers settings that exist there', async () => {
    const { store } = await setup({ platform: 'android' })
    store.openNetworkCheck('leak')
    open(store)
    await settle(800)
    const dns = body().querySelector('[data-check="dns"]')!
    expect(dns.getAttribute('data-level')).toBe('unknown')
    expect(dns.textContent).toContain('已按配置判断')
    expect(dns.textContent).toContain('配置已开启 DNS 劫持')
    const ipv6 = body().querySelector('[data-check="ipv6"]')!
    expect(ipv6.querySelector('[data-suggestion="ipv6"]')).not.toBeNull()
    expect(body().querySelector('[data-suggestion="tun"]')).toBeNull()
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
    LEAK_LEVEL_LABELS,
    LEAK_REASON_LABELS,
    LEAK_DETAIL_LABELS,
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
    for (const code of ['dns_hijacked', 'dns_no_resolvers', 'exit_unknown', 'dns_exit_side', 'dns_resolver_outside_exit', 'ipv6_no_egress', 'ipv6_bad_response', 'ipv6_via_exit', 'ipv6_bypasses_proxy', 'webrtc_unsupported', 'webrtc_no_public_candidate', 'webrtc_matches_exit', 'webrtc_exposes_address', 'request_failed', 'cancelled', 'app_excluded_from_vpn', 'platform_config_only', 'platform_app_excluded']) {
      expect(LEAK_REASON_LABELS[code], code).toBeDefined()
    }
    for (const code of ['cert_unverified', 'plaintext', 'weak_cipher']) expect(INSECURE_REASON_LABELS[code], code).toBeDefined()
    for (const code of ['*other*', '*unknown*']) expect(INSIGHT_NAME_LABELS[code], code).toBeDefined()
    for (const code of ['service_required', 'mihomo_linux', 'macos_setuid', 'platform']) expect(KILL_SWITCH_REASON_LABELS[code], code).toBeDefined()
  })
})
