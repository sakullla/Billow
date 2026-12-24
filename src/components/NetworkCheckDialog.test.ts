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
import { findServiceCheck } from '../lib/toolResults'
import type { ServiceProbeResult } from '../lib/types'
import { closeTopLayer, layerDepth } from '../lib/ui/focus'
import { formatClock } from '../lib/format'
import { provenance, type ServiceRun } from './network-check/services'

const mounted: { unmount: () => void }[] = []
const stores: Store[] = []

afterEach(() => {
  mounted.splice(0).forEach((wrapper) => wrapper.unmount())
  stores.splice(0).forEach((store) => store.stop())
  document.body.innerHTML = ''
  localStorage.clear()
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
    expect(probe).toHaveBeenCalledWith(null, null, expect.any(Number))
    const rows = body().querySelectorAll('[data-service]')
    expect([...rows].map((row) => row.getAttribute('data-service'))).toEqual([
      'chatgpt', 'claude', 'gemini', 'netflix', 'youtube_premium', 'disney_plus', 'spotify', 'tiktok', 'steam',
    ])
    const categories = [...body().querySelectorAll('[data-category]')].map((el) => el.getAttribute('data-category'))
    expect(categories).toEqual(['ai', 'streaming', 'gaming'])
    const chatgpt = body().querySelector('[data-service="chatgpt"]')!
    expect(chatgpt.getAttribute('data-status')).toBe('unavailable')
    expect(chatgpt.textContent).toContain('不可用')
    expect(chatgpt.textContent).toContain('HK')
    expect(chatgpt.textContent).toContain('该地区不提供服务')
    expect(chatgpt.querySelector('[data-testid="service-latency"]')!.textContent).toMatch(/\d+ ms/)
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
    expect(body().querySelector('[data-testid="network-check-connect"]')).not.toBeNull()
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
    expect(rows.every((row) => row.getAttribute('data-status') === 'cancelled')).toBe(true)
    expect(rows[0]!.textContent).toContain('已取消')
    expect(body().querySelector('[data-testid="network-check-summary"] strong')!.textContent).toBe('已取消，未完成')
    expect(body().querySelector('[data-testid="network-check-run-services"]')!.textContent).toContain('重新检测')
  })

  it('probes the nodes of a group concurrently without touching the selection (R8)', async () => {
    const { backend, store } = await setup()
    void store.saveSettings({ node_probe: true })
    await settle(600)
    expect(store.snapshot.value.settings.node_probe).toBe(true)
    const before = store.snapshot.value.node_catalog.map((group) => group.now)
    const groupProbe = vi.spyOn(backend, 'serviceProbeGroup')
    const select = vi.spyOn(backend, 'selectNode')
    store.openNetworkCheck('services', { nodes: ['日本 01', '美国 01'], label: '节点选择' })
    open(store)
    await settle(1200)

    expect(groupProbe).toHaveBeenCalledTimes(1)
    expect(groupProbe).toHaveBeenCalledWith(['日本 01', '美国 01'], null, expect.any(Number))
    expect(select).not.toHaveBeenCalled()
    expect(store.snapshot.value.node_catalog.map((group) => group.now)).toEqual(before)
    expect(body().querySelector('.modal')!.textContent).toContain('网络检测 · 节点选择')
    const groups = [...body().querySelectorAll('[data-testid="network-check-node"]')]
    expect(groups.map((group) => group.getAttribute('data-node'))).toEqual(['美国 01', '日本 01'])
    expect(groups[1]!.querySelector('[data-service="chatgpt"]')!.getAttribute('data-status')).toBe('available')
    expect(groups[0]!.querySelector('[data-service="netflix"]')!.getAttribute('data-status')).toBe('available')
  })

  it('reports why a node check is unavailable while per-node checks are off', async () => {
    const { backend, store } = await setup()
    const probe = vi.spyOn(backend, 'serviceProbe')
    store.openNetworkCheck('services', { nodes: ['日本 01'] })
    open(store)
    await settle(600)
    expect(body().querySelector('[data-testid="network-check-probe-off"]')!.textContent).toContain('允许按节点检测')
    expect(body().querySelector('[data-testid="network-check-run-services"]')).toBeNull()
    expect(probe).not.toHaveBeenCalled()
  })

  it('shows the measured verdict, the evidence behind each item and links to the suggested settings', async () => {
    const { backend, store } = await setup()
    const leak = vi.spyOn(backend, 'leakTest')
    store.openNetworkCheck('leak')
    open(store)
    await settle(800)

    expect(leak).toHaveBeenCalledWith(null, expect.any(Number))
    const verdict = body().querySelector('[data-testid="leak-verdict"]')!
    expect(verdict.getAttribute('data-status')).toBe('risk')
    expect(verdict.textContent).toContain('2 项有风险：DNS、WebRTC')
    const dns = body().querySelector('[data-check="dns"]')!
    expect(dns.getAttribute('data-status')).toBe('risk')
    expect(dns.querySelector('[data-testid="leak-status"]')!.textContent).toContain('有风险')
    expect(dns.querySelector('[data-testid="leak-latency"]')!.textContent).toContain('164 ms')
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

    const suggestion = verdict.querySelector<HTMLButtonElement>('[data-testid="leak-main-fix"]')!
    expect(suggestion.dataset.suggestion).toBe('tun')
    expect(body().querySelectorAll('[data-suggestion]')).toHaveLength(1)
    expect(body().querySelectorAll('.modal .btn.primary')).toHaveLength(1)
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
      expect(leak).toHaveBeenCalledWith(['198.51.100.7'], expect.any(Number))
      const webrtc = body().querySelector('[data-check="webrtc"]')!
      expect(webrtc.getAttribute('data-status')).toBe('risk')
      expect(webrtc.querySelector('[data-kind="webrtc_candidate"]')!.textContent).toContain('198.51.100.7')
      body().querySelector<HTMLButtonElement>('[data-testid="leak-more-fixes"]')!.click()
      await settle(0)
      expect(body().querySelector('[data-suggestion="tun-strict-route"]')).not.toBeNull()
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
    expect(leak).toHaveBeenCalledWith(null, expect.any(Number))
    expect(body().textContent).not.toContain('按配置判断')
    const dns = body().querySelector('[data-check="dns"]')!
    expect(dns.getAttribute('data-status')).toBe('safe')
    expect(dns.querySelector('[data-kind="resolver"]')!.textContent).toContain('203.0.113.53')
    const ipv6 = body().querySelector('[data-check="ipv6"]')!
    expect(ipv6.getAttribute('data-status')).toBe('risk')
    expect(ipv6.textContent).toContain('VPN 没有接管')
    expect(ipv6.querySelector('[data-kind="ipv6_device"]')!.textContent).toContain('2408:8207:18a1::42')
    expect(body().querySelector('[data-testid="leak-main-fix"]')!.getAttribute('data-suggestion')).toBe('ipv6')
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
    expect(leak).toHaveBeenCalledWith(null, expect.any(Number))
    const verdict = body().querySelector('[data-testid="leak-verdict"]')!
    expect(verdict.getAttribute('data-status')).toBe('safe')
    expect(verdict.textContent).toContain('未发现泄漏')
    expect([...body().querySelectorAll('[data-check]')].map((row) => row.getAttribute('data-status'))).toEqual(['safe', 'safe', 'safe'])
    expect(body().querySelector('[data-suggestion]')).toBeNull()
  })

  it('opens in a tall wide sheet, renders all 9 services immediately, and streams region & latency live (R8)', async () => {
    const { backend, store } = await setup()
    const exitSpy = vi.spyOn(backend, 'exitIp')
    store.openNetworkCheck('services')
    open(store)

    // Immediately after open (before the first 80ms probe item finishes), all 9 services render in 3 groups.
    await settle(10)
    const dialog = body().querySelector('.modal')!
    expect(dialog.getAttribute('data-detent')).toBe('tall')
    expect(dialog.classList.contains('wide')).toBe(true)
    expect(exitSpy).not.toHaveBeenCalled()
    expect([...body().querySelectorAll('[data-category]')].map((el) => el.getAttribute('data-category'))).toEqual([
      'ai', 'streaming', 'gaming',
    ])
    const initialRows = [...body().querySelectorAll('[data-service]')]
    expect(initialRows).toHaveLength(9)
    expect(initialRows.every((row) => row.getAttribute('data-status') === 'pending')).toBe(true)

    // After 85ms the first service (ChatGPT) updates live while Steam is still pending.
    await settle(80)
    const chatgpt = body().querySelector('[data-service="chatgpt"]')!
    expect(chatgpt.getAttribute('data-status')).toBe('unavailable')
    expect(chatgpt.querySelector('[data-testid="service-region"]')!.textContent?.trim()).toBe('HK')
    expect(chatgpt.querySelector('[data-testid="service-latency"]')!.textContent?.trim()).toBe('120 ms')
    expect(body().querySelector('[data-service="steam"]')!.getAttribute('data-status')).toBe('pending')
    expect(body().querySelector('[data-testid="network-check-progress"]')!.textContent).toContain('1 / 9')

    // After full completion, all 9 services have resolved and manual Exit IP query works on demand.
    await settle(500)
    expect(body().querySelector('[data-service="steam"]')!.getAttribute('data-status')).toBe('available')
    expect(body().querySelector('[data-service="steam"]')!.querySelector('[data-testid="service-latency"]')!.textContent).toMatch(/\d+ ms/)
    expect(body().querySelector('[data-testid="network-check-progress"]')).toBeNull()
    expect(body().querySelector('[data-testid="network-check-summary"]')!.textContent).toContain('3/9 可用')

    body().querySelector<HTMLButtonElement>('[data-testid="network-check-refresh-exit-ip"]')!.click()
    await settle(400)
    expect(exitSpy).toHaveBeenCalledTimes(1)
    expect(body().querySelector('[data-testid="network-check-exit-ip"]')!.textContent).toContain('203.0.113.42')
  })

  it('preserves completed service items when cancelled mid-run (R8)', async () => {
    const { store } = await setup()
    store.openNetworkCheck('services')
    open(store)

    // Let ChatGPT (80ms) and Claude (115ms) finish, then cancel mid-run.
    await settle(130)
    expect(body().querySelector('[data-service="chatgpt"]')!.getAttribute('data-status')).toBe('unavailable')
    expect(body().querySelector('[data-service="claude"]')!.getAttribute('data-status')).toBe('unavailable')
    expect(body().querySelector('[data-service="steam"]')!.getAttribute('data-status')).toBe('pending')

    body().querySelector<HTMLButtonElement>('[data-testid="network-check-cancel"]')!.click()
    await settle(300)

    // Completed items remain intact; remaining items are marked cancelled.
    expect(body().querySelector('[data-service="chatgpt"]')!.getAttribute('data-status')).toBe('unavailable')
    expect(body().querySelector('[data-service="chatgpt"]')!.querySelector('[data-testid="service-latency"]')!.textContent?.trim()).toBe('120 ms')
    expect(body().querySelector('[data-service="steam"]')!.getAttribute('data-status')).toBe('cancelled')
    expect(body().querySelector('[data-service="steam"]')!.textContent).toContain('已取消')
    expect(body().querySelector('[data-service="steam"]')!.textContent).not.toContain('检测失败')
  })

  it('streams leak phases progressively, updates Exit IP header live, and preserves completed phases on cancel (R8)', async () => {
    const { store } = await setup()
    store.openNetworkCheck('leak')
    open(store)

    // Immediately shows running verdict + 3 pending metric cards.
    await settle(10)
    expect(body().querySelector('[data-testid="leak-verdict"]')!.getAttribute('data-status')).toBe('running')
    expect([...body().querySelectorAll('[data-check]')].map((el) => el.getAttribute('data-status'))).toEqual([
      'pending', 'pending', 'pending',
    ])

    // At 90ms the exit_ip phase updates the integrated Exit IP bar before DNS completes.
    await settle(80)
    expect(body().querySelector('[data-testid="network-check-exit-ip"]')!.textContent).toContain('203.0.113.42')
    expect(body().querySelector('[data-check="dns"]')!.getAttribute('data-status')).toBe('pending')

    // At 215ms DNS has completed with latency & evidence while IPv6 & WebRTC are still pending.
    await settle(125)
    const dns = body().querySelector('[data-check="dns"]')!
    expect(dns.getAttribute('data-status')).toBe('risk')
    expect(dns.querySelector('[data-testid="leak-latency"]')!.textContent?.trim()).toBe('164 ms')
    expect(body().querySelector('[data-check="ipv6"]')!.getAttribute('data-status')).toBe('pending')
    expect(body().querySelector('[data-check="webrtc"]')!.getAttribute('data-status')).toBe('pending')

    // Cancel mid-IPv6: DNS result remains preserved; IPv6 & WebRTC become incomplete/cancelled.
    body().querySelector<HTMLButtonElement>('[data-testid="network-check-cancel"]')!.click()
    await settle(200)
    expect(body().querySelector('[data-check="dns"]')!.getAttribute('data-status')).toBe('risk')
    expect(body().querySelector('[data-check="dns"]')!.textContent).toContain('223.5.5.5')
    expect(body().querySelector('[data-check="ipv6"]')!.getAttribute('data-status')).toBe('cancelled')
    expect(body().querySelector('[data-check="ipv6"]')!.textContent).toContain('已取消')
    expect(body().querySelector('[data-check="webrtc"]')!.getAttribute('data-status')).toBe('cancelled')
    // A confirmed risk stays the headline and says that the rest was cancelled.
    expect(body().querySelector('[data-testid="leak-verdict"]')!.getAttribute('data-status')).toBe('risk')
    expect(body().querySelector('[data-testid="leak-verdict"]')!.textContent).toContain('检测已取消')
  })

  it('offers 1-tap connect while offline and starts probing once connected (R8)', async () => {
    const { backend, store } = await setup({}, false)
    const probe = vi.spyOn(backend, 'serviceProbe')
    store.openNetworkCheck('services')
    open(store)
    await settle(200)
    expect(probe).not.toHaveBeenCalled()

    const connectBtn = body().querySelector<HTMLButtonElement>('[data-testid="network-check-connect"]')!
    expect(connectBtn).not.toBeNull()
    connectBtn.click()
    await settle(1200)

    expect(store.snapshot.value.connected).toBe(true)
    expect(probe).toHaveBeenCalledTimes(1)
    expect(body().querySelector('[data-service="spotify"]')!.getAttribute('data-status')).toBe('available')
  })

  it('marks WebRTC incomplete instead of safe when proxy rejects UDP or STUN gives no response (R8)', async () => {
    const { backend, store } = await setup({ os: 'ios' })
    vi.spyOn(backend, 'leakTest').mockResolvedValue({
      dns: { id: 'dns', status: 'safe', reason: 'dns_exit_side', evidence: [], suggestions: [], elapsed_ms: 90 },
      ipv6: { id: 'ipv6', status: 'safe', reason: 'ipv6_no_egress', evidence: [], suggestions: [], elapsed_ms: 60 },
      webrtc: {
        id: 'webrtc',
        status: 'incomplete',
        reason: 'webrtc_udp_rejected',
        evidence: [{ kind: 'fact', value: 'udp_rejected' }],
        suggestions: [],
        elapsed_ms: 110,
      },
    })
    store.openNetworkCheck('leak')
    open(store)
    await settle(300)

    const verdict = body().querySelector('[data-testid="leak-verdict"]')!
    expect(verdict.getAttribute('data-status')).toBe('incomplete')
    const webrtc = body().querySelector('[data-check="webrtc"]')!
    expect(webrtc.getAttribute('data-status')).toBe('incomplete')
    expect(webrtc.textContent).toContain('代理拒绝了 UDP 转发')
    expect(webrtc.querySelector('[data-testid="leak-latency"]')!.textContent?.trim()).toBe('110 ms')
  })

  it('runs a full check across both Services and Leak tabs and renders cleanly in English', async () => {
    const { backend, store } = await setup({ latin: true, systemLocale: 'en' })
    const probe = vi.spyOn(backend, 'serviceProbe')
    const leak = vi.spyOn(backend, 'leakTest')
    store.openNetworkCheck('services')
    open(store)
    await settle(700)
    expect(probe).toHaveBeenCalledTimes(1)
    expect(/[\u3400-\u9fff]/.test(body().querySelector('[data-testid="network-check"]')!.textContent ?? '')).toBe(false)

    body().querySelector<HTMLButtonElement>('[data-testid="network-check-run-all"]')!.click()
    await settle(1500)
    expect(probe).toHaveBeenCalledTimes(2)
    expect(leak).toHaveBeenCalledTimes(1)

    body().querySelector<HTMLButtonElement>('[data-testid="network-check-tabs"] [data-value="leak"]')!.click()
    await settle(50)
    expect(body().querySelector('[data-check="dns"]')!.getAttribute('data-status')).toBe('risk')
    expect(/[\u3400-\u9fff]/.test(body().querySelector('[data-testid="network-check"]')!.textContent ?? '')).toBe(false)
  })

  it('cancels the WebRTC/leak phase of a full check even while on the Services tab and shows combined 12-step progress', async () => {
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
      store.openNetworkCheck('services')
      open(store)
      await settle(700)

      // Start full check while staying on Services tab.
      body().querySelector<HTMLButtonElement>('[data-testid="network-check-run-all"]')!.click()
      await settle(500)
      // Services finished (9 items), now awaiting SilentPeer WebRTC gathering inside runLeak:
      // combined progress must report 9 / 12 instead of freezing at 9 / 9.
      expect(body().querySelector('[data-testid="network-check-progress"]')!.textContent).toContain('9 / 12')
      const cancelBtn = body().querySelector<HTMLButtonElement>('[data-testid="network-check-cancel"]')!
      expect(cancelBtn).not.toBeNull()
      cancelBtn.click()
      await settle(3000)

      expect(leak).not.toHaveBeenCalled()
      expect(body().querySelector('[data-testid="network-check-cancel"]')).toBeNull()
      body().querySelector<HTMLButtonElement>('[data-testid="network-check-tabs"] [data-value="leak"]')!.click()
      await settle(50)
      expect(body().querySelector('[data-testid="network-check-leak"]')!.textContent).toContain('已取消')
      expect(leak).not.toHaveBeenCalled()
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('updates the Exit IP header on manual refresh after a leak test and clears leakExitIp on disconnect', async () => {
    const { backend, store } = await setup()
    store.openNetworkCheck('leak')
    open(store)
    await settle(800)
    expect(body().querySelector('[data-testid="network-check-exit-ip"]')!.textContent).toContain('203.0.113.42')

    const freshExit = vi.spyOn(backend, 'exitIp').mockResolvedValue({
      ip: '198.51.100.88',
      region: 'Singapore',
      isp: 'AS13335 Cloudflare',
      service: 'ip.sb',
      time_ms: Date.now(),
      country_code: 'SG',
    })

    body().querySelector<HTMLButtonElement>('[data-testid="network-check-refresh-exit-ip"]')!.click()
    await settle(300)
    expect(freshExit).toHaveBeenCalledTimes(1)
    const exitBar = body().querySelector('[data-testid="network-check-exit-ip"]')!
    expect(exitBar.textContent).toContain('198.51.100.88')
    expect(exitBar.textContent).not.toContain('203.0.113.42')

    // Disconnecting clears leakExitIp so a stale leak IP never lingers across sessions.
    void store.disconnect()
    await settle(500)
    expect(store.snapshot.value.connected).toBe(false)
    expect(body().querySelector('[data-testid="network-check-exit-ip"]')).toBeNull()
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

  it('probes only the selected service subset and guards empty selection (R8)', async () => {
    const { backend, store } = await setup()
    const probe = vi.spyOn(backend, 'serviceProbe')
    store.openNetworkCheck('services')
    open(store)
    await settle(700)
    probe.mockClear()

    body().querySelector<HTMLButtonElement>('[data-testid="service-picker-toggle"]')!.click()
    await settle(0)
    // Deselect all -> disables Start button and shows validation hint.
    body().querySelector<HTMLButtonElement>('[data-testid="service-deselect-all"]')!.click()
    await settle(20)
    expect(body().querySelector('[data-testid="service-selection-empty"]')?.textContent).toContain('至少选择一项')
    expect((body().querySelector('[data-testid="network-check-run-services"]') as HTMLButtonElement).disabled).toBe(true)

    // Pick 3 services and rerun: backend receives exact subset and only those 3 rows render.
    body().querySelector<HTMLButtonElement>('[data-testid="service-toggle-chatgpt"]')!.click()
    body().querySelector<HTMLButtonElement>('[data-testid="service-toggle-netflix"]')!.click()
    body().querySelector<HTMLButtonElement>('[data-testid="service-toggle-steam"]')!.click()
    await settle(20)
    body().querySelector<HTMLButtonElement>('[data-testid="network-check-run-services"]')!.click()
    await settle(600)

    expect(probe).toHaveBeenCalledWith(null, ['chatgpt', 'netflix', 'steam'], expect.any(Number))
    const renderedIds = [...body().querySelectorAll('[data-service]')].map((el) => el.getAttribute('data-service'))
    expect(renderedIds).toEqual(['chatgpt', 'netflix', 'steam'])
  })

  it('copies a redacted diagnostic report without leaking URLs, local paths, or tokens (R8)', async () => {
    const { store } = await setup()
    const copySpy = vi.spyOn(store, 'copyText').mockResolvedValue(true)
    store.openNetworkCheck('services')
    open(store)
    await settle(700)

    const copyBtn = body().querySelector<HTMLButtonElement>('[data-testid="network-check-copy-report"]')!
    expect(copyBtn).not.toBeNull()
    copyBtn.click()
    await settle(20)

    expect(copySpy).toHaveBeenCalledTimes(1)
    const report = copySpy.mock.calls[0]![0]!
    expect(report).toContain('Billow Network Diagnostic Report')
    expect(report).toContain('[Service Availability]')
    expect(report).toContain('ChatGPT')
    expect(report).not.toMatch(/\/Users\/|C:\\Users\\|token=|AGE-SECRET-KEY/)
    // The report names the exit and nodes, so the message must not call it redacted.
    expect(copySpy.mock.calls[0]![1]).toBe('已复制检测报告，内含出口 IP 和节点名')
  })
})

describe('single rechecks, saved results and node comparison (R7)', () => {
  const $ = <T extends HTMLElement = HTMLElement>(id: string) => body().querySelector<T>(`[data-testid="${id}"]`)
  const service = (id: string) => body().querySelector(`[data-service="${id}"]`)!
  const verdict = (id: string, status: ServiceProbeResult['status'], reason: string | null = null): ServiceProbeResult =>
    ({ id, name: id, status, reason, region: null, elapsed_ms: 10 })
  async function press(id: string, ms = 0) {
    $(id)!.click()
    await settle(ms)
  }

  async function nodeSetup() {
    const context = await setup()
    void context.store.saveSettings({ node_probe: true })
    await settle(600)
    context.store.openNetworkCheck('services', { nodes: ['日本 01', '美国 01'], label: '节点选择' })
    open(context.store)
    await settle(1200)
    return context
  }

  it('rechecks one service and leaves the others readable, also when the recheck fails', async () => {
    const { backend, store } = await setup()
    store.openNetworkCheck('services')
    open(store)
    await settle(700)
    const before = service('claude').textContent
    const probe = vi.spyOn(backend, 'serviceProbe')
    await press('service-retest-tiktok', 10)
    expect(probe).toHaveBeenCalledWith(null, ['tiktok'], expect.any(Number))
    expect(service('tiktok').getAttribute('data-status')).toBe('pending')
    expect(service('claude').textContent).toBe(before)
    await settle(300)
    expect(service('tiktok').getAttribute('data-status')).toBe('failed')

    probe.mockRejectedValueOnce(new Error('network down'))
    await press('service-retest-steam', 10)
    expect($('network-check-error')!.textContent).toContain('network down')
    expect(service('steam').getAttribute('data-status')).toBe('available')
    expect(service('claude').textContent).toBe(before)
  })

  it('rechecks every failed service and nothing else', async () => {
    const { backend, store } = await setup()
    store.openNetworkCheck('services')
    open(store)
    await settle(700)
    const probe = vi.spyOn(backend, 'serviceProbe').mockResolvedValue([verdict('tiktok', 'available')])
    expect($('network-check-retest-failed')!.textContent).toContain('1')
    await press('network-check-retest-failed', 10)
    expect(probe).toHaveBeenCalledTimes(1)
    expect(probe).toHaveBeenCalledWith(null, ['tiktok'], expect.any(Number))
    expect(service('tiktok').getAttribute('data-status')).toBe('available')
    // Nothing failed any more: no button that could send an empty list, which means "all".
    expect($('network-check-retest-failed')).toBeNull()
  })

  it('reads a cancelled check as neutral, keeps what was done and continues with the rest', async () => {
    const { backend, store } = await setup()
    void store.selectNode('节点选择', '日本 01')
    await settle(800)
    store.openNetworkCheck('services')
    open(store)
    await settle(130)
    await press('network-check-cancel', 300)
    const summary = $('network-check-summary')!
    expect(summary.dataset.state).toBe('cancelled')
    expect(summary.querySelector('strong')!.textContent).toBe('已取消，未完成')
    expect($('network-check-cancel-note')!.textContent).toBe('已完成 2/9 项，2 项可用')
    expect($('network-check-retest-failed')).toBeNull()
    expect($('network-check-continue')!.textContent).toBe('继续检测（7）')

    const probe = vi.spyOn(backend, 'serviceProbe')
    await press('network-check-continue', 600)
    expect(probe).toHaveBeenCalledTimes(1)
    expect(probe.mock.calls[0]![1]).toEqual(['gemini', 'netflix', 'youtube_premium', 'disney_plus', 'spotify', 'tiktok', 'steam'])
    expect(summary.isConnected && summary.dataset.state).toBeFalsy()
    expect($('network-check-summary')!.textContent).toContain('7/9 可用')
    expect($('network-check-continue')).toBeNull()
    expect($('network-check-retest-failed')!.textContent).toContain('1')
  })

  it('puts confirmed problems before the cancelling', async () => {
    const { store } = await setup()
    store.openNetworkCheck('services')
    open(store)
    await settle(130)
    await press('network-check-cancel', 300)
    expect($('network-check-summary')!.querySelector('strong')!.textContent).toBe('2 项异常，已取消')
    expect($('network-check-cancel-note')!.textContent).toBe('已完成 2/9 项，0 项可用')
  })

  it('marks cancelled cells of the node matrix without calling them failed', async () => {
    const { store } = await setup()
    void store.saveSettings({ node_probe: true })
    await settle(600)
    store.openNetworkCheck('services', { nodes: ['日本 01', '日本 02'], label: '节点选择' })
    open(store)
    await settle(80)
    await press('network-check-cancel', 300)
    const row = body().querySelector('[data-testid="network-check-node"][data-node="日本 01"]')!
    expect(row.querySelector('.node')!.textContent).toContain('已取消')
    expect(row.querySelector('[data-service="steam"]')!.getAttribute('data-status')).toBe('cancelled')
    expect(row.querySelector('[data-service="steam"]')!.textContent).not.toContain('检测失败')
    expect($('network-check-retest-failed')).toBeNull()
  })

  it('counts queued nodes of a cancelled check as unfinished, not as failed', async () => {
    const { backend, store } = await setup()
    void store.saveSettings({ node_probe: true })
    await settle(600)
    const nodes = ['日本 01', '日本 02', '美国 01', '美国 02', '新加坡 01']
    const probe = vi.spyOn(backend, 'serviceProbeGroup')
    store.openNetworkCheck('services', { nodes, label: '节点选择' })
    open(store)
    // Three nodes have two results each, the other two still wait.
    await settle(80)
    await press('network-check-cancel', 300)
    const answer = await probe.mock.results[0]!.value
    expect(answer.slice(3)).toEqual(nodes.slice(3).map((node) => ({ node, results: [], error: 'cancelled' })))

    const row = (node: string) => body().querySelector(`[data-testid="network-check-node"][data-node="${node}"]`)!
    for (const node of nodes.slice(3)) {
      expect(row(node).querySelector('.node')!.textContent).toContain('已取消')
      expect(row(node).textContent).not.toContain('检测失败')
      expect([...row(node).querySelectorAll('[data-service]')].every((cell) => cell.getAttribute('data-status') === 'cancelled')).toBe(true)
    }
    expect($('network-check-summary')!.querySelector('strong')!.textContent).toBe('已取消，未完成')
    expect($('network-check-cancel-note')!.textContent).toBe('已完成 6/45 项，6 项可用')
    expect($('network-check-error')).toBeNull()
    expect($('network-check-retest-failed')).toBeNull()
    expect($('network-check-continue')!.textContent).toBe('继续检测（39）')
    expect(findServiceCheck(nodes)!.runs.map((run) => run.error)).toEqual([null, null, null, null, null])

    await press('network-check-continue', 2000)
    expect(probe.mock.calls.slice(1).map((call) => [call[0], call[1]?.length ?? 9])).toEqual([[nodes.slice(0, 3), 7], [nodes.slice(3), 9]])
    expect($('network-check-continue')).toBeNull()
  })

  it('reads a node cancelled while it waits for a slot as cancelled and keeps its earlier results', async () => {
    const { backend, store } = await setup()
    void store.saveSettings({ node_probe: true })
    await settle(600)
    const probe = vi.spyOn(backend, 'serviceProbe')
    store.openNetworkCheck('services', { nodes: ['日本 01'], label: '日本 01' })
    open(store)
    await settle(5)
    await press('network-check-cancel', 100)
    await expect(probe.mock.results[0]!.value).rejects.toThrow('cancelled')
    expect($('network-check-summary')!.querySelector('strong')!.textContent).toBe('已取消，未完成')
    expect($('network-check-error')).toBeNull()
    expect($('network-check-cancel-note')).toBeNull()
    expect($('network-check-retest-failed')).toBeNull()
    expect($('network-check-continue')!.textContent).toBe('继续检测（9）')
    expect(body().textContent).not.toContain('cancelled')

    await press('network-check-continue', 700)
    expect(service('claude').getAttribute('data-status')).toBe('available')
    // Tauri rejects with a plain string, and the backend may cancel without a click here.
    probe.mockRejectedValueOnce('cancelled')
    await press('service-retest-claude', 10)
    expect(service('claude').getAttribute('data-status')).toBe('available')
    expect($('network-check-error')).toBeNull()
    expect($('network-check-cancel-note')!.textContent).toContain('下方是之前的结果')
  })

  it('still reads a cancelled record saved by an earlier version', async () => {
    const { backend, store } = await setup()
    const probe = vi.spyOn(backend, 'serviceProbe')
    const at = Date.now() - 60_000
    const item = (id: string, status: string, reason: string | null) => ({ id, name: id, status, reason, region: null, elapsed_ms: 9, at, signature: '' })
    localStorage.setItem('billow:tool-results:service-checks', JSON.stringify({
      version: 1,
      data: [{ at, label: null, runs: [{ node: null, services: ['claude', 'steam'], items: [item('claude', 'available', null), item('steam', 'failed', 'cancelled')], error: null }] }],
    }))
    store.openNetworkCheck('services')
    open(store)
    await settle(100)
    expect(probe).not.toHaveBeenCalled()
    expect(service('claude').getAttribute('data-status')).toBe('available')
    expect(service('steam').getAttribute('data-status')).toBe('cancelled')
    expect($('network-check-summary')!.querySelector('strong')!.textContent).toBe('已取消，未完成')
  })

  it('reads a cancelled leak test without a risk as neutral', async () => {
    const { store } = await setup({ os: 'ios' })
    store.openNetworkCheck('leak')
    open(store)
    await settle(215)
    await press('network-check-cancel', 300)
    const verdictBox = $('leak-verdict')!
    expect(verdictBox.dataset.status).toBe('cancelled')
    expect(verdictBox.classList.contains('neutral')).toBe(true)
    expect(verdictBox.textContent).toContain('已取消，未完成')
    expect(body().querySelector('[data-check="dns"]')!.getAttribute('data-status')).toBe('safe')
    expect(body().querySelector('[data-check="ipv6"] [data-testid="leak-status"]')!.textContent!.trim()).toBe('已取消')
  })

  it('says that a cancelled rerun left the earlier results in place', async () => {
    const { store } = await setup({ os: 'ios' })
    store.openNetworkCheck('leak')
    open(store)
    await settle(800)
    await press('network-check-run-leak', 20)
    await press('network-check-cancel', 300)
    expect($('network-check-error')!.textContent).toContain('本次检测已取消')
    expect($('leak-verdict')!.dataset.status).toBe('safe')
  })

  it('keeps an earlier result when its recheck is cancelled', async () => {
    const { store } = await setup()
    store.openNetworkCheck('services')
    open(store)
    await settle(700)
    await press('service-retest-spotify', 10)
    await press('network-check-cancel', 300)
    expect(service('spotify').getAttribute('data-status')).toBe('available')
    expect($('network-check-summary')!.textContent).toContain('3/9 可用')
    expect($('network-check-cancel-note')!.textContent).toContain('本次检测已取消')
  })

  it('shows the last result on reopening without a request, marks it after a switch and remembers the services', async () => {
    const { backend, store } = await setup()
    store.openNetworkCheck('services')
    open(store)
    await settle(700)
    await press('service-picker-toggle')
    await press('service-toggle-steam')
    mounted.splice(0).forEach((wrapper) => wrapper.unmount())

    const probe = vi.spyOn(backend, 'serviceProbe')
    store.openNetworkCheck('services')
    open(store)
    await settle(700)
    expect(probe).not.toHaveBeenCalled()
    expect($('network-check-summary')!.textContent).toContain('3/9 可用')
    expect($('network-check-meta')!.textContent).toMatch(/\d{2}:\d{2}:\d{2} · 节点选择 · 香港 01/)
    expect($('network-check-stale')).toBeNull()
    expect($('service-picker-toggle')!.textContent).toContain('8/9')

    void store.selectNode('节点选择', '日本 01')
    await settle(800)
    expect(probe).not.toHaveBeenCalled()
    expect($('network-check-stale')!.textContent).toContain('可能已过期')
    // Only the service checked again counts as current.
    await press('service-retest-claude', 300)
    expect(service('claude').textContent).not.toContain('旧结果')
    expect(service('gemini').textContent).toContain('旧结果')
  })

  it('keeps the time and exit of each result when one service is checked again elsewhere', async () => {
    const { store } = await setup()
    store.openNetworkCheck('services')
    open(store)
    await settle(700)
    const before = $('network-check-meta')!.textContent!.trim()
    expect(before).toContain('香港 01')
    const at = findServiceCheck([])!.runs[0]!.items.find((item) => item.id === 'claude')!.at

    vi.setSystemTime(Date.now() + 3_600_000)
    void store.selectNode('节点选择', '日本 01')
    await settle(800)
    await press('service-retest-steam', 600)
    const meta = $('network-check-meta')!.textContent!
    expect(meta).toMatch(/\d{2}:\d{2}:\d{2} 至 \d{2}:\d{2}:\d{2} 分次检测 · 经过 2 个出口/)
    expect(service('claude').textContent).toContain('香港 01')
    expect(service('claude').textContent).toContain('旧结果')
    expect(service('steam').textContent).toContain('日本 01')
    expect(service('steam').textContent).not.toContain('旧结果')
    const items = findServiceCheck([])!.runs[0]!.items
    expect(items.find((item) => item.id === 'claude')).toMatchObject({ at, exit: { name: '节点选择 · 香港 01' } })
    expect(items.find((item) => item.id === 'steam')).toMatchObject({ exit: { name: '节点选择 · 日本 01' } })
  })

  it('reads one long run as one check, and separate runs as separate ones', () => {
    const at = Date.now()
    const item = (id: string, time: number, batch?: number) =>
      ({ ...verdict(id, 'available'), at: time, signature: 'node:a', exit: null, batch })
    const run = (node: string, ...items: ReturnType<typeof item>[]): ServiceRun =>
      ({ node, services: items.map(({ id }) => id), items: Object.fromEntries(items.map((entry) => [entry.id, entry])), pending: [], error: null })
    const long = [run('A', item('claude', at - 95_000, 7)), run('B', item('claude', at, 7))]
    expect(provenance(long)).toEqual({ text: formatClock(at), mixed: false })
    expect(provenance([long[0]!, run('B', item('claude', at, 8))]).text).toContain('分次检测')
    // Entries from before runs were told apart still go by the time.
    expect(provenance([run('A', item('claude', at - 95_000)), run('B', item('claude', at))]).mixed).toBe(true)
  })

  it('keeps the keyboard focus in the dialog when a run starts, is cancelled and ends', async () => {
    const { store } = await setup()
    store.openNetworkCheck('services')
    open(store)
    await settle(700)
    $('network-check-run-services')!.focus()
    await press('network-check-run-services', 50)
    expect(document.activeElement).toBe($('network-check-cancel'))
    await press('network-check-cancel', 300)
    expect(document.activeElement).toBe($('network-check-run-services'))
    // A single recheck disables its own button for a moment and gives the focus back.
    $('service-retest-tiktok')!.focus()
    await press('service-retest-tiktok', 500)
    expect(document.activeElement).toBe($('service-retest-tiktok'))
  })

  it('offers the speed test for the same target', async () => {
    const { store } = await setup()
    store.openNetworkCheck('services')
    open(store)
    await settle(700)
    await press('network-check-bandwidth')
    expect(store.bandwidthTestRequest.value).toMatchObject({ node: null, start: false })
  })

  it('keeps the old time and shows the failure when a whole recheck fails', async () => {
    const { backend, store } = await setup()
    store.openNetworkCheck('services')
    open(store)
    await settle(700)
    const before = $('network-check-meta')!.textContent
    const saved = findServiceCheck([])!.at
    vi.setSystemTime(Date.now() + 3_600_000)
    vi.spyOn(backend, 'serviceProbe').mockRejectedValue(new Error('boom'))
    await press('network-check-run-services', 50)
    expect($('network-check-error')!.textContent).toContain('boom')
    expect($('network-check-summary')!.textContent).toContain('3/9 可用')
    expect($('network-check-meta')!.textContent).toBe(before)
    expect(findServiceCheck([])!.at).toBe(saved)
  })

  it('saves a run under its own target when another one is requested midway', async () => {
    const { store } = await setup()
    void store.saveSettings({ node_probe: true })
    await settle(600)
    store.openNetworkCheck('services', { nodes: ['日本 01', '美国 01'], label: '节点选择' })
    open(store)
    await settle(150)
    expect($('network-check-cancel')).not.toBeNull()
    store.openNetworkCheck('services', { nodes: ['香港 01'], label: '香港 01' })
    await settle(2000)
    expect(findServiceCheck(['日本 01', '美国 01'])?.label).toBe('节点选择')
    expect(findServiceCheck(['香港 01'])?.label).toBe('香港 01')
  })

  it('stops when the connection drops and keeps what was finished', async () => {
    const { backend, store } = await setup()
    const cancel = vi.spyOn(backend, 'cancelServiceProbe')
    store.openNetworkCheck('services')
    open(store)
    await settle(130)
    const running = store.snapshot.value
    vi.spyOn(backend, 'state').mockResolvedValue({ ...running, connected: false, kernel_running: false })
    store.snapshot.value = { ...running, connected: false, kernel_running: false }
    await settle(300)
    expect(cancel).toHaveBeenCalled()
    expect($('network-check-offline')!.textContent).toContain('连接已断开')
    expect(service('chatgpt').getAttribute('data-status')).toBe('unavailable')
  })

  it('keeps the finished part when closed midway', async () => {
    const { backend, store } = await setup()
    store.openNetworkCheck('services')
    open(store)
    await settle(130)
    mounted.splice(0).forEach((wrapper) => wrapper.unmount())
    await settle(300)
    const probe = vi.spyOn(backend, 'serviceProbe')
    open(store)
    await settle(300)
    expect(probe).not.toHaveBeenCalled()
    expect(service('chatgpt').getAttribute('data-status')).toBe('unavailable')
    expect(service('steam').textContent).toContain('已取消')
  })

  it('offers a different main fix once TUN is on, and marks the old leak result', async () => {
    const { store } = await setup()
    store.openNetworkCheck('leak')
    open(store)
    await settle(800)
    expect($('leak-stale')).toBeNull()
    store.snapshot.value = { ...store.snapshot.value, tun: true }
    await settle(0)
    expect($('leak-stale')).not.toBeNull()
    expect($('leak-main-fix')!.dataset.suggestion).not.toBe('tun')
  })

  it('compares nodes, opens one and goes back one level at a time', async () => {
    await nodeSetup()
    const matrix = $('network-check-matrix')!
    expect(matrix.querySelectorAll('thead th')).toHaveLength(10)
    await press('matrix-sort-chatgpt')
    expect(matrix.querySelector('tbody tr')!.querySelector('[data-service="chatgpt"]')!.getAttribute('data-status')).toBe('available')

    const depth = layerDepth()
    const opener = matrix.querySelector<HTMLElement>('[data-node="日本 01"] button')!
    opener.focus()
    opener.click()
    await settle(0)
    expect($('network-check-back')).not.toBeNull()
    await press('network-check-pick')
    expect(layerDepth()).toBe(depth + 2)
    // The keyboard and the system back gesture both leave one page.
    document.activeElement!.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))
    await settle(0)
    expect($('network-check-pick')).not.toBeNull()
    expect($('pick-apply')).toBeNull()
    closeTopLayer()
    await settle(0)
    expect(layerDepth()).toBe(depth)
    expect(document.activeElement).toBe(opener)
    expect(matrix.querySelector('[data-testid="matrix-sort-chatgpt"]')!.classList.contains('active')).toBe(true)
  })

  it('rechecks only the services each node is missing', async () => {
    const { backend } = await nodeSetup()
    const group = vi.spyOn(backend, 'serviceProbeGroup')
    const failed = [...body().querySelectorAll('[data-testid="network-check-node"]')].map((row) => ({
      node: row.getAttribute('data-node'),
      ids: [...row.querySelectorAll('[data-status="failed"]')].map((cell) => cell.getAttribute('data-service')),
    }))
    expect(failed.every((row) => row.ids.length > 0 && row.ids.length < 9)).toBe(true)
    await press('network-check-retest-failed', 400)
    for (const call of group.mock.calls) {
      expect(call[1]!.length).toBeGreaterThan(0)
      for (const node of call[0]) expect(failed.find((row) => row.node === node)!.ids).toEqual(call[1])
    }
    expect(group).toHaveBeenCalled()
  })

  it('selects a node only in manual groups, says what changes and reports a refusal', async () => {
    const { backend, store } = await nodeSetup()
    body().querySelector<HTMLElement>('[data-node="日本 01"] button')!.click()
    await settle(0)
    await press('network-check-pick')
    const offered = [...body().querySelectorAll<HTMLInputElement>('input[name="pick-group"]')].map((input) => input.value)
    const catalog = store.snapshot.value.node_catalog
    expect(offered.length).toBeGreaterThan(0)
    expect(offered.every((name) => catalog.find((group) => group.name === name)!.kind === 'manual')).toBe(true)
    expect($('pick-impact')!.textContent).toContain('「节点选择」')
    expect($('pick-impact')!.textContent).toContain('连接会断开')

    const select = vi.spyOn(backend, 'selectNode').mockResolvedValueOnce({ ...store.snapshot.value, nodes_error: '没有这个节点' })
    await press('pick-apply', 100)
    expect($('pick-error')!.textContent).toContain('没有这个节点')
    expect($('pick-apply')).not.toBeNull()

    await press('pick-apply', 800)
    expect(select).toHaveBeenLastCalledWith('节点选择', '日本 01')
    expect($('pick-apply')).toBeNull()
    expect(store.snapshot.value.node_catalog.find((group) => group.name === '节点选择')!.now).toBe('日本 01')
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
