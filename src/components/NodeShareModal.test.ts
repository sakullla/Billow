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
})
