import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { geoKeys, geoUrlError, type GeoUpdate } from '../lib/geo'
import { createStore, STORE } from '../lib/store'
import { defaultGeoUrls } from '../lib/types'
import ResourcesView from './ResourcesView.vue'

const cleanups: (() => void)[] = []
afterEach(() => {
  cleanups.splice(0).forEach((cleanup) => cleanup())
  document.body.replaceChildren()
  localStorage.clear()
  vi.restoreAllMocks()
  vi.useRealTimers()
})

async function settle(ms = 0) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

async function setup() {
  vi.useFakeTimers()
  const backend = createDemoBackend()
  const store = createStore(backend)
  const wrapper = mount(ResourcesView, { attachTo: document.body, global: { provide: { [STORE]: store } } })
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })
  store.start()
  await settle(300)
  return { backend, store }
}

const button = (id: string) => document.querySelector<HTMLButtonElement>(`[data-testid="${id}"]`)!
const field = (key: string) => document.querySelector<HTMLTextAreaElement>(`#geo-url-${key}`)!
const close = () => document.querySelector<HTMLButtonElement>('.modal-head .icon-btn')!.click()

async function edit(key: string, url: string) {
  const input = field(key)
  input.focus()
  input.value = url
  input.dispatchEvent(new Event('input'))
  input.blur()
  await settle()
}

async function openEditor() {
  button('open-geo-settings').click()
  await settle()
  const toggle = document.querySelector<HTMLButtonElement>('.geo-disclosure')!
  if (toggle.getAttribute('aria-expanded') === 'false') toggle.click()
  await settle()
}

describe('GEO download URLs', () => {
  it('validates without truncating, blocks downloads and confirms leaving a draft', async () => {
    const { backend } = await setup()
    const save = vi.spyOn(backend, 'saveSettings')
    const update = vi.spyOn(backend, 'upgradeGeo')
    await openEditor()
    expect(document.querySelectorAll('.geo-disclosure svg')).toHaveLength(1)
    expect(document.querySelectorAll('.geo-url-row label')).toHaveLength(4)
    for (const url of ['file:///tmp/foo', 'https://', 'https:///path', 'http://a b', 'http://a\nb']) {
      expect(geoUrlError(url)).toBeTruthy()
    }
    const max = 'https://example.org/'.padEnd(1000, '界')
    expect(geoUrlError(max)).toBe('')
    await edit('geoip', max + 'a')
    await edit('mmdb', 'https://example.org/country')
    expect(field('geoip').value).toBe(max + 'a')
    expect(field('geoip').getAttribute('aria-invalid')).toBe('true')
    expect(button('save-geo-urls').disabled).toBe(true)
    expect(button('upgrade-geo-geoip').disabled).toBe(true)
    button('upgrade-geo').click()
    expect(update).not.toHaveBeenCalled()
    close()
    await settle()
    button('continue-geo-edit').click()
    await settle()
    expect(field('mmdb').value).toContain('country')
    button('cancel-geo-urls').click()
    await settle()
    expect(field('geoip').value).toBe('')
    expect(field('mmdb').value).toBe('')
    await edit('asn', max)
    close()
    await settle()
    button('discard-geo-urls').click()
    await settle()
    await openEditor()
    expect(field('asn').value).toBe('')
    expect(save).not.toHaveBeenCalled()
  })

  it('retains a rejected draft, saves the group, clears one, then confirms a URL-only reset', async () => {
    const { store, backend } = await setup()
    const seed = store.saveSettings({ geo_auto_update: true, geodata_mode: true, geodata_loader: 'standard', geo_source: 'testingcf' })
    await settle(400)
    await seed
    await openEditor()
    const save = vi.spyOn(backend, 'saveSettings').mockRejectedValueOnce(new Error('https://user:secret@example.org/?token=1'))
    const log = vi.spyOn(console, 'error').mockImplementation(() => {})
    const update = vi.spyOn(backend, 'upgradeGeo')
    await edit('geoip', 'https://example.org/ip')
    await edit('geosite', 'https://example.org/site')
    expect(save).not.toHaveBeenCalled()
    button('save-geo-urls').click()
    await settle(400)
    expect(String(log.mock.calls)).not.toContain('secret')
    expect(button('geo-save-error').textContent).toContain('保存失败')
    expect(field('geosite').value).toContain('/site')
    button('upgrade-geo-geoip').click()
    expect(update).not.toHaveBeenCalled()
    button('save-geo-urls').click()
    await settle(400)
    expect(save).toHaveBeenCalledTimes(2)
    close()
    await settle()
    await openEditor()
    expect(field('geoip').value).toBe('https://example.org/ip')
    await edit('geoip', '')
    button('save-geo-urls').click()
    await settle(400)
    expect(store.snapshot.value.settings.geo_urls).toEqual({ ...defaultGeoUrls(), geosite: 'https://example.org/site' })
    button('reset-geo-urls').click()
    await settle()
    expect(store.snapshot.value.settings.geo_urls.geosite).toContain('/site')
    button('confirm-reset-geo-urls').click()
    await settle(400)
    expect(store.snapshot.value.settings).toMatchObject({
      geo_urls: defaultGeoUrls(), geo_auto_update: true, geodata_mode: true, geodata_loader: 'standard', geo_source: 'testingcf',
    })
  })

  it('distinguishes private downloads from synced and active Packet Tunnel files', async () => {
    const { backend } = await setup()
    const files = await backend.geoFiles()
    const update = vi.spyOn(backend, 'upgradeGeo')
    await openEditor()
    for (const sync of ['failed', 'reconnect', 'synced'] as const) {
      update.mockImplementationOnce(async (_keys, _once, progress) => {
        const item = { file: files[0], error: null, mirror: null }
        progress({ ...item, sync: 'pending' })
        await new Promise((resolve) => setTimeout(resolve, 100))
        return { files, results: [{ ...item, sync }], activation_failed: sync === 'failed' }
      })
      button('upgrade-geo-geoip').click()
      await settle()
      expect(button('geo-file-list').textContent).toContain('已下载，等待同步')
      await settle(150)
      const status = { failed: '已下载，同步或重载失败', reconnect: '已同步，重新连接后生效', synced: '已同步' }
      expect(button('geo-file-list').textContent).toContain(status[sync])
      expect(button('geo-modal-report').textContent).toContain('已下载 1 项')
      expect(button('geo-modal-report').textContent).not.toContain('成功 1 项')
    }
  })

  it('streams partial success, ignores late progress, and retries only failures via the requested source', async () => {
    const { backend, store } = await setup()
    const urls = { ...defaultGeoUrls(), geoip: 'https://custom.invalid/ip?token=secret' }
    const seed = store.saveSettings({ geo_urls: urls })
    await settle(400)
    await seed
    const files = await backend.geoFiles()
    const next = files.map((file) => file.key === 'mmdb' || file.key === 'geosite' ? { ...file, size: 2048 } : file)
    const results: GeoUpdate[] = next.map((file) => ({
      file, mirror: null, error: file.key === 'geoip' ? urls.geoip : file.key === 'asn' ? 'network' : null,
    }))
    let late!: (item: GeoUpdate) => void
    const update = vi.spyOn(backend, 'upgradeGeo').mockImplementationOnce(async (_keys, _once, progress) => {
      late = progress
      progress(results[1])
      await new Promise((resolve) => setTimeout(resolve, 200))
      return { files: next, results, activation_failed: false }
    })
    button('upgrade-geo').click()
    button('upgrade-geo').click()
    await settle()
    expect(update).toHaveBeenCalledOnce()
    expect(button('geo-files').textContent).toContain('更新成功')
    expect(button('geo-files').textContent).toContain('更新中')
    await settle(300)
    expect(button('geo-error').textContent).toContain('成功 2 项 · 失败 2 项')
    expect(button('geo-error').textContent).toContain('自定义地址')
    expect(button('geo-card').textContent).not.toContain('secret')
    button('geo-edit').click()
    await settle()
    expect(document.activeElement).toBe(field('geoip'))
    close()
    await settle()
    update.mockRejectedValueOnce(new Error(urls.geoip))
    button('geo-retry').click()
    await settle()
    expect(update).toHaveBeenLastCalledWith(['geoip', 'asn'], false, expect.any(Function))
    expect(button('geo-card').textContent).not.toContain('secret')
    button('geo-switch-jsdelivr').click()
    await settle(500)
    expect(update).toHaveBeenLastCalledWith(['geoip', 'asn'], true, expect.any(Function))
    late(results[0])
    await settle()
    expect(button('geo-error')).toBeNull()
    expect(button('geo-files').textContent).toContain('jsDelivr')
    expect(store.snapshot.value.settings.geo_urls).toEqual(urls)
    expect(store.snapshot.value.settings.geo_source).toBe('')
    await openEditor()
    expect(field('geoip').value).toBe(urls.geoip)
    button('upgrade-geo-geoip').click()
    await settle(500)
    expect(update).toHaveBeenLastCalledWith(['geoip'], false, expect.any(Function))
    expect(button('geo-files').textContent).toContain('自定义地址')
    expect(update.mock.calls[0][0]).toEqual(geoKeys)
  })

  it('harmonizes .res-head-action contrast and renders GEO files as a clean borderless metadata strip (R5)', async () => {
    const { readFileSync } = await import('node:fs')
    const { resolve } = await import('node:path')
    const resourcesVue = readFileSync(resolve(process.cwd(), 'src/views/ResourcesView.vue'), 'utf8')
    const toolsCss = readFileSync(resolve(process.cwd(), 'src/styles/views/tools.css'), 'utf8')
    expect(resourcesVue).toMatch(/\.res-head-action\s*\{[^}]*color:\s*var\(--text-2\);/)
    expect(toolsCss).toMatch(/\.geo-chips\s*\{[^}]*border-top:\s*1px solid var\(--separator\);/)
    expect(toolsCss).not.toMatch(/\.geo-chips li\s*\{[^}]*border-radius:\s*var\(--radius-pill\);/)
  })
})
