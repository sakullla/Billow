import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { geoKeys, geoUrlError, type GeoUpdate } from '../lib/geo'
import { useResources } from '../lib/resources'
import { createStore, STORE, type Store } from '../lib/store'
import { defaultGeoUrls } from '../lib/types'
import ProfilesView from './ProfilesView.vue'
import RulesView from './RulesView.vue'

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

/** Rule sets with GEO are a tab of 规则, proxy sets a tab of 配置. */
async function mountSets(store: Store, scope: 'rule' | 'proxy', compact = false) {
  if (scope === 'rule') store.setTab('rules', 'sets')
  else store.setTab('profiles', 'providers')
  const wrapper = mount(scope === 'rule' ? RulesView : ProfilesView, {
    props: { compact },
    attachTo: document.body,
    global: { provide: { [STORE]: store } },
  })
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })
  await vi.dynamicImportSettled()
  await flushPromises()
  return wrapper
}

async function setup() {
  vi.useFakeTimers()
  const backend = createDemoBackend()
  const store = createStore(backend)
  await mountSets(store, 'rule')
  store.start()
  await settle(300)
  // The tab is there once the first snapshot says so.
  await vi.dynamicImportSettled()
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
  button('open-geo-settings').querySelector('button')!.click()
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
    expect(geoUrlError('HTTP://nas:8080/country.mmdb')).toBe('')
    expect(geoUrlError('http://[fd00::2]/geoip.dat')).toBe('')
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
})

describe('GEO activation', () => {
  it('replaces stale matching errors with a new local classification after GEO reload', async () => {
    const { backend, store } = await setup()
    const connect = store.connect()
    await settle(750)
    await connect
    const lookup = vi.spyOn(backend, 'matchRule').mockRejectedValueOnce(new Error('old database error'))
    store.openRulesMatcher({ target: 'files.example.test' })
    await settle(300)
    expect(button('rule-match-error').textContent).toContain('old database error')
    const files = await backend.geoFiles()
    vi.spyOn(backend, 'upgradeGeo').mockResolvedValueOnce({
      files, activation_failed: false,
      results: [{ file: files.find((file) => file.key === 'geosite')!, error: null, mirror: null, sync: 'synced' }],
    })
    await useResources(store).updateGeo(['geosite'])
    await settle(300)
    expect(lookup).toHaveBeenCalledTimes(2)
    expect(lookup).toHaveBeenLastCalledWith(expect.objectContaining({ target: 'files.example.test', resolve_dns: false }))
    expect(button('rule-match-error')).toBeNull()
    expect(button('rule-match-result')).not.toBeNull()
  })

  it('retires only activation errors after a confirmed reconnect and keeps failed downloads retryable', async () => {
    const { backend, store } = await setup()
    const connect = store.connect()
    await settle(750)
    expect((await connect)?.connected).toBe(true)
    const files = await backend.geoFiles()
    vi.spyOn(backend, 'upgradeGeo').mockResolvedValueOnce({
      files, activation_failed: true,
      results: files.map((file) => ({
        file, mirror: null,
        error: file.key === 'geoip' ? 'network' : file.key === 'asn' ? 'rollback' : null,
        sync: file.key === 'geosite' ? null : 'failed',
      })),
    })
    button('upgrade-geo').click()
    await settle()
    expect(button('geo-card').textContent).toContain('请重新连接')
    expect(button('geo-card').textContent).toContain('已保留原数据库')
    const disconnect = store.disconnect()
    await settle(400)
    await disconnect
    expect(button('geo-card').textContent).toContain('请重新连接')
    vi.spyOn(backend, 'connect').mockResolvedValueOnce({ ...store.snapshot.value, failure: '内核仍未启动' })
    await store.connect()
    await settle()
    expect(button('geo-card').textContent).toContain('请重新连接')
    const reconnect = store.connect()
    await settle(750)
    expect((await reconnect)?.connected).toBe(true)
    expect(button('geo-card').textContent).not.toContain('请重新连接')
    expect(button('geo-card').textContent).not.toContain('同步或重载失败')
    expect(button('geo-card').textContent).toContain('已保留原数据库')
    expect(button('geo-card').textContent).toContain('连接失败或超时')
    expect(useResources(store).failedGeo.value).toEqual(['geoip', 'asn'])
  })

  it('clears the old restart error without needing an intermediate offline poll or instance ID', async () => {
    const { backend, store } = await setup()
    const connect = store.connect()
    await settle(750)
    await connect
    const files = await backend.geoFiles()
    vi.spyOn(backend, 'upgradeGeo').mockResolvedValueOnce({
      files, activation_failed: true,
      results: files.map((file) => ({ file, error: null, mirror: null })),
    })
    await useResources(store).updateGeo()
    vi.spyOn(backend, 'restartKernel').mockResolvedValueOnce({ ...store.snapshot.value, failure: '内核未重启' })
    await store.restartKernel()
    expect(store.lastActionError.value).toBe('内核未重启')
    expect(button('geo-card').textContent).toContain('请重新连接')
    const restart = store.restartKernel()
    await settle(750)
    expect((await restart)?.connected).toBe(true)
    expect(store.lastActionError.value).toBeNull()
    expect(button('geo-card').textContent).not.toContain('请重新连接')
  })

  it('keeps the final hot reload result when the panel reopens during a download', async () => {
    const { backend, store } = await setup()
    const resources = useResources(store)
    const files = await backend.geoFiles()
    const update = vi.spyOn(backend, 'upgradeGeo')
      .mockResolvedValueOnce({
        files, activation_failed: false,
        results: [{ file: files.find((file) => file.key === 'geoip')!, error: null, mirror: null, sync: 'reconnect' }],
      })
      .mockImplementationOnce(async () => {
        await new Promise((resolve) => setTimeout(resolve, 100))
        return {
          files, activation_failed: false,
          results: [{ file: files.find((file) => file.key === 'geosite')!, error: null, mirror: null, sync: 'synced' }],
        }
      })
    await resources.updateGeo(['geoip'])
    expect(button('geo-card').textContent).toContain('重新连接后生效')
    const pending = resources.updateGeo(['geosite'])
    await resources.loadGeo()
    await settle(150)
    await pending
    expect(update).toHaveBeenCalledTimes(2)
    expect(button('geo-card').textContent).not.toContain('重新连接后生效')
    expect(button('geo-files').textContent).toContain('已同步')
    expect(button('geo-error')).toBeNull()
  })

  it('does not announce a successful activation when the final reply is lost after download progress', async () => {
    const { backend, store } = await setup()
    const file = (await backend.geoFiles()).find((row) => row.key === 'geoip')!
    vi.spyOn(backend, 'upgradeGeo').mockImplementationOnce(async (_keys, _once, report) => {
      report({ file, error: null, mirror: null })
      throw new Error('private download details')
    })
    await useResources(store).updateGeo(['geoip'])
    expect(button('geo-card').textContent).toContain('同步或重载失败')
    expect(button('geo-card').textContent).not.toContain('private download details')
  })
})

describe('a profile without sets', () => {
  it('hides both tabs, offers the first set and GEO in the ··· menu, and shows the tab once a set is there', async () => {
    const backend = createDemoBackend()
    const state = backend.state.bind(backend)
    const save = backend.saveVisualProviders.bind(backend)
    const bare = <T extends object>(snapshot: T): T => ({ ...snapshot, has_proxy_sets: false, has_rule_sets: false })
    backend.state = async (...args) => bare(await state(...args))
    backend.saveVisualProviders = async (next) => bare(await save(next))
    const store = createStore(backend)
    store.start()
    await flushPromises()
    store.go('proxy-providers')
    expect([store.page.value, store.tabs.profiles]).toEqual(['profiles', 'subscriptions'])
    const profiles = await mountSets(store, 'proxy')
    expect(profiles.find('[data-testid="profiles-tab-providers"]').exists()).toBe(false)
    await chooseMenu(profiles, 'profiles-more-trigger', 'add-first-proxy-set')
    await vi.waitFor(() => expect(document.querySelector('.modal')).not.toBeNull())
    document.querySelector<HTMLButtonElement>('.modal-head .icon-btn')!.click()
    await flushPromises()
    profiles.unmount()

    store.go('rule-providers')
    expect([store.page.value, store.tabs.rules]).toEqual(['rules', 'running'])
    const rules = await mountSets(store, 'rule')
    expect(rules.find('[data-testid="rules-tab-sets"]').exists()).toBe(false)
    await chooseMenu(rules, 'page-toolbar-more', 'open-geo')
    await vi.waitFor(() => expect(button('geo-settings')).not.toBeNull())
    document.querySelector<HTMLButtonElement>('.modal-head .icon-btn')!.click()
    await flushPromises()

    await chooseMenu(rules, 'page-toolbar-more', 'add-first-rule-set')
    await vi.waitFor(() => expect(button('vrp-save')).not.toBeNull())
    for (const [id, value] of [['vrp-name', 'mine'], ['vrp-url', 'https://example.com/mine.mrs']]) {
      const input = document.querySelector<HTMLInputElement>(`[data-testid="${id}"]`)!
      input.value = value!
      input.dispatchEvent(new Event('input', { bubbles: true }))
    }
    button('vrp-save').click()
    await vi.waitFor(() => {
      expect(rules.get('[data-testid="rules-tab-sets"]').attributes('aria-selected')).toBe('true')
    })

    // Without its last set the tab goes, and coming back later does not pull the page along.
    await store.saveVisualProviders({ ...store.snapshot.value.visual_providers, rule_providers: [] })
    await vi.waitFor(() => expect(store.tabs.rules).toBe('running'))
  })
})

async function chooseMenu(wrapper: VueWrapper, trigger: string, item: string) {
  await wrapper.get(`[data-testid="${trigger}"]`).trigger('click')
  await flushPromises()
  document.body.querySelector<HTMLElement>(`[data-testid="${item}"]`)!.click()
  await flushPromises()
}

describe('ResourcesView R6 & R9 workflows', () => {
  async function setupConnected(scope: 'rule' | 'proxy') {
    const backend = createDemoBackend()
    const store = createStore(backend)
    store.start()
    await flushPromises()
    await store.connect()
    await flushPromises()
    const wrapper = await mountSets(store, scope)
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid^="open-provider-"]').exists()).toBe(true)
    })
    return { backend, store, wrapper }
  }

  it('starts GEO after the sets of both pages when 全部更新 runs on both at once, and retries failures (R5, R6)', async () => {
    const { backend, store, wrapper } = await setupConnected('rule')
    const providerAction = vi.spyOn(backend, 'providerAction')
    const upgradeGeo = vi.spyOn(backend, 'upgradeGeo')

    let activeProviders = 0
    let geoStartedDuringProvider = false
    // Inject one failure on the first rule set to verify the retry banner
    let firstFailed = false
    providerAction.mockImplementation(async (kind, _name, action) => {
      activeProviders += 1
      try {
        await new Promise((resolve) => setTimeout(resolve, kind === 'proxy' ? 60 : 5))
        if (kind === 'rule' && action === 'update' && !firstFailed) {
          firstFailed = true
          throw new Error('upstream timeout')
        }
      } finally {
        activeProviders -= 1
      }
    })
    upgradeGeo.mockImplementation(async (keys) => {
      if (activeProviders > 0) geoStartedDuringProvider = true
      const files = await backend.geoFiles()
      return {
        files,
        results: keys.map((key) => ({
          file: files.find((f) => f.key === key)!,
          error: null,
          mirror: null,
        })),
        activation_failed: false,
      }
    })

    const proxies = await mountSets(store, 'proxy')
    await proxies.get('[data-testid="update-all-resources"]').trigger('click')
    await wrapper.get('[data-testid="update-all-resources"]').trigger('click')
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="update-all-report"]').exists()).toBe(true)
    })
    expect(geoStartedDuringProvider).toBe(false)
    expect(providerAction).toHaveBeenCalledWith('proxy', expect.any(String), 'update')
    expect(providerAction).toHaveBeenCalledWith('rule', expect.any(String), 'update')
    expect(upgradeGeo).toHaveBeenCalledTimes(1)

    await wrapper.get('[data-testid="retry-all-failed"]').trigger('click')
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="update-all-report"]').exists()).toBe(false)
    })
  })

  it('manages custom visual rule/proxy providers with validation and one-click curated rule packs (R9)', async () => {
    const { store, wrapper } = await setupConnected('rule')

    // 1. Add custom rule provider: reject invalid URL inline without crashing, then save valid provider
    await chooseMenu(wrapper, 'add-resource', 'add-visual-rule-provider')
    await flushPromises()
    const setField = (testId: string, val: string) => {
      const el = document.querySelector<HTMLInputElement>(`[data-testid="${testId}"]`)!
      el.value = val
      el.dispatchEvent(new Event('input', { bubbles: true }))
    }
    setField('vrp-name', 'custom-dev')
    setField('vrp-url', 'not-a-valid-url')
    document.querySelector<HTMLButtonElement>('[data-testid="vrp-save"]')!.click()
    await flushPromises()
    expect(document.querySelector('[data-testid="visual-provider-form-error"]')?.textContent).toContain('URL')

    setField('vrp-url', 'https://example.com/custom-dev.mrs')
    document.querySelector<HTMLButtonElement>('[data-testid="vrp-save"]')!.click()
    await vi.waitFor(() => {
      expect(store.snapshot.value.visual_providers.rule_providers.some((r) => r.name === 'custom-dev')).toBe(true)
    })
    expect(wrapper.findAll('[data-testid="visual-rule-provider-row"]')).toHaveLength(1)

    // Toggle off & delete custom rule provider
    await wrapper.get('[data-testid="toggle-visual-rule-provider"]').trigger('click')
    await vi.waitFor(() => {
      expect(store.snapshot.value.visual_providers.rule_providers[0]?.enabled).toBe(false)
    })
    await wrapper.get('[data-testid="delete-visual-rule-provider"]').trigger('click')
    await flushPromises()
    expect(store.snapshot.value.visual_providers.rule_providers).toHaveLength(1)
    document.querySelector<HTMLButtonElement>('[data-testid="confirm-remove-provider"]')!.click()
    await vi.waitFor(() => {
      expect(store.snapshot.value.visual_providers.rule_providers).toHaveLength(0)
    })

    // 2. One-click curated rule packs: open, inspect upstream metadata, apply AI pack, then remove
    await chooseMenu(wrapper, 'add-resource', 'open-curated-packs')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="curated-pack-row-ai"]')).not.toBeNull()
    })
    expect(document.querySelector('[data-testid="curated-pack-row-ai"]')?.textContent).toContain('github.com')

    document.querySelector<HTMLButtonElement>('[data-testid="apply-curated-pack-ai"]')!.click()
    await vi.waitFor(() => {
      expect(store.snapshot.value.visual_providers.rule_providers.some((r) => r.pack_id === 'ai')).toBe(true)
    })
    expect(document.querySelector('[data-testid="remove-curated-pack-ai"]')).not.toBeNull()

    document.querySelector<HTMLButtonElement>('[data-testid="remove-curated-pack-ai"]')!.click()
    await vi.waitFor(() => {
      expect(store.snapshot.value.visual_providers.rule_providers.some((r) => r.pack_id === 'ai')).toBe(false)
    })
  })
})
