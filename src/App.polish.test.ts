import { readdirSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { DOMWrapper, flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from './App.vue'
import { createDemoBackend } from './lib/demo'
import type { Store } from './lib/store'
import { openPlace } from './lib/testing'

// Regression coverage for docs/requirements/2026-11-08-ui-ux-polish.md (R1–R8, R10–R24).

async function settle(ms = 1000) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

const mounted: { unmount: () => void }[] = []

async function mountApp(options: Parameters<typeof createDemoBackend>[0] = {}, width = 1200) {
  vi.useFakeTimers()
  const backend = createDemoBackend(options)
  const wrapper = mount(App, { props: { backend, width }, attachTo: document.body })
  mounted.push(wrapper)
  await settle(50)
  return { wrapper, backend }
}

type Wrapper = Awaited<ReturnType<typeof mountApp>>['wrapper']

function storeOf(wrapper: Wrapper) {
  return (wrapper.vm as unknown as { store: Store }).store
}

async function openPage(wrapper: Wrapper, page: string) {
  await openPlace(wrapper, page)
}

async function connect(wrapper: Wrapper) {
  await wrapper.find('[data-testid="power"]').trigger('click')
  await settle(1500)
}

afterEach(() => {
  mounted.splice(0).forEach((wrapper) => wrapper.unmount())
  localStorage.clear()
  vi.useRealTimers()
})

describe('UI/UX polish', () => {

  it('R4: disabled rules are marked and keep a pinned enable action', async () => {
    const { wrapper } = await mountApp()
    await connect(wrapper)
    await openPage(wrapper, 'rules')
    await settle(500)

    const row = wrapper.findAll('[data-testid="rule-row"]')[0]!
    const key = row.attributes('data-rule-key')!
    const toggle = row.find('[data-testid="rule-toggle"]')
    expect(toggle.classes()).not.toContain('pinned')
    expect(toggle.attributes('aria-label')).toContain('临时禁用规则')
    expect(row.find('[data-testid="rule-off-tag"]').exists()).toBe(false)

    await toggle.trigger('click')
    await settle(300)
    const disabled = wrapper.findAll('[data-testid="rule-row"]').find((item) => item.attributes('data-rule-key') === key)!
    expect(disabled.find('[data-testid="rule-off-tag"]').text()).toBe('已禁用')
    const pinned = disabled.find('[data-testid="rule-toggle"]')
    expect(pinned.classes()).toContain('pinned')
    expect(pinned.text()).toBe('启用')
  })

  describe('R16: age private key for encrypted subscriptions', () => {
    const body = () => new DOMWrapper(document.body)
    const SECRET = `AGE-SECRET-KEY-1${'Q'.repeat(58)}`

    async function openEditor(wrapper: Wrapper, id = 'p1') {
      await openPage(wrapper, 'profiles')
      await wrapper.find(`[data-profile="${id}"] [data-menu-trigger="${id}"]`).trigger('click')
      await flushPromises()
      const edit = [...document.body.querySelectorAll<HTMLButtonElement>('[role="menuitem"]')].find((item) =>
        item.textContent?.includes('编辑信息'),
      )!
      edit.click()
      await flushPromises()
    }

    it('saves a subscription UA override and can return to the inherited versioned default', async () => {
      const { wrapper, backend } = await mountApp()
      const setUa = vi.spyOn(backend, 'setUserAgent')
      await openEditor(wrapper)
      expect(body().find('[data-testid="profile-advanced"]').attributes('open')).toBeUndefined()
      const input = body().find('[data-testid="profile-user-agent"]')
      expect(input.attributes('placeholder')).toBe('clash.meta/v1.19.17')
      await input.setValue('custom-client/2')
      await body().findAll('.modal button').find((button) => button.text() === '保存')!.trigger('click')
      await settle(300)
      expect(setUa).toHaveBeenCalledWith('p1', 'custom-client/2')
      await openEditor(wrapper)
      expect(body().find('[data-testid="profile-advanced"]').attributes('open')).toBeDefined()
      expect((body().find('[data-testid="profile-user-agent"]').element as HTMLInputElement).value).toBe('custom-client/2')
      await body().find('[data-testid="profile-user-agent"]').setValue('')
      await body().findAll('.modal button').find((button) => button.text() === '保存')!.trigger('click')
      await settle(300)
      expect(storeOf(wrapper).snapshot.value.profiles[0]!.user_agent).toBe('')
      storeOf(wrapper).openSettings('behavior')
      await flushPromises()
      const global = wrapper.find('[data-testid="global-subscription-user-agent"]')
      await global.trigger('focus')
      await global.setValue('global-client/3')
      await global.trigger('blur')
      await settle(300)
      await openEditor(wrapper)
      expect(body().find('[data-testid="profile-user-agent"]').attributes('placeholder')).toBe('global-client/3')
    })

    it('saves a key, shows only its public key, and can clear it', async () => {
      const { wrapper, backend } = await mountApp()
      const setAgeKey = vi.spyOn(backend, 'setAgeKey')
      await openEditor(wrapper)

      // Pasting the public key is caught before saving.
      await body().find('[data-testid="age-input"]').setValue('age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs')
      expect(body().find('[data-testid="age-hint"]').text()).toContain('这是公钥')
      await body().findAll('.modal button').find((button) => button.text() === '保存')!.trigger('click')
      await flushPromises()
      expect(setAgeKey).not.toHaveBeenCalled()

      await body().find('[data-testid="age-input"]').setValue(`# public key: age1xyz\n${SECRET}\n`)
      expect(body().find('[data-testid="age-hint"]').exists()).toBe(false)
      await body().findAll('.modal button').find((button) => button.text() === '保存')!.trigger('click')
      await settle(300)
      expect(setAgeKey).toHaveBeenCalledWith('p1', `# public key: age1xyz\n${SECRET}\n`)
      const store = storeOf(wrapper)
      const saved = store.snapshot.value.profiles.find((profile) => profile.id === 'p1')!
      expect(saved.age_recipients).toHaveLength(1)
      await wrapper.get('[data-menu-trigger="p1"]').trigger('click')
      expect(wrapper.get('[data-profile="p1"] [data-menu-info="age"]').text()).toContain('age')
      await wrapper.get('[data-menu-trigger="p1"]').trigger('click')

      // Reopening shows the configured state, never the secret.
      await openEditor(wrapper)
      const status = body().find('[data-testid="age-status"]')
      expect(status.text()).toContain('已配置 1 个')
      expect(body().find('.modal').text()).not.toContain(SECRET)
      await body().find('[data-testid="age-clear"]').trigger('click')
      expect(body().find('[data-testid="age-status"]').text()).toContain('保存后将清除私钥')
      await body().findAll('.modal button').find((button) => button.text() === '保存')!.trigger('click')
      await settle(300)
      expect(setAgeKey).toHaveBeenLastCalledWith('p1', '')
      expect(store.snapshot.value.profiles.find((profile) => profile.id === 'p1')!.age_recipients).toEqual([])
    })
  })

  describe('workflow efficiency and boundary states', () => {
    const body = () => new DOMWrapper(document.body)

    it('updates subscriptions and rule sets concurrently with load limits and retries only failed items', async () => {
      const backend = createDemoBackend({ manyProviders: true })
      let inFlight = 0
      let maxInFlight = 0
      let failTelegram = true
      const origProviderAction = backend.providerAction.bind(backend)
      backend.providerAction = async (kind, name, action) => {
        inFlight += 1
        maxInFlight = Math.max(maxInFlight, inFlight)
        try {
          await new Promise((resolve) => setTimeout(resolve, 250))
          if (kind === 'rule' && name === 'telegram' && failTelegram) {
            throw new Error('上游节点限流 429')
          }
          return await origProviderAction(kind, name, action)
        } finally {
          inFlight -= 1
        }
      }

      vi.useFakeTimers()
      const wrapper = mount(App, { props: { backend, width: 1200 }, attachTo: document.body })
      mounted.push(wrapper)
      await settle(50)
      await connect(wrapper)
      await openPage(wrapper, 'resources')
      await settle(500)

      await wrapper.get('[data-testid="update-all-resources"]').trigger('click')
      await settle(80)
      // Bounded rule-provider concurrency (exact cap = 4 across 15 rule sets) instead of 1-by-1 serial or unbounded flood.
      expect(maxInFlight).toBe(4)
      // Pending row shows only one spinner (in the action button), never two.
      expect(wrapper.find('[data-provider="Apple"]').findAll('.spinner')).toHaveLength(1)

      await settle(6000)
      expect(wrapper.find('[data-provider="telegram"] [data-provider-state="error"]').text()).toContain('上游节点限流 429')
      expect(wrapper.get('[data-testid="update-all-report"]').text()).toContain('1 项更新失败')
      const retryBtn = wrapper.get('[data-testid="retry-all-failed"]')

      // One-click retry only re-runs the failed rule set.
      failTelegram = false
      const spy = vi.spyOn(backend, 'providerAction')
      await retryBtn.trigger('click')
      await settle(2000)
      expect(spy).toHaveBeenCalledTimes(1)
      expect(spy).toHaveBeenCalledWith('rule', 'telegram', 'update')
      expect(wrapper.find('[data-testid="update-all-report"]').exists()).toBe(false)

      // Subscription refreshAll also runs concurrently and surfaces 1-click 重试失败.
      let failSub = true
      const origRefresh = backend.refresh.bind(backend)
      backend.refresh = async (id) => {
        if (failSub) throw new Error('TLS 握手超时')
        return origRefresh(id)
      }
      await openPage(wrapper, 'profiles')
      await settle(200)
      // R4 promotes update-all-profiles directly to the top bar.
      await wrapper.get('[data-testid="update-all-profiles"]').trigger('click')
      await settle(2500)
      await wrapper.get('[data-testid="profiles-more-trigger"]').trigger('click')
      await flushPromises()
      const retrySub = wrapper.find('[data-testid="retry-failed-profiles"]')
      expect(retrySub.exists()).toBe(true)
      failSub = false
      await retrySub.trigger('click')
      await settle(2000)
      await wrapper.get('[data-testid="profiles-more-trigger"]').trigger('click')
      await flushPromises()
      expect(wrapper.find('[data-testid="retry-failed-profiles"]').exists()).toBe(false)
    })

    it('grants Tauri ACL permissions and main-window capabilities for every registered command', () => {
      const root = resolve(process.cwd(), 'src-tauri')
      const libRs = readFileSync(resolve(root, 'src/lib.rs'), 'utf8')
      const handlerMatch = /tauri::generate_handler!\[([\s\S]*?)\]/.exec(libRs)
      expect(handlerMatch).toBeTruthy()
      const commands = handlerMatch![1]!
        .split(',')
        .map((entry) => entry.replace(/\/\/.*$/, '').trim())
        .filter(Boolean)
        .map((entry) => entry.split('::').pop()!)
      expect(commands).toContain('preview_profile_override')
      expect(commands).toContain('set_profile_age_key')
      expect(commands).toContain('export_logs')

      const permDir = resolve(root, 'permissions')
      const permByCommand = new Map<string, string>()
      for (const file of readdirSync(permDir).filter((name) => name.endsWith('.toml'))) {
        const text = readFileSync(resolve(permDir, file), 'utf8')
        for (const block of text.split('[[permission]]').slice(1)) {
          const id = /identifier\s*=\s*"([^"]+)"/.exec(block)?.[1]
          const allow = /commands\.allow\s*=\s*\[([^\]]+)\]/.exec(block)?.[1]
          if (!id || !allow) continue
          for (const raw of allow.split(',')) {
            const cmd = raw.replace(/["'\s]/g, '')
            if (cmd) permByCommand.set(cmd, id)
          }
        }
      }

      const capDir = resolve(root, 'capabilities')
      const granted = new Set<string>()
      for (const file of readdirSync(capDir).filter((name) => name.endsWith('.json'))) {
        const cap = JSON.parse(readFileSync(resolve(capDir, file), 'utf8')) as {
          windows?: string[]
          permissions?: (string | { identifier: string })[]
        }
        if (!cap.windows?.includes('main')) continue
        for (const perm of cap.permissions ?? []) {
          granted.add(typeof perm === 'string' ? perm : perm.identifier)
        }
      }

      for (const cmd of commands) {
        const permId = permByCommand.get(cmd)
        expect(permId, `Command "${cmd}" is missing from src-tauri/permissions/*.toml`).toBeTruthy()
        expect(granted.has(permId!), `Permission "${permId}" for "${cmd}" is missing from capabilities`).toBe(true)
      }
    })

    it('shows DIRECT fallbacks alongside script logs without changing the override draft', async () => {
      const { wrapper, backend } = await mountApp()
      await openPage(wrapper, 'profiles')
      const source = '+rules:\n  - DOMAIN,example.test,Missing\n'
      const warning = 'rules[0] 的目标「Missing」在当前配置中不存在，已降级为 DIRECT'
      const preview = vi.spyOn(backend, 'previewOverride').mockResolvedValue({
        yaml: 'rules:\n  - DOMAIN,example.test,DIRECT\n',
        rule_warnings: [warning],
        logs: ['script ran'],
      })
      storeOf(wrapper).overrideRequest.value = { id: 'p1', append: source }
      await settle(300)
      await body().get('[data-testid="override-preview"]').trigger('click')
      await settle(300)
      const panel = body().get('[data-testid="override-preview-panel"]')
      expect(panel.get('[data-testid="rule-target-warnings"]').text()).toBe(warning)
      expect(panel.text()).toContain('script ran')
      await body().get('[data-testid="override-preview"]').trigger('click')
      expect(preview).toHaveBeenLastCalledWith('p1', expect.stringContaining('DOMAIN,example.test,Missing'))
    })

    it('merges connection rules into an existing +rules override without duplicating YAML keys', async () => {
      const { wrapper } = await mountApp()
      const store = storeOf(wrapper)
      void store.saveOverride(
        'p1',
        ['+rules:', '  - DOMAIN-SUFFIX,e6gpshk.com,DIRECT', '  - DOMAIN,g7e6ai.com,DIRECT', ''].join('\n'),
      )
      await settle(300)
      await connect(wrapper)
      await openPage(wrapper, 'connections')
      await settle(1100)

      await wrapper.find('[data-testid="connection-row"]').trigger('click')
      await flushPromises()
      expect(body().find('[data-testid="detail-stats"]').exists()).toBe(true)

      await body().get('.conn-rule-head').trigger('click')
      const writeBtn = body().find('[data-testid^="write-rule-"]')
      expect(writeBtn.exists()).toBe(true)
      await writeBtn.trigger('click')
      await settle(300)

      expect(store.page.value).toBe('profiles')
      const modalText = body().find('.modal').text()
      expect(modalText).toContain('覆写 · 星河云')
      // Preview works cleanly without duplicate +rules keys.
      await body().find('[data-testid="override-preview"]').trigger('click')
      await settle(300)
      const previewPanel = body().find('[data-testid="override-preview-panel"]')
      expect(previewPanel.exists()).toBe(true)
      expect(previewPanel.text()).toContain('合并结果')
    })
  })

  describe('home-proxies polish: one emphasised connect and no redundant toasts', () => {
    const successToasts = (wrapper: Wrapper) => storeOf(wrapper).toasts.value.filter((item) => item.tone === 'success' && item.text === '已连接')

    it('still reports connect failures with a toast, the Home banner and retry', async () => {
      const { wrapper, backend } = await mountApp()
      vi.spyOn(backend, 'connect').mockRejectedValueOnce(new Error('内核没有启动'))
      await connect(wrapper)
      const store = storeOf(wrapper)
      expect(store.toasts.value.some((item) => item.tone === 'error' && item.text.includes('内核没有启动'))).toBe(true)
      expect(wrapper.find('[data-testid="home-failure"]').text()).toContain('重试')
      await wrapper.get('[data-testid="retry"]').trigger('click')
      await settle(1500)
      expect(store.snapshot.value.connected).toBe(true)
      expect(successToasts(wrapper)).toHaveLength(0)
    })
  })
})
