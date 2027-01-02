import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { computed, defineComponent, h, provide, ref } from 'vue'
import { createDemoBackend } from '../lib/demo'
import { createStore, STORE } from '../lib/store'
import { WEB_SESSION, type WebSessionContext } from '../lib/webSession'
import BackupSection from './BackupSection.vue'

const cleanups: (() => void)[] = []
beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] })
})
afterEach(() => {
  cleanups.splice(0).forEach((stop) => stop())
  document.body.innerHTML = ''
  vi.useRealTimers()
})

async function setup(options?: Parameters<typeof createDemoBackend>[0], serverMode = false) {
  const backend = createDemoBackend(options)
  const store = createStore(backend)
  const webSession: WebSessionContext = {
    isServerMode: computed(() => serverMode),
    canLogout: computed(() => serverMode),
    loggingOut: ref(false),
    logout: async () => {},
  }
  const Harness = defineComponent({
    setup() {
      provide(STORE, store)
      if (serverMode) provide(WEB_SESSION, webSession)
      return () => h(BackupSection)
    },
  })
  const wrapper = mount(Harness, { attachTo: document.body })
  await flushPromises()
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })
  return { backend, store }
}

function find<T extends HTMLElement = HTMLElement>(selector: string): T {
  const element = document.querySelector<T>(selector)
  if (!element) throw new Error(`missing ${selector}`)
  return element
}

async function type(testid: string, value: string) {
  const input = find<HTMLInputElement>(`[data-testid="${testid}"]`)
  input.value = value
  input.dispatchEvent(new Event('input', { bubbles: true }))
  input.dispatchEvent(new Event('change', { bubbles: true }))
  await flushPromises()
}

async function click(testid: string) {
  find(`[data-testid="${testid}"]`).click()
  await vi.advanceTimersByTimeAsync(350)
  await flushPromises()
}

/** The file picker cannot be driven, so hand the change handler a readable file. */
async function chooseFile(text: string, name = 'billow-backup-test.json') {
  const input = find<HTMLInputElement>('[data-testid="backup-file"]')
  const read = vi.fn(async () => text)
  Object.defineProperty(input, 'files', {
    configurable: true,
    value: [{ name, text: read }] as unknown as FileList,
  })
  input.dispatchEvent(new Event('change', { bubbles: true }))
  await vi.advanceTimersByTimeAsync(200)
  await flushPromises()
  return read
}

interface BackupShape {
  names?: string[]
  version?: number
  activeId?: string | null
}

function backupText(shape: BackupShape = {}): string {
  const names = shape.names ?? ['备份 A', '备份 B']
  return JSON.stringify({
    format: 'billow-backup',
    version: shape.version ?? 1,
    app_version: '0.2.0',
    platform: 'desktop',
    device: 'test-pc',
    created_ms: 1_700_000_000_000,
    profiles: {
      next_id: names.length + 1,
      active_id: shape.activeId === undefined ? 'p1' : shape.activeId,
      profiles: names.map((name, index) => ({
        id: `p${index + 1}`,
        name,
        kind: 'local',
        source: '',
        user_agent: '',
        content: '',
        override_text: '',
      })),
      settings: {},
      tun_wanted: false,
      excluded_packages: [],
      included_packages: [],
      app_mode: 'exclude',
      chosen_mode: 'rule',
    },
    shell: { theme: 'dark', close_to_tray: true, silent_start: false, language: 'zh-CN' },
  })
}

describe('BackupSection', () => {

  it('confirms with the sensitive-information warning before replacing the state', async () => {
    const { backend, store } = await setup()
    const restoreSpy = vi.spyOn(backend, 'restoreBackup')
    const before = store.snapshot.value.profiles.map((profile) => profile.name)

    await chooseFile(backupText({ names: ['来自文件'] }))
    expect(document.querySelector('[data-testid="backup-confirm-restore"]')).not.toBeNull()
    expect(find('[data-testid="backup-confirm-file"]').textContent).toContain('billow-backup-test.json')
    expect(find('[data-testid="backup-confirm-profiles"]').textContent).toContain('来自文件')
    expect(find('[data-testid="backup-confirm-warning"]').textContent).toContain('敏感信息')
    expect(store.snapshot.value.profiles.map((profile) => profile.name)).toEqual(before)

    await click('backup-confirm-cancel')
    expect(document.querySelector('[data-testid="backup-confirm-restore"]')).toBeNull()
    expect(store.snapshot.value.profiles.map((profile) => profile.name)).toEqual(before)
    expect(restoreSpy).not.toHaveBeenCalled()

    await chooseFile(backupText({ names: ['来自文件'] }))
    expect(restoreSpy).not.toHaveBeenCalled()
    await click('backup-confirm-restore')
    await vi.waitFor(() => {
      expect(store.snapshot.value.profiles.map((profile) => profile.name)).toEqual(['来自文件'])
    })
    expect(store.snapshot.value.active_id).toBe('p1')
    expect(restoreSpy).toHaveBeenCalledTimes(1)
  })

  it('refuses a backup from a newer version and keeps the current state', async () => {
    const { store } = await setup()
    const before = store.snapshot.value.profiles.map((profile) => profile.name)
    await chooseFile(backupText({ version: 2, names: ['不该出现'] }))
    await click('backup-confirm-restore')
    await vi.waitFor(() => {
      expect(store.lastRunError.value ?? '').toContain('更新的版本')
    })
    expect(store.snapshot.value.profiles.map((profile) => profile.name)).toEqual(before)
  })

  it('uploads, lists and restores a cloud backup only after a successful test', async () => {
    const { store } = await setup()
    await type('webdav-url', 'https://dav.example.com/billow')
    await type('webdav-username', 'me')
    await type('webdav-password', 'pw')

    await click('webdav-test')
    await vi.waitFor(() => {
      expect(find('[data-testid="backup-webdav"]').textContent).toContain('连接可用')
    })
    await vi.waitFor(() => {
      expect(find('[data-testid="webdav-list"]').textContent).toContain('云端还没有备份')
    })
    const upload = find<HTMLButtonElement>('[data-testid="webdav-upload"]')
    expect(upload.disabled).toBe(false)
    // Auto-sync shares the WebDAV card and is the only switch in it.
    const switches = [...find('[data-testid="backup-webdav"]').querySelectorAll('input[type="checkbox"], [role="switch"]')]
    expect(switches.map((el) => el.getAttribute('data-testid'))).toEqual(['webdav-sync-toggle'])

    await click('webdav-upload')
    await vi.waitFor(() => {
      expect(document.querySelectorAll('[data-testid="webdav-item"]')).toHaveLength(1)
    })
    expect(find('[data-testid="webdav-uploaded"]').textContent).toContain('billow-backup-demo-')
    const item = find('[data-testid="webdav-item"]')
    expect(item.textContent).toContain('demo')

    await click('webdav-restore')
    expect(find('[data-testid="backup-restore-diff"]').textContent).toContain('所有分类均无变更')
    expect(document.querySelectorAll('[data-testid^="backup-restore-cat-"]')).toHaveLength(0)
    await click('backup-restore-mode-selective')
    expect(document.querySelectorAll('[data-testid^="restore-category-"]')).toHaveLength(5)
    await click('backup-restore-mode-full')
    expect(find('[data-testid="backup-confirm-warning"]').textContent).toContain('敏感信息')
    await click('backup-confirm-restore')
    await vi.waitFor(() => {
      expect(store.snapshot.value.profiles.length).toBeGreaterThan(0)
    })
    expect(store.snapshot.value.profiles.map((profile) => profile.name)).toEqual(
      (await store.backend.state()).profiles.map((profile) => profile.name),
    )
  })

  it('validates encryption passphrase and supports encrypted local export without persisting the passphrase', async () => {
    localStorage.clear()
    const { backend, store } = await setup()
    const exportSpy = vi.spyOn(backend, 'exportBackup')

    await click('backup-encrypt-toggle')
    expect(document.querySelector('[data-testid="backup-encrypt-fields"]')).not.toBeNull()

    // Empty passphrase blocks export.
    await click('backup-export')
    expect(find('[data-testid="backup-encrypt-error"]').textContent).toContain('口令')
    expect(exportSpy).not.toHaveBeenCalled()

    // Mismatched confirmation blocks export.
    await type('backup-passphrase', 'my-secret-pass')
    await type('backup-passphrase-confirm', 'different-pass')
    expect(find('[data-testid="backup-encrypt-error"]').textContent).toContain('不一致')
    await click('backup-export')
    expect(exportSpy).not.toHaveBeenCalled()

    // Matching passphrase succeeds and never persists passphrase to localStorage.
    await type('backup-passphrase-confirm', 'my-secret-pass')
    await click('backup-export')
    await vi.waitFor(() => {
      expect(exportSpy).toHaveBeenCalledWith('my-secret-pass')
    })
    // Nothing else waits for the save window.
    exportSpy.mockReturnValueOnce(new Promise(() => undefined))
    void store.exportBackup(null)
    const save = vi.spyOn(backend, 'saveSettings')
    void store.saveSettings({ unified_delay: true })
    await vi.waitFor(() => expect(save).toHaveBeenCalled())
    expect(JSON.stringify(localStorage)).not.toContain('my-secret-pass')
  })

  it('pauses on WebDAV sync conflict and resolves with keep_local or use_remote modal (R6)', async () => {
    const { backend, store } = await setup({ syncConflict: true })
    const resolveSpy = vi.spyOn(backend, 'resolveWebdavSyncConflict')

    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-sync-conflict-banner"]')).not.toBeNull()
    })
    expect(find('[data-testid="webdav-sync-phase"]').textContent).toContain('存在冲突')

    // Open conflict resolution modal and inspect conflict metadata.
    await click('webdav-sync-open-conflict')
    expect(document.querySelector('[data-testid="webdav-sync-conflict-modal"]')).not.toBeNull()
    expect(find('[data-testid="webdav-conflict-device"]').textContent).toContain('other-device')
    expect(find('[data-testid="webdav-conflict-rev"]').textContent).toContain('r')

    // Choose use_remote: resolves conflict and returns to 已同步.
    await click('webdav-conflict-use-remote')
    await vi.waitFor(() => {
      expect(resolveSpy).toHaveBeenCalledWith('use_remote', null)
      expect(store.syncStatus.value.phase).toBe('synced')
    })
    expect(document.querySelector('[data-testid="webdav-sync-conflict-modal"]')).toBeNull()
    expect(document.querySelector('[data-testid="webdav-sync-conflict-banner"]')).toBeNull()
  })

  it('previews category diff and restores only selected categories with same-name profile policy (R7)', async () => {
    const { backend } = await setup()
    const restoreSpy = vi.spyOn(backend, 'restoreBackup')

    await chooseFile(backupText({ names: ['星河云', '新导入配置'] }))
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="backup-restore-diff"]')).not.toBeNull()
    })
    expect(find('[data-testid="backup-snapshot-note"]').textContent).toContain('保护快照')

    // Switch to selective restore mode: uses Billow Toggle switches with zero native checkboxes.
    await click('backup-restore-mode-selective')
    expect(document.querySelectorAll('[data-testid="backup-restore-diff"] input[type="checkbox"]')).toHaveLength(0)

    // Turn off every checked category toggle to verify empty-selection guard.
    for (const toggle of document.querySelectorAll<HTMLButtonElement>('[data-testid^="restore-category-"]')) {
      expect(toggle.getAttribute('role')).toBe('switch')
      if (toggle.getAttribute('aria-checked') === 'true') {
        toggle.click()
        await flushPromises()
      }
    }
    expect(find('[data-testid="backup-restore-category-error"]').textContent).toContain('至少选择')
    expect((find('[data-testid="backup-confirm-restore"]') as HTMLButtonElement).disabled).toBe(true)

    // Select only profiles and pick keep_copy policy.
    find<HTMLButtonElement>('[data-testid="restore-category-profiles"]').click()
    await flushPromises()
    await click('restore-policy-keep-copy')
    await click('backup-confirm-restore')

    await vi.waitFor(() => {
      expect(restoreSpy).toHaveBeenCalledWith(
        expect.any(String),
        undefined,
        ['profiles'],
        'keep_copy',
      )
    })
  })

  it('supports sanitized plaintext export, new R2-R11 app_settings diff labels and three-phase restore journal status (R12)', async () => {
    const { backend } = await setup()
    const exportSanitizedSpy = vi
      .spyOn(backend, 'exportSanitizedPlaintext')
      .mockResolvedValue('/tmp/billow-sanitized.json')
    vi.spyOn(backend, 'restoreJournalStatus').mockResolvedValue({
      restore_id: 'restore-1',
      started_ms: 1_700_000_000_000,
      updated_ms: 1_700_000_001_000,
      phase: 'rolled_back',
      backup_label: 'backup-r12.json',
      protection_snapshot_id: 'snap-protect-1',
      error: 'staged write failed',
    })
    vi.spyOn(backend, 'diffBackupText').mockResolvedValue({
      has_changes: true,
      categories: [
        {
          category: 'app_settings',
          changed: true,
          local_count: 4,
          remote_count: 4,
          added: [],
          modified: ['app_routing', 'custom_inbounds', 'wsl_proxy', 'exit_guard', 'mcp_preferences'],
          removed: [],
          name_conflicts: [],
        },
      ],
    })

    // Sanitized plaintext export calls the dedicated RPC and shows exported path.
    await click('backup-export-sanitized')
    await vi.waitFor(() => {
      expect(exportSanitizedSpy).toHaveBeenCalledTimes(1)
      expect(find('[data-testid="backup-exported"]').textContent).toContain('/tmp/billow-sanitized.json')
    })

    // Diff preview renders localized labels for the new R2-R11 app_settings items.
    await chooseFile(backupText({ names: ['备份 A'] }))
    await vi.waitFor(() => {
      const itemsText = find('[data-testid="backup-restore-app-settings-items"]').textContent ?? ''
      expect(itemsText).toContain('分应用路由')
      expect(itemsText).toContain('自定义本地入口')
      expect(itemsText).toContain('WSL 2 代理')
      expect(itemsText).toContain('出口风控守护')
      expect(itemsText).toContain('MCP 偏好')
    })

    // After restore finishes, three-phase restore journal status banner displays step progress and can be dismissed.
    await click('backup-confirm-restore')
    await vi.waitFor(() => {
      const journal = find('[data-testid="restore-journal-status"]')
      expect(journal.getAttribute('data-restore-phase')).toBe('rolled_back')
      expect(journal.textContent).toContain('已自动回滚至保护快照')
      expect(journal.textContent).toContain('snap-protect-1')
      expect(journal.querySelectorAll('[data-testid="restore-journal-steps"] li')).toHaveLength(3)
    })

    // Dismissing hides the completed/rolled-back banner cleanly.
    await click('restore-journal-dismiss')
    expect(document.querySelector('[data-testid="restore-journal-status"]')).toBeNull()
  })

  it('stays silent when desktop sanitized export dialog is cancelled and downloads JSON file in billow-server mode (R1, R12)', async () => {
    // Desktop cancel returns empty string: no exported banner and no misleading unsupported toast.
    const desktop = await setup()
    const toastSpy = vi.spyOn(desktop.store, 'toast')
    vi.spyOn(desktop.backend, 'exportSanitizedPlaintext').mockResolvedValueOnce('')
    await click('backup-export-sanitized')
    expect(document.querySelector('[data-testid="backup-exported"]')).toBeNull()
    expect(toastSpy).not.toHaveBeenCalled()

    // Reset DOM for billow-server mode test.
    cleanups.splice(0).forEach((stop) => stop())
    document.body.innerHTML = ''

    const server = await setup(undefined, true)
    const rawJson = JSON.stringify({ format: 'billow-backup', sanitized: true, profiles: [] })
    vi.spyOn(server.backend, 'exportSanitizedPlaintext').mockResolvedValueOnce(rawJson)
    const createUrlSpy = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:mock-sanitized')
    const revokeUrlSpy = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {})
    const clickAnchorSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    try {
      await click('backup-export-sanitized')
      await vi.waitFor(() => {
        expect(createUrlSpy).toHaveBeenCalledTimes(1)
        expect(clickAnchorSpy).toHaveBeenCalledTimes(1)
        expect(revokeUrlSpy).toHaveBeenCalledWith('blob:mock-sanitized')
      })
      const bannerText = find('[data-testid="backup-exported"]').textContent ?? ''
      expect(bannerText).toMatch(/billow-sanitized-\d{8}-\d{6}\.json/)
      expect(bannerText).not.toContain('"format"')
    } finally {
      createUrlSpy.mockRestore()
      revokeUrlSpy.mockRestore()
      clickAnchorSpy.mockRestore()
    }
  })
})
