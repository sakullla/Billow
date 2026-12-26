import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h, provide } from 'vue'
import { createDemoBackend, encryptDemoBackupText } from '../lib/demo'
import { createStore, STORE } from '../lib/store'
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

async function remoteBackups(backend: ReturnType<typeof createDemoBackend>) {
  const list = backend.listRemoteBackups()
  await vi.advanceTimersByTimeAsync(120)
  return list
}

async function setup(options?: Parameters<typeof createDemoBackend>[0]) {
  const backend = createDemoBackend(options)
  const store = createStore(backend)
  const Harness = defineComponent({
    setup() {
      provide(STORE, store)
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
  it('exports a backup and warns that the file carries sensitive data', async () => {
    await setup()
    await click('backup-export')
    await vi.waitFor(() => {
      expect(find('[data-testid="backup-exported"]').textContent).toContain('billow-backup-')
    })
    expect(find('[data-testid="backup-exported"]').textContent).toContain('.json')
    const warning = find('[data-testid="backup-warning"]').textContent ?? ''
    expect(warning).toContain('敏感信息')
    expect(find<HTMLInputElement>('[data-testid="backup-file"]').accept).toContain('.json')
  })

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

  it('shows a WebDAV 401 with its status code and keeps the account unusable', async () => {
    await setup()
    await type('webdav-url', 'https://dav.example.com/remote.php/dav/files/me')
    await type('webdav-username', 'me')
    await type('webdav-password', 'bad')

    expect((find('[data-testid="webdav-upload"]') as HTMLButtonElement).disabled).toBe(true)
    expect(find('[data-testid="webdav-status"]').textContent).toContain('未测试')

    await click('webdav-test')
    await vi.waitFor(() => {
      expect(find('[data-testid="webdav-error"]').textContent).toContain('401')
    })
    expect(find('[data-testid="webdav-error"]').textContent).toContain('认证失败')
    expect((find('[data-testid="webdav-upload"]') as HTMLButtonElement).disabled).toBe(true)
    expect(document.querySelector('[data-testid="webdav-list"]')).toBeNull()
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
    expect(find('[data-testid="backup-webdav"]').querySelector('input[type="checkbox"], [role="switch"]')).toBeNull()

    await click('webdav-upload')
    await vi.waitFor(() => {
      expect(document.querySelectorAll('[data-testid="webdav-item"]')).toHaveLength(1)
    })
    expect(find('[data-testid="webdav-uploaded"]').textContent).toContain('billow-backup-demo-')
    const item = find('[data-testid="webdav-item"]')
    expect(item.textContent).toContain('demo')

    await click('webdav-restore')
    expect(find('[data-testid="backup-confirm-warning"]').textContent).toContain('敏感信息')
    await click('backup-confirm-restore')
    await vi.waitFor(() => {
      expect(store.snapshot.value.profiles.length).toBeGreaterThan(0)
    })
    expect(store.snapshot.value.profiles.map((profile) => profile.name)).toEqual(
      (await store.backend.state()).profiles.map((profile) => profile.name),
    )
  })

  it('refreshes the paused sync card after a matching cloud restore without resolving by overwrite', async () => {
    const { backend, store } = await setup({ syncConflict: true })
    await type('webdav-url', 'https://dav.example.com/billow')
    await click('webdav-test')
    await click('webdav-sync-toggle')
    await click('webdav-upload')
    expect(find('[data-testid="webdav-sync-conflict-banner"]')).toBeTruthy()
    expect(find('[data-testid="webdav-sync-actions-row"]').textContent).toContain('未同步更改')

    const resolve = vi.spyOn(backend, 'resolveWebdavSyncConflict')
    const trigger = vi.spyOn(backend, 'triggerWebdavSync')
    const paused = store.syncStatus.value
    store.syncStatus.value = { ...paused, last_error: '同步检查超时' }
    await flushPromises()
    expect(find('[data-testid="webdav-sync-error"]').textContent).toContain('同步检查超时')
    expect(find('[data-testid="webdav-sync-conflict-banner"]')).toBeTruthy()
    store.syncStatus.value = { ...paused, phase: 'syncing' }
    await flushPromises()
    expect(find<HTMLButtonElement>('[data-testid="webdav-restore"]').disabled).toBe(true)
    store.syncStatus.value = paused
    await flushPromises()
    await click('webdav-restore')
    const status = vi.spyOn(backend, 'webdavSyncStatus').mockResolvedValue({
      ...paused, phase: 'synced', local_dirty: false, conflict: null, last_error: null,
      last_synced_rev: paused.conflict!.remote_rev, last_synced_ms: Date.now(),
    })
    await click('backup-confirm-restore')
    await vi.waitFor(() => expect(status).toHaveBeenCalled())
    expect(find('[data-testid="webdav-sync-phase"]').textContent).toContain('已同步')
    expect(find('[data-testid="webdav-sync-actions-row"]').textContent).not.toContain('未同步更改')
    expect(document.querySelector('[data-testid="webdav-sync-conflict-banner"]')).toBeNull()
    expect(document.querySelector('[data-testid="webdav-sync-error"]')).toBeNull()
    expect(document.querySelector('[data-testid="webdav-sync-resolve-btn"]')).toBeNull()
    expect(find<HTMLButtonElement>('[data-testid="webdav-sync-now"]').disabled).toBe(false)
    expect(resolve).not.toHaveBeenCalled()
    expect(trigger).not.toHaveBeenCalled()
  })

  it('toggles WebDAV password visibility and collapses verified credentials into a summary bar', async () => {
    await setup()
    const password = find<HTMLInputElement>('[data-testid="webdav-password"]')
    expect(password.type).toBe('password')

    await click('webdav-toggle-password')
    expect(password.type).toBe('text')
    await click('webdav-toggle-password')
    expect(password.type).toBe('password')

    await type('webdav-url', 'https://dav.example.com/dav/')
    await type('webdav-username', 'Billow')
    await type('webdav-password', 'secret')
    await click('webdav-test')

    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-summary"]')).not.toBeNull()
    })
    const summary = find('[data-testid="webdav-summary"]')
    expect(summary.textContent).toContain('dav.example.com/dav')
    expect(summary.textContent).toContain('Billow')
    expect(document.querySelector('[data-testid="webdav-url"]')).toBeNull()

    await click('webdav-edit')
    expect(document.querySelector('[data-testid="webdav-url"]')).not.toBeNull()
    await click('webdav-collapse')
    expect(document.querySelector('[data-testid="webdav-summary"]')).not.toBeNull()
  })

  it('shows the WebDAV account details and removes the account only after confirming', async () => {
    const { backend } = await setup()
    await type('webdav-url', 'https://dav.example.com/dav/')
    await type('webdav-username', 'Billow')
    await type('webdav-password', 'secret')
    await click('webdav-test')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-summary"]')).not.toBeNull()
    })
    await click('webdav-upload')
    await vi.waitFor(() => {
      expect(document.querySelectorAll('[data-testid="webdav-item"]')).toHaveLength(1)
    })

    await click('webdav-details')
    expect(find('[data-testid="webdav-detail-url"]').textContent).toBe('https://dav.example.com/dav/')
    expect(find('[data-testid="webdav-detail-folder"]').textContent).toBe('https://dav.example.com/dav/billow/')
    expect(find('[data-testid="webdav-detail-username"]').textContent).toBe('Billow')
    const password = find('[data-testid="webdav-detail-password"]')
    expect(password.textContent).not.toContain('secret')
    await click('webdav-detail-toggle-password')
    expect(password.textContent).toBe('secret')

    // Editing from the details opens the form with the saved values.
    await click('webdav-detail-edit')
    expect(find<HTMLInputElement>('[data-testid="webdav-url"]').value).toBe('https://dav.example.com/dav/')
    await click('webdav-collapse')

    await click('webdav-details')
    await click('webdav-detail-clear')
    expect(document.querySelector('[data-testid="webdav-clear-confirm"]')).not.toBeNull()
    expect((await backend.webdavSettings()).url).toBe('https://dav.example.com/dav/')
    await click('webdav-clear-confirm')
    await vi.waitFor(() => {
      expect(find<HTMLInputElement>('[data-testid="webdav-url"]').value).toBe('')
    })
    expect(find('[data-testid="webdav-status"]').textContent).toContain('未测试')
    expect(document.querySelector('[data-testid="webdav-list"]')).toBeNull()
    expect(await backend.webdavSettings()).toMatchObject({ url: '', username: '', password: '', available: false })
    // The cloud backups themselves stay.
    expect(await remoteBackups(backend)).toHaveLength(1)
  })

  it('shows what a cloud backup holds and deletes it after confirming', async () => {
    const { backend, store } = await setup()
    await type('webdav-url', 'https://dav.example.com/billow')
    await type('webdav-password', 'pw')
    await click('webdav-test')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-summary"]')).not.toBeNull()
    })
    await click('webdav-upload')
    await vi.waitFor(() => {
      expect(document.querySelectorAll('[data-testid="webdav-item"]')).toHaveLength(1)
    })

    await click('webdav-item-details')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-detail-profiles"]')).not.toBeNull()
    })
    const details = find('[data-testid="webdav-backup-details"]').textContent ?? ''
    expect(details).toContain('demo')
    for (const profile of store.snapshot.value.profiles) expect(details).toContain(profile.name)

    // Delete from the details asks first; cancelling keeps the file.
    await click('webdav-detail-delete')
    expect(find('[data-testid="webdav-delete-file"]').textContent).toContain('billow-backup-demo-')
    find('[data-testid="webdav-delete-confirm"]').parentElement?.querySelector<HTMLButtonElement>('.btn.ghost')?.click()
    await flushPromises()
    expect(await remoteBackups(backend)).toHaveLength(1)

    await click('webdav-item-delete')
    await click('webdav-delete-confirm')
    await vi.waitFor(() => {
      expect(find('[data-testid="webdav-list"]').textContent).toContain('云端还没有备份')
    })
    expect(await remoteBackups(backend)).toHaveLength(0)
  })

  it('deletes every cloud backup after confirming', async () => {
    const { backend } = await setup()
    await type('webdav-url', 'https://dav.example.com/billow')
    await type('webdav-password', 'pw')
    await click('webdav-test')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-summary"]')).not.toBeNull()
    })
    await click('webdav-upload')
    await vi.waitFor(() => {
      expect(document.querySelectorAll('[data-testid="webdav-item"]')).toHaveLength(1)
    })
    vi.setSystemTime(Date.now() + 1000)
    await click('webdav-upload')
    await vi.waitFor(() => {
      expect(document.querySelectorAll('[data-testid="webdav-item"]')).toHaveLength(2)
    })

    await click('webdav-delete-all')
    expect(document.body.textContent).toContain('2 份备份')
    expect(await remoteBackups(backend)).toHaveLength(2)
    await click('webdav-delete-all-confirm')
    await vi.waitFor(() => {
      expect(find('[data-testid="webdav-list"]').textContent).toContain('云端还没有备份')
    })
    expect(await remoteBackups(backend)).toHaveLength(0)
    expect(document.querySelector('[data-testid="webdav-delete-all"]')).toBeNull()
    // The account itself stays.
    expect((await backend.webdavSettings()).url).toBe('https://dav.example.com/billow')
  })

  it('can remove the account together with its cloud backups', async () => {
    const { backend } = await setup()
    await type('webdav-url', 'https://dav.example.com/billow')
    await type('webdav-password', 'pw')
    await click('webdav-test')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-summary"]')).not.toBeNull()
    })
    await click('webdav-upload')
    await vi.waitFor(() => {
      expect(document.querySelectorAll('[data-testid="webdav-item"]')).toHaveLength(1)
    })

    await click('webdav-details')
    await click('webdav-detail-clear')
    await click('webdav-clear-with-cloud')
    await vi.waitFor(() => {
      expect(find<HTMLInputElement>('[data-testid="webdav-url"]').value).toBe('')
    })
    expect(await remoteBackups(backend)).toHaveLength(0)
    expect((await backend.webdavSettings()).url).toBe('')
  })

  it('renders readable device titles with a latest badge and supports copying exported paths', async () => {
    await setup()
    await click('backup-export')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="backup-copy-path"]')).not.toBeNull()
    })

    await type('webdav-url', 'https://dav.example.com/billow')
    await type('webdav-username', 'me')
    await type('webdav-password', 'pw')
    await click('webdav-test')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-summary"]')).not.toBeNull()
    })
    await click('webdav-upload')
    await vi.waitFor(() => {
      expect(document.querySelectorAll('[data-testid="webdav-item"]')).toHaveLength(1)
    })

    const item = find('[data-testid="webdav-item"]')
    expect(item.textContent).toContain('demo')
    expect(item.textContent).toContain('最新')
    expect(item.querySelector('[title*="billow-backup-demo-"]')).not.toBeNull()
  })

  it('validates encryption passphrase and supports encrypted local export without persisting the passphrase', async () => {
    localStorage.clear()
    const { backend } = await setup()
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
    expect(JSON.stringify(localStorage)).not.toContain('my-secret-pass')
  })

  it('warns on plaintext WebDAV uploads, badges encrypted remote backups, and protects local config on wrong passphrase', async () => {
    const { backend, store } = await setup()
    const originalNames = (await backend.state()).profiles.map((p) => p.name)
    await type('webdav-url', 'https://dav.example.com/billow')
    await type('webdav-username', 'me')
    await type('webdav-password', 'pw')
    await click('webdav-test')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-summary"]')).not.toBeNull()
    })

    // Plaintext warning appears when encryption toggle is off.
    expect(find('[data-testid="webdav-plain-warning"]').textContent).toContain('明文')

    // Turn on encryption: plaintext warning disappears.
    await click('backup-encrypt-toggle')
    expect(document.querySelector('[data-testid="webdav-plain-warning"]')).toBeNull()
    await type('backup-passphrase', 'cloud-secret-42')
    await type('backup-passphrase-confirm', 'cloud-secret-42')

    // Upload encrypted backup; list item shows encrypted badge.
    await click('webdav-upload')
    await vi.waitFor(() => {
      expect(document.querySelectorAll('[data-testid="webdav-item"]')).toHaveLength(1)
    })
    expect(find('[data-testid="webdav-item-encrypted"]').textContent).toContain('已加密')

    // Inspecting remote details shows encrypted metadata without leaking profiles until unlocked.
    await click('webdav-item-details')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-detail-locked"]')).not.toBeNull()
    })
    expect(find('[data-testid="webdav-detail-encrypted"]').textContent).toContain('已加密')
    expect(document.querySelector('[data-testid="webdav-detail-profiles"]')).toBeNull()

    // Wrong passphrase fails unlock cleanly.
    await type('webdav-detail-passphrase', 'wrong-pass')
    await click('webdav-detail-unlock')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-detail-unlock-error"]')).not.toBeNull()
    })
    expect(document.querySelector('[data-testid="webdav-detail-profiles"]')).toBeNull()

    // Correct passphrase unlocks details and reveals profiles.
    await type('webdav-detail-passphrase', 'cloud-secret-42')
    await click('webdav-detail-unlock')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-detail-profiles"]')).not.toBeNull()
    })
    // Close details modal.
    find('[data-testid="webdav-backup-details"]').closest('.modal')?.querySelector<HTMLButtonElement>('.modal-foot .btn.ghost:not(.danger-text)')?.click()
    await flushPromises()

    // Modify local state so we can verify wrong passphrase does not mutate it and right passphrase restores it.
    const addPromise = store.addLocal('临时本机配置', 'proxies: []\n')
    await vi.advanceTimersByTimeAsync(350)
    await addPromise
    await flushPromises()
    const mutatedNames = store.snapshot.value.profiles.map((p) => p.name)
    expect(mutatedNames).toContain('临时本机配置')

    // Clicking restore on an encrypted remote backup opens the passphrase modal first.
    await click('webdav-restore')
    expect(document.querySelector('[data-testid="backup-decrypt-modal"]')).not.toBeNull()

    // Wrong passphrase shows inline error and leaves local profiles intact.
    await type('backup-decrypt-passphrase', 'not-the-pass')
    await click('backup-decrypt-submit')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="backup-decrypt-error"]')).not.toBeNull()
    })
    expect(store.snapshot.value.profiles.map((p) => p.name)).toEqual(mutatedNames)

    // Correct passphrase decrypts and moves to confirmation modal, then restores.
    await type('backup-decrypt-passphrase', 'cloud-secret-42')
    await click('backup-decrypt-submit')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="backup-confirm-restore"]')).not.toBeNull()
    })
    expect(find('[data-testid="backup-confirm-encrypted"]').textContent).toContain('已加密')
    expect(find('[data-testid="backup-confirm-profiles"]').textContent).toContain('配置')

    await click('backup-confirm-restore')
    await vi.waitFor(() => {
      expect(store.snapshot.value.profiles.map((p) => p.name)).toEqual(originalNames)
    })
  })

  it('probes an encrypted local backup file directly into decrypt modal and restores with a single confirmation', async () => {
    const { store } = await setup()
    const plainPayload = backupText({ names: ['本地加密配置'] })
    const encryptedEnvelope = encryptDemoBackupText(plainPayload, 'local-pass-99')

    const before = store.snapshot.value.profiles.map((p) => p.name)
    await chooseFile(encryptedEnvelope, 'billow-encrypted.json')
    // Single-loop flow: encrypted local file opens decrypt prompt directly without a premature red confirm modal.
    expect(document.querySelector('[data-testid="backup-confirm-restore"]')).toBeNull()
    expect(document.querySelector('[data-testid="backup-decrypt-modal"]')).not.toBeNull()

    // Wrong passphrase rejects without changing local profiles.
    await type('backup-decrypt-passphrase', 'wrong-local-pass')
    await click('backup-decrypt-submit')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="backup-decrypt-error"]')).not.toBeNull()
    })
    expect(store.snapshot.value.profiles.map((p) => p.name)).toEqual(before)

    // Right passphrase decrypts and confirms once, then restores the encrypted profile.
    await type('backup-decrypt-passphrase', 'local-pass-99')
    await click('backup-decrypt-submit')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="backup-confirm-restore"]')).not.toBeNull()
    })
    expect(find('[data-testid="backup-confirm-profiles"]').textContent).toContain('本地加密配置')
    await click('backup-confirm-restore')
    await vi.waitFor(() => {
      expect(store.snapshot.value.profiles.map((p) => p.name)).toEqual(['本地加密配置'])
    })
  })

  it('surfaces WebDAV encryption passphrase errors inline inside the WebDAV card and persists encrypted badges across remounts', async () => {
    localStorage.clear()
    const { backend, store } = await setup()
    await type('webdav-url', 'https://dav.example.com/billow')
    await type('webdav-username', 'me')
    await type('webdav-password', 'pw')
    await click('webdav-test')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-summary"]')).not.toBeNull()
    })

    // Turn on encryption without entering passphrase and click WebDAV upload.
    await click('backup-encrypt-toggle')
    await click('webdav-upload')
    expect(find('[data-testid="webdav-encrypt-error"]').textContent).toContain('口令')
    expect(store.toasts.value.some((toast) => toast.tone === 'error' && toast.text.includes('口令'))).toBe(true)

    // Focus shortcut brings focus to the passphrase input.
    find('[data-testid="webdav-focus-passphrase"]').click()
    expect(document.activeElement).toBe(find('[data-testid="backup-passphrase"]'))

    // Fill matching passphrase, upload encrypted backup, then remount to verify persistent encrypted badge.
    await type('backup-passphrase', 'persist-pass-1')
    await type('backup-passphrase-confirm', 'persist-pass-1')
    await click('webdav-upload')
    await vi.waitFor(() => {
      expect(document.querySelectorAll('[data-testid="webdav-item"]')).toHaveLength(1)
    })
    expect(find('[data-testid="webdav-item-encrypted"]').textContent).toContain('已加密')

    // Remount a fresh BackupSection against the same backend (simulating app restart).
    cleanups.splice(0).forEach((stop) => stop())
    const store2 = createStore(backend)
    const Harness = defineComponent({
      setup() {
        provide(STORE, store2)
        return () => h(BackupSection)
      },
    })
    const wrapper2 = mount(Harness, { attachTo: document.body })
    cleanups.push(() => {
      wrapper2.unmount()
      store2.stop()
    })
    await vi.advanceTimersByTimeAsync(350)
    await flushPromises()
    expect(find('[data-testid="webdav-item-encrypted"]').textContent).toContain('已加密')
  })

  it('edits WebDAV credentials as a draft and cancels without clearing the verified cloud backup list', async () => {
    await setup()
    await type('webdav-url', 'https://dav.example.com/billow')
    await type('webdav-username', 'me')
    await type('webdav-password', 'pw')
    await click('webdav-test')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-summary"]')).not.toBeNull()
    })
    await click('webdav-upload')
    await vi.waitFor(() => {
      expect(document.querySelectorAll('[data-testid="webdav-item"]')).toHaveLength(1)
    })

    // Open edit form and mutate URL/password without testing: cloud list stays intact and upload waits for test.
    await click('webdav-edit')
    await type('webdav-url', 'https://other.example.com/dav')
    await type('webdav-password', 'changed')
    expect(document.querySelectorAll('[data-testid="webdav-item"]')).toHaveLength(1)
    expect((find('[data-testid="webdav-upload"]') as HTMLButtonElement).disabled).toBe(true)
    expect(find('[data-testid="webdav-collapse"]').textContent).toContain('取消修改')

    // Cancelling edit restores the verified summary bar and preserves the list.
    await click('webdav-collapse')
    expect(find('[data-testid="webdav-summary"]').textContent).toContain('dav.example.com/billow')
    expect(find('[data-testid="webdav-status"]').textContent).toContain('连接可用')
    expect(document.querySelectorAll('[data-testid="webdav-item"]')).toHaveLength(1)
  })

  it('re-verifies previous WebDAV credentials after a failed edit test so cancel followed by upload succeeds', async () => {
    await setup()
    await type('webdav-url', 'https://dav.example.com/billow')
    await type('webdav-username', 'me')
    await type('webdav-password', 'pw')
    await click('webdav-test')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-summary"]')).not.toBeNull()
    })
    await click('webdav-upload')
    await vi.waitFor(() => {
      expect(document.querySelectorAll('[data-testid="webdav-item"]')).toHaveLength(1)
    })

    // Edit credentials with a bad password and run Test (401 failure).
    await click('webdav-edit')
    await type('webdav-password', 'bad')
    await click('webdav-test')
    await vi.waitFor(() => {
      expect(find('[data-testid="webdav-error"]').textContent).toContain('401')
    })

    // Cancel edit: returns to verified summary bar with previous credentials re-verified in backend.
    await click('webdav-collapse')
    expect(find('[data-testid="webdav-summary"]').textContent).toContain('dav.example.com/billow')
    expect(find('[data-testid="webdav-status"]').textContent).toContain('连接可用')

    // Subsequent upload must succeed against the restored verified backend state.
    vi.setSystemTime(Date.now() + 2000)
    await click('webdav-upload')
    await vi.waitFor(() => {
      expect(document.querySelectorAll('[data-testid="webdav-item"]')).toHaveLength(2)
    })
    expect(document.querySelector('[data-testid="webdav-error"]')).toBeNull()
  })

  it('configures WebDAV bidirectional auto-sync, interval/max cap, OS keystore passphrase, and manual trigger (R6)', async () => {
    localStorage.clear()
    const { backend, store } = await setup({ secretStoreAvailable: true })
    await type('webdav-url', 'https://dav.example.com/billow')
    await type('webdav-username', 'me')
    await type('webdav-password', 'pw')
    await click('webdav-test')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-summary"]')).not.toBeNull()
    })

    // While auto-sync is disabled, only the master toggle row is shown (no options or sync-now row).
    expect(document.querySelector('[data-testid="webdav-sync-actions-row"]')).toBeNull()
    expect(document.querySelector('[data-testid="webdav-sync-options"]')).toBeNull()

    // Turn on WebDAV auto-sync.
    await click('webdav-sync-toggle')
    expect(store.syncStatus.value.enabled).toBe(true)
    expect(find('[data-testid="webdav-sync-phase"]').textContent).toContain('待同步')
    expect(document.querySelector('[data-testid="webdav-sync-actions-row"]')).not.toBeNull()

    // Sync options start collapsed when keystore is available and encryption is off; expand to configure.
    const optionsFold = find<HTMLDetailsElement>('[data-testid="webdav-sync-options"]')
    expect(optionsFold.open).toBe(false)
    await click('webdav-sync-options-summary')
    expect(optionsFold.open).toBe(true)

    // Change check interval to 30 mins.
    find('[data-testid="webdav-sync-interval"]').click()
    await flushPromises()
    document.body.querySelector<HTMLElement>('[data-option-value="30"]')?.click()
    await vi.advanceTimersByTimeAsync(200)
    await flushPromises()
    expect(store.syncStatus.value.interval_mins).toBe(30)

    // Change max remote copies to 15.
    const maxInput = find<HTMLInputElement>('[data-testid="webdav-sync-max-remote"]')
    maxInput.value = '15'
    maxInput.dispatchEvent(new Event('input', { bubbles: true }))
    maxInput.dispatchEvent(new Event('change', { bubbles: true }))
    await vi.advanceTimersByTimeAsync(200)
    await flushPromises()
    expect(store.syncStatus.value.max_remote).toBe(15)

    // Enable encrypted auto-sync and store passphrase in OS keystore without touching localStorage.
    await click('webdav-sync-encrypt-toggle')
    expect(store.syncStatus.value.encrypted).toBe(true)
    expect(document.querySelector('[data-testid="webdav-sync-passphrase-box"]')).not.toBeNull()

    await type('webdav-sync-passphrase-input', 'sync-keystore-pass')
    await click('webdav-sync-passphrase-save')
    expect(store.syncStatus.value.passphrase_stored).toBe(true)
    expect(JSON.stringify(localStorage)).not.toContain('sync-keystore-pass')

    // Manual bidirectional sync succeeds and transitions to 已同步.
    await click('webdav-sync-now')
    await vi.waitFor(() => {
      expect(find('[data-testid="webdav-sync-phase"]').textContent).toContain('已同步')
    })
    expect((await backend.webdavSyncStatus()).last_synced_rev).toBeGreaterThan(0)

    // Clear stored passphrase cleanly.
    await click('webdav-sync-passphrase-clear')
    expect(store.syncStatus.value.passphrase_stored).toBe(false)
  })

  it('refuses unattended encrypted auto-sync when OS credential store is unavailable (R6)', async () => {
    await setup({ secretStoreAvailable: false })
    await type('webdav-url', 'https://dav.example.com/billow')
    await type('webdav-username', 'me')
    await type('webdav-password', 'pw')
    await click('webdav-test')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-summary"]')).not.toBeNull()
    })

    // While auto-sync is off, options stay collapsed/hidden.
    expect(document.querySelector('[data-testid="webdav-sync-options"]')).toBeNull()

    // Turning on auto-sync when OS keystore is unavailable automatically opens sync options with warning.
    await click('webdav-sync-toggle')
    const optionsFold = find<HTMLDetailsElement>('[data-testid="webdav-sync-options"]')
    expect(optionsFold.open).toBe(true)
    expect(find('[data-testid="webdav-sync-no-keystore"]').textContent).toContain('凭据库')
    const toggle = find<HTMLButtonElement>('[data-testid="webdav-sync-encrypt-toggle"]')
    expect(toggle.disabled).toBe(true)
  })

  it('keeps conflict/error banners visible when auto-sync is disabled and auto-expands sync options when encrypted passphrase is missing (R8)', async () => {
    const { store } = await setup({ secretStoreAvailable: true })
    store.syncStatus.value = {
      ...store.syncStatus.value,
      enabled: false,
      phase: 'error',
      last_error: '云端同步失败：超时',
    }
    await flushPromises()
    expect(find('[data-testid="webdav-sync-error"]').textContent).toContain('超时')
    expect(document.querySelector('[data-testid="webdav-sync-options"]')).toBeNull()

    // Enabling encrypted auto-sync without a stored passphrase auto-expands sync options to guide setup.
    store.syncStatus.value = {
      ...store.syncStatus.value,
      enabled: true,
      encrypted: true,
      passphrase_stored: false,
      phase: 'idle',
      last_error: null,
    }
    await flushPromises()
    const optionsFold = find<HTMLDetailsElement>('[data-testid="webdav-sync-options"]')
    expect(optionsFold.open).toBe(true)
    expect(document.querySelector('[data-testid="webdav-sync-passphrase-box"]')).not.toBeNull()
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

  it('resolves WebDAV sync conflict with keep_local option (R6)', async () => {
    const { backend, store } = await setup({ syncConflict: true })
    const resolveSpy = vi.spyOn(backend, 'resolveWebdavSyncConflict')

    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-sync-conflict-banner"]')).not.toBeNull()
    })
    await click('webdav-sync-open-conflict')
    await click('webdav-conflict-keep-local')
    await vi.waitFor(() => {
      expect(resolveSpy).toHaveBeenCalledWith('keep_local', null)
      expect(store.syncStatus.value.phase).toBe('synced')
    })
  })

  it('requires passphrase in conflict modal when remote is encrypted and encrypted auto-sync is off despite stored passphrase, and reveals override field after failed decryption (R6)', async () => {
    const { backend, store } = await setup({ syncConflict: true, secretStoreAvailable: true })
    const baseStatus = await backend.webdavSyncStatus()
    const encryptedConflict = {
      ...baseStatus.conflict!,
      remote_encrypted: true,
    }

    // Case 1: passphrase_stored=true but encrypted=false -> backend will NOT read keystore; modal must require passphrase.
    let currentMockStatus = {
      ...baseStatus,
      enabled: true,
      encrypted: false,
      passphrase_stored: true,
      phase: 'conflict' as const,
      conflict: encryptedConflict,
    }
    vi.spyOn(backend, 'webdavSyncStatus').mockImplementation(async () => ({ ...currentMockStatus }))
    store.syncStatus.value = { ...currentMockStatus }
    const resolveSpy = vi.spyOn(backend, 'resolveWebdavSyncConflict').mockImplementation(async () => {
      currentMockStatus = {
        ...currentMockStatus,
        phase: 'synced' as const,
        conflict: null,
      } as unknown as typeof currentMockStatus
      return { ...currentMockStatus }
    })
    await flushPromises()

    await click('webdav-sync-open-conflict')
    expect(document.querySelector('[data-testid="webdav-conflict-passphrase"]')).not.toBeNull()

    // Empty passphrase blocks use_remote inline without calling backend.
    await click('webdav-conflict-use-remote')
    expect(find('[data-testid="webdav-conflict-error"]').textContent).toContain('口令')
    expect(resolveSpy).not.toHaveBeenCalled()

    // Entering passphrase succeeds and passes it to resolveWebdavSyncConflict.
    await type('webdav-conflict-passphrase', 'manual-override-pass')
    await click('webdav-conflict-use-remote')
    await vi.waitFor(() => {
      expect(resolveSpy).toHaveBeenCalledWith('use_remote', 'manual-override-pass')
      expect(store.syncStatus.value.phase).toBe('synced')
    })

    // Case 2: encrypted=true & passphrase_stored=true, but remote used a rotated passphrase -> decryption failure reveals override field.
    currentMockStatus = {
      ...baseStatus,
      enabled: true,
      encrypted: true,
      passphrase_stored: true,
      phase: 'conflict' as const,
      conflict: encryptedConflict,
    }
    let attempt = 0
    resolveSpy.mockReset()
    resolveSpy.mockImplementation(async () => {
      attempt += 1
      if (attempt === 1) throw new Error('口令不正确，无法解密云端备份')
      currentMockStatus = {
        ...currentMockStatus,
        phase: 'synced' as const,
        conflict: null,
      } as unknown as typeof currentMockStatus
      return { ...currentMockStatus }
    })
    store.syncStatus.value = { ...currentMockStatus }
    await flushPromises()

    await click('webdav-sync-open-conflict')
    // Initially hidden because encrypted && passphrase_stored are both true.
    expect(document.querySelector('[data-testid="webdav-conflict-passphrase"]')).toBeNull()

    // First attempt fails decryption -> modal stays open, displays error, and reveals passphrase override input.
    await click('webdav-conflict-use-remote')
    await vi.waitFor(() => {
      expect(find('[data-testid="webdav-conflict-error"]').textContent).toContain('口令不正确')
      expect(document.querySelector('[data-testid="webdav-conflict-passphrase"]')).not.toBeNull()
    })

    // Retry with rotated passphrase succeeds.
    await type('webdav-conflict-passphrase', 'rotated-remote-pass')
    await click('webdav-conflict-use-remote')
    await vi.waitFor(() => {
      expect(resolveSpy).toHaveBeenLastCalledWith('use_remote', 'rotated-remote-pass')
      expect(store.syncStatus.value.phase).toBe('synced')
    })
  })

  it('uses valid semantic danger tokens (--poor-soft/--poor-ink) instead of undefined --bad-* tokens for sync error tags (T5)', async () => {
    const source = readFileSync(join(__dirname, 'BackupSection.vue'), 'utf8')
    expect(source).not.toContain('--bad-soft')
    expect(source).not.toContain('--bad-ink')
    expect(source).toMatch(/\.tag\.bad\s*\{[^}]*background:\s*var\(--poor-soft\);[^}]*color:\s*var\(--poor-ink\);/s)

    const { store } = await setup({ secretStoreAvailable: true })
    store.syncStatus.value = {
      ...store.syncStatus.value,
      enabled: true,
      phase: 'error',
      last_error: '同步失败',
    }
    await flushPromises()
    const phaseTag = find('[data-testid="webdav-sync-phase"]')
    expect(phaseTag.classList.contains('bad')).toBe(true)
    expect(document.querySelector('[data-testid="webdav-sync-options"] .sgroup-fold-icon')).not.toBeNull()
  })

  it('previews category diff and restores only selected categories with same-name profile policy (R7)', async () => {
    const { backend } = await setup()
    const restoreSpy = vi.spyOn(backend, 'restoreBackup')

    await chooseFile(backupText({ names: ['星河云', '新导入配置'] }))
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="backup-restore-diff"]')).not.toBeNull()
    })
    expect(find('[data-testid="backup-snapshot-note"]').textContent).toContain('保护快照')

    // Switch to selective restore mode.
    await click('backup-restore-mode-selective')

    // Uncheck every checked category to verify empty-selection guard.
    for (const checkbox of document.querySelectorAll<HTMLInputElement>('[data-testid^="restore-category-"]')) {
      if (checkbox.checked) {
        checkbox.click()
        await flushPromises()
      }
    }
    expect(find('[data-testid="backup-restore-category-error"]').textContent).toContain('至少选择')
    expect((find('[data-testid="backup-confirm-restore"]') as HTMLButtonElement).disabled).toBe(true)

    // Select only profiles and pick keep_copy policy.
    find<HTMLInputElement>('[data-testid="restore-category-profiles"]').click()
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

  it('displays structured category diff in WebDAV conflict modal and resolves via merge_by_category (R7)', async () => {
    const { backend, store } = await setup({ syncConflict: true })
    const resolveSpy = vi.spyOn(backend, 'resolveWebdavSyncConflict')

    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="webdav-sync-conflict-banner"]')).not.toBeNull()
    })

    // Seed structured diff summary on the conflict payload.
    const existing = store.syncStatus.value.conflict!
    store.syncStatus.value = {
      ...store.syncStatus.value,
      conflict: {
        ...existing,
        diff: {
          has_changes: true,
          categories: [
            {
              category: 'profiles',
              changed: true,
              local_count: 2,
              remote_count: 3,
              added: ['云端新增'],
              modified: ['星河云'],
              removed: [],
              name_conflicts: ['星河云'],
            },
            {
              category: 'override_library',
              changed: true,
              local_count: 1,
              remote_count: 2,
              added: ['远程覆写'],
              modified: [],
              removed: [],
              name_conflicts: [],
            },
            {
              category: 'visual_rules',
              changed: false,
              local_count: 0,
              remote_count: 0,
              added: [],
              modified: [],
              removed: [],
              name_conflicts: [],
            },
            {
              category: 'custom_nodes',
              changed: false,
              local_count: 0,
              remote_count: 0,
              added: [],
              modified: [],
              removed: [],
              name_conflicts: [],
            },
            {
              category: 'app_settings',
              changed: false,
              local_count: 1,
              remote_count: 1,
              added: [],
              modified: [],
              removed: [],
              name_conflicts: [],
            },
          ],
        },
      },
    }
    await flushPromises()

    await click('webdav-sync-open-conflict')
    expect(find('[data-testid="webdav-conflict-diff"]').textContent).toContain('同名冲突：星河云')

    // Expand per-category merge mode, pick remote for profiles & override_library, keep_copy policy, and submit.
    await click('webdav-conflict-toggle-merge')
    await click('conflict-cat-profiles-remote')
    await click('conflict-cat-override_library-remote')
    await click('conflict-policy-keep-copy')
    await click('webdav-conflict-merge')

    await vi.waitFor(() => {
      expect(resolveSpy).toHaveBeenCalledWith(
        {
          merge_by_category: {
            categories: expect.objectContaining({
              profiles: 'remote',
              override_library: 'remote',
              visual_rules: 'local',
            }),
            profile_conflict: 'keep_copy',
          },
        },
        null,
      )
      expect(store.syncStatus.value.phase).toBe('synced')
    })
  })

  it('renders pendingDiffError in the restore confirmation modal when diff preview fails', async () => {
    const { backend } = await setup()
    vi.spyOn(backend, 'diffBackupText').mockRejectedValueOnce(new Error('差异预览读取失败'))

    await chooseFile(backupText({ names: ['损坏差异'] }))

    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="backup-restore-diff-error"]')).not.toBeNull()
    })
    expect(find('[data-testid="backup-restore-diff-error"]').textContent).toContain('差异预览读取失败')
  })
})
