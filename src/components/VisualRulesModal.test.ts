import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { applyLocale } from '../lib/i18n'
import { createStore, STORE } from '../lib/store'
import type { VisualRule } from '../lib/types'
import VisualRulesModal from './VisualRulesModal.vue'

const cleanups: (() => void)[] = []

afterEach(() => {
  cleanups.splice(0).forEach((stop) => stop())
  document.body.innerHTML = ''
  localStorage.clear()
  applyLocale('zh-CN')
  vi.restoreAllMocks()
})

function find<T extends HTMLElement = HTMLElement>(selector: string): T {
  const el = document.querySelector<T>(selector)
  if (!el) throw new Error(`missing ${selector}`)
  return el
}

async function click(selector: string) {
  find(selector).click()
  await flushPromises()
}

async function setInput(selector: string, value: string) {
  const input = find<HTMLInputElement | HTMLTextAreaElement>(selector)
  input.value = value
  input.dispatchEvent(new Event('input', { bubbles: true }))
  input.dispatchEvent(new Event('change', { bubbles: true }))
  await flushPromises()
}

async function mountModal(options?: {
  rules?: VisualRule[]
  compact?: boolean
  profileId?: string | null
  connected?: boolean
  locale?: 'zh-CN' | 'en'
}) {
  const backend = createDemoBackend({ latin: options?.locale === 'en' })
  const store = createStore(backend)
  await store.start()
  if (options?.connected) {
    await store.connect()
  }
  if (options?.rules?.length) {
    await store.saveVisualRules(options.rules)
  }
  if (options?.locale) {
    applyLocale(options.locale)
  }
  const wrapper = mount(VisualRulesModal, {
    attachTo: document.body,
    props: {
      open: true,
      profileId: options?.profileId ?? 'p1',
      compact: options?.compact ?? false,
    },
    global: { provide: { [STORE]: store } },
  })
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })
  await flushPromises()
  return { backend, store, wrapper }
}

describe('VisualRulesModal redesign (R4)', () => {
  it('renders grouped Chinese rule types, applies smart URL/IP/ASN suggestions, and keeps advanced options folded by default', async () => {
    const { store } = await mountModal()

    // Modal starts clean with all collapsible panels closed
    expect(document.querySelector('[data-testid="visual-rule-form"]')).toBeNull()
    expect(document.querySelector('[data-testid="visual-rules-batch-panel"]')).toBeNull()
    expect(document.querySelector('[data-testid="visual-rules-presets-panel"]')).toBeNull()
    expect(document.querySelector('[data-testid="visual-rules-preview-panel"]')).toBeNull()

    // Open add form -> advanced options folded by default
    await click('[data-testid="visual-rules-add-toggle"]')
    expect(document.querySelector('[data-testid="visual-rule-form"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="visual-rule-advanced-panel"]')).toBeNull()

    // Open grouped Chinese rule type picker -> 4 scenario groups covering all 16 types
    await click('[data-testid="visual-rule-type"]')
    const groups = Array.from(document.querySelectorAll('.vr-type-group-head')).map((el) => el.textContent?.trim())
    expect(groups).toEqual(['域名匹配', 'IP 与地区', '应用与端口', '外部规则集'])
    expect(document.querySelectorAll('[data-testid="visual-rule-type-popover"] [role="option"]')).toHaveLength(16)

    // Filter inside picker by Chinese name
    await setInput('[data-testid="visual-rule-type-search"]', '进程')
    const filteredOpts = Array.from(
      document.querySelectorAll<HTMLElement>('[data-testid="visual-rule-type-popover"] [role="option"]'),
    ).map((el) => el.dataset.optionValue)
    expect(filteredOpts).toEqual(['PROCESS-NAME', 'PROCESS-PATH'])

    // Clear search and pick DOMAIN-SUFFIX
    await setInput('[data-testid="visual-rule-type-search"]', '')
    await click('[role="option"][data-option-value="DOMAIN-SUFFIX"]')

    // Smart URL suggestion: paste URL -> 1-click apply extracts hostname
    await setInput('[data-testid="visual-rule-value"]', 'https://api.openai.com/v1/responses')
    expect(find('[data-testid="visual-rule-smart-hint"]').textContent).toContain('api.openai.com')
    await click('[data-testid="visual-rule-smart-apply"]')
    expect(find<HTMLInputElement>('[data-testid="visual-rule-value"]').value).toBe('api.openai.com')

    // Add rule and verify semantic row (config type + monospace value + semantic tone)
    await click('[data-testid="visual-rule-add"]')
    const firstRow = find('[data-testid="visual-rule-row-0"]')
    expect(firstRow.textContent).toContain('DOMAIN-SUFFIX')
    expect(firstRow.textContent).toContain('api.openai.com')
    expect(firstRow.querySelector('.vr-policy-badge.tone-direct')).not.toBeNull()

    // Smart IP suggestion: entering bare IP switches type to IP-CIDR and adds /32
    await click('[data-testid="visual-rules-add-toggle"]')
    await setInput('[data-testid="visual-rule-value"]', '192.168.10.2')
    expect(find('[data-testid="visual-rule-smart-hint"]').textContent).toContain('192.168.10.2/32')
    await click('[data-testid="visual-rule-smart-apply"]')
    expect(find('[data-testid="visual-rule-type"]').textContent).toContain('IP-CIDR匹配 IPv4 地址或网段')
    expect(find<HTMLInputElement>('[data-testid="visual-rule-value"]').value).toBe('192.168.10.2/32')
    await click('[data-testid="visual-rule-add"]')

    await click('[data-testid="visual-rules-save"]')
    await vi.waitFor(() => {
      expect(store.visualRules.value.rules.some((r) => r.value === 'api.openai.com')).toBe(true)
      expect(store.visualRules.value.rules.some((r) => r.rule_type === 'IP-CIDR' && r.value === '192.168.10.2/32')).toBe(true)
    })
  })

  it('enforces mutually exclusive panels and parses batch paste import with duplicate and invalid feedback', async () => {
    const existing: VisualRule[] = [
      {
        id: 'vr1',
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'existing.example',
        policy: 'DIRECT',
        no_resolve: false,
        note: '',
        position: 'prepend',
      },
    ]
    await mountModal({ rules: existing })

    await click('[data-testid="visual-rules-add-toggle"]')
    expect(document.querySelector('[data-testid="visual-rule-form"]')).not.toBeNull()

    // Opening batch closes form
    await click('[data-testid="visual-rules-batch-toggle"]')
    expect(document.querySelector('[data-testid="visual-rule-form"]')).toBeNull()
    expect(document.querySelector('[data-testid="visual-rules-batch-panel"]')).not.toBeNull()

    await setInput(
      '[data-testid="visual-rules-batch-input"]',
      [
        '# batch list',
        'https://github.com/billow',
        '10.0.0.0/8',
        'DOMAIN-KEYWORD,ads,REJECT',
        'existing.example',
        'bad line with spaces',
      ].join('\n'),
    )

    const summary = find('[data-testid="visual-rules-batch-summary"]').textContent ?? ''
    expect(summary).toContain('可导入 3 条')
    expect(summary).toContain('跳过重复 1 条')
    expect(summary).toContain('无效 1 行')
    expect(find('[data-testid="visual-rules-batch-issues"]').textContent).toContain('bad line with spaces')

    await click('[data-testid="visual-rules-batch-submit"]')
    expect(document.querySelector('[data-testid="visual-rules-batch-panel"]')).toBeNull()
    expect(document.querySelectorAll('[data-testid^="visual-rule-row-"]')).toHaveLength(4)

    // Opening presets closes any other panel; opening preview closes presets
    await click('[data-testid="visual-rules-presets-toggle"]')
    expect(document.querySelector('[data-testid="visual-rules-presets-panel"]')).not.toBeNull()
    await click('[data-testid="visual-rules-preview-toggle"]')
    expect(document.querySelector('[data-testid="visual-rules-presets-panel"]')).toBeNull()
    expect(document.querySelector('[data-testid="visual-rules-preview-panel"]')).not.toBeNull()
  })

  it('supports keyword, scope, status, and policy filters plus multi-select bulk actions', async () => {
    const seed: VisualRule[] = [
      {
        id: 'vr1',
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'openai.com',
        policy: '节点选择',
        no_resolve: false,
        note: 'AI service',
        position: 'prepend',
      },
      {
        id: 'vr2',
        enabled: false,
        scope: { kind: 'profile', profile_id: 'p1' },
        rule_type: 'IP-CIDR',
        value: '192.168.0.0/16',
        policy: 'DIRECT',
        no_resolve: true,
        note: 'LAN',
        position: 'prepend',
      },
      {
        id: 'vr3',
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-KEYWORD',
        value: 'adservice',
        policy: 'REJECT',
        no_resolve: false,
        note: 'Ad block',
        position: 'before_match',
      },
    ]
    await mountModal({ rules: seed })

    // Keyword search matches note & Chinese type label
    await setInput('[data-testid="visual-rules-search"]', 'AI service')
    expect(document.querySelectorAll('[data-testid^="visual-rule-row-"]')).toHaveLength(1)
    expect(find('[data-testid="visual-rule-row-0"]').textContent).toContain('openai.com')

    await setInput('[data-testid="visual-rules-search"]', 'IPv4 网段')
    expect(document.querySelectorAll('[data-testid^="visual-rule-row-"]')).toHaveLength(1)
    expect(find('[data-testid="visual-rule-row-1"]').textContent).toContain('192.168.0.0/16')

    // Reset filters
    await click('[data-testid="visual-rules-reset-filters"]')
    expect(document.querySelectorAll('[data-testid^="visual-rule-row-"]')).toHaveLength(3)

    // Filter by status (disabled)
    await click('[data-testid="visual-rules-status-filter"]')
    await click('[role="option"][data-option-value="disabled"]')
    expect(document.querySelectorAll('[data-testid^="visual-rule-row-"]')).toHaveLength(1)
    await click('[data-testid="visual-rules-reset-filters"]')

    // Filter by policy (REJECT)
    await click('[data-testid="visual-rules-policy-filter"]')
    await click('[role="option"][data-option-value="REJECT"]')
    expect(document.querySelectorAll('[data-testid^="visual-rule-row-"]')).toHaveLength(1)
    await click('[data-testid="visual-rules-reset-filters"]')

    // Multi-select bulk actions: select all -> disable -> enable -> change policy -> delete one
    await click('[data-testid="visual-rules-select-mode"]')
    expect(find('[data-testid="visual-rules-bulk-bar"]')).toBeTruthy()
    await click('[data-testid="visual-rules-select-all"]')
    expect(find('[data-testid="visual-rules-bulk-bar"]').textContent).toContain('已选 3 条')

    await click('[data-testid="visual-rules-bulk-disable"]')
    expect(document.querySelectorAll('.vr-row.disabled')).toHaveLength(3)

    await click('[data-testid="visual-rules-bulk-enable"]')
    expect(document.querySelectorAll('.vr-row.disabled')).toHaveLength(0)

    await click('[data-testid="visual-rules-bulk-policy"]')
    await click('[role="option"][data-option-value="DIRECT"]')
    await click('[data-testid="visual-rules-bulk-policy-apply"]')
    const badges = Array.from(document.querySelectorAll('.vr-policy-badge')).map((el) => el.textContent?.trim())
    expect(badges).toEqual(['DIRECT', 'DIRECT', 'DIRECT'])

    // Uncheck all, then select only row 0 and bulk delete
    await click('[data-testid="visual-rules-select-all"]')
    await click('[data-testid="visual-rule-select-0"]')
    await click('[data-testid="visual-rules-bulk-delete"]')
    expect(document.querySelectorAll('[data-testid^="visual-rule-row-"]')).toHaveLength(2)
  })

  it('provides inline missing-policy quick-fix and renders grouped prepend / before_match preview', async () => {
    const seed: VisualRule[] = [
      {
        id: 'vr-bad',
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'broken.example',
        policy: 'DeletedGroup',
        no_resolve: false,
        note: '',
        position: 'prepend',
      },
      {
        id: 'vr-bm',
        enabled: true,
        scope: { kind: 'profile', profile_id: 'p1' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'fallback.example',
        policy: 'DIRECT',
        no_resolve: false,
        note: '',
        position: 'before_match',
      },
    ]
    await mountModal({ rules: seed })

    // Warning banner + row inline quick-fix selector appear
    expect(find('[data-testid="visual-rules-missing-warning"]')).toBeTruthy()
    expect(find('[data-testid="visual-rule-warning-0"]')).toBeTruthy()

    // Quick-fix policy in place to DIRECT -> warning clears immediately
    await click('[data-testid="visual-rule-quickfix-0"]')
    await click('[role="option"][data-option-value="DIRECT"]')
    expect(document.querySelector('[data-testid="visual-rule-warning-0"]')).toBeNull()
    expect(document.querySelector('[data-testid="visual-rules-missing-warning"]')).toBeNull()

    // Open preview -> both prepend and before_match sections render separately
    await click('[data-testid="visual-rules-preview-toggle"]')
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="visual-rules-preview-prepend"]')).not.toBeNull()
      expect(document.querySelector('[data-testid="visual-rules-preview-before-match"]')).not.toBeNull()
    })
    expect(find('[data-testid="visual-rules-preview-prepend"]').textContent).toContain(
      'DOMAIN-SUFFIX,broken.example,DIRECT',
    )
    expect(find('[data-testid="visual-rules-preview-before-match"]').textContent).toContain(
      'DOMAIN-SUFFIX,fallback.example,DIRECT',
    )
  })

  it('works cleanly in compact mobile sheet mode and renders English without stray CJK', async () => {
    const seed: VisualRule[] = [
      {
        id: 'vr-compact',
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'example.com',
        policy: 'DIRECT',
        no_resolve: false,
        note: '',
        position: 'prepend',
      },
    ]
    await mountModal({ rules: seed, compact: true, locale: 'en' })

    const modalEl = find('[data-testid="visual-rules-modal"]')
    expect(modalEl.textContent).not.toMatch(/[\u3400-\u9fff]/)
    expect(find('[data-testid="visual-rules-scope-filter"]').classList.contains('scrollable')).toBe(true)

    await click('[data-testid="visual-rules-add-toggle"]')
    await click('[data-testid="visual-rule-advanced-toggle"]')
    expect(find('[data-testid="visual-rule-scope"]').classList.contains('scrollable')).toBe(true)
    const positionSeg = find('[data-testid="visual-rule-position"]')
    expect(positionSeg.classList.contains('scrollable')).toBe(true)
    const positionLabels = Array.from(positionSeg.querySelectorAll('.segment')).map((el) => el.textContent?.trim())
    expect(positionLabels).toEqual(['Prepend', 'Before MATCH'])

    await click('[data-testid="visual-rule-type"]')
    // Compact mode renders grouped rule type options inside a sheet modal
    expect(document.querySelectorAll('[role="option"]').length).toBeGreaterThanOrEqual(16)
    expect(document.body.textContent).not.toMatch(/[\u3400-\u9fff]/)
    await click('[role="option"][data-option-value="DOMAIN-SUFFIX"]')

    await click('[data-testid="visual-rules-batch-toggle"]')
    expect(find('[data-testid="visual-rules-batch-scope"]').classList.contains('scrollable')).toBe(true)
    expect(find('[data-testid="visual-rules-batch-position"]').classList.contains('scrollable')).toBe(true)
  })

  it('preserves explicit no-resolve semantics when auto-filling pasted IP-CIDR standard rules and keeps manual IP-CIDR default-on', async () => {
    const { store } = await mountModal()

    // 1. Pasting IP-CIDR standard rule without no-resolve keeps no_resolve === false
    await click('[data-testid="visual-rules-add-toggle"]')
    await setInput('[data-testid="visual-rule-value"]', 'IP-CIDR,1.2.3.4/32,DIRECT')
    await click('[data-testid="visual-rule-smart-apply"]')
    await click('[data-testid="visual-rule-advanced-toggle"]')
    const desktopPosSeg = find('[data-testid="visual-rule-position"]')
    expect(desktopPosSeg.classList.contains('scrollable')).toBe(true)
    expect(Array.from(desktopPosSeg.querySelectorAll('.segment')).map((el) => el.textContent?.trim())).toEqual([
      '前置（订阅规则之前）',
      '兜底前（MATCH / FINAL 之前）',
    ])
    expect(find('[data-testid="visual-rule-no-resolve"]').getAttribute('aria-checked')).toBe('false')
    await click('[data-testid="visual-rule-add"]')

    // 2. Pasting IP-CIDR6 standard rule WITH no-resolve sets no_resolve === true
    await click('[data-testid="visual-rules-add-toggle"]')
    await setInput('[data-testid="visual-rule-value"]', 'IP-CIDR6,2001:db8::/32,DIRECT,no-resolve')
    await click('[data-testid="visual-rule-smart-apply"]')
    await click('[data-testid="visual-rule-advanced-toggle"]')
    expect(find('[data-testid="visual-rule-no-resolve"]').getAttribute('aria-checked')).toBe('true')
    await click('[data-testid="visual-rule-add"]')

    // 3. Manually picking IP-CIDR from the type picker in new-rule mode still defaults no_resolve to true
    await click('[data-testid="visual-rules-add-toggle"]')
    await click('[data-testid="visual-rule-type"]')
    await click('[role="option"][data-option-value="IP-CIDR"]')
    await setInput('[data-testid="visual-rule-value"]', '10.20.0.0/16')
    await click('[data-testid="visual-rule-advanced-toggle"]')
    expect(find('[data-testid="visual-rule-no-resolve"]').getAttribute('aria-checked')).toBe('true')
    await click('[data-testid="visual-rule-add"]')

    await click('[data-testid="visual-rules-save"]')
    await vi.waitFor(() => {
      const r1 = store.visualRules.value.rules.find((r) => r.value === '1.2.3.4/32')
      const r2 = store.visualRules.value.rules.find((r) => r.value === '2001:db8::/32')
      const r3 = store.visualRules.value.rules.find((r) => r.value === '10.20.0.0/16')
      expect(r1?.rule_type).toBe('IP-CIDR')
      expect(r1?.no_resolve).toBe(false)
      expect(r2?.rule_type).toBe('IP-CIDR6')
      expect(r2?.no_resolve).toBe(true)
      expect(r3?.rule_type).toBe('IP-CIDR')
      expect(r3?.no_resolve).toBe(true)
    })
  })

  it('auto-expands advanced options when editing before_match rules, protects unsaved edits on close, and skips duplicate conflicts on bulk enable', async () => {
    const seed: VisualRule[] = [
      {
        id: 'vr-enabled',
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'dup.example',
        policy: 'DIRECT',
        no_resolve: false,
        note: '',
        position: 'prepend',
      },
      {
        id: 'vr-disabled-dup',
        enabled: false,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'dup.example',
        policy: 'REJECT',
        no_resolve: false,
        note: '',
        position: 'before_match',
      },
    ]
    const { wrapper } = await mountModal({ rules: seed })

    // Editing a before_match rule auto-expands advanced options
    await click('[data-testid="visual-rule-edit-1"]')
    expect(document.querySelector('[data-testid="visual-rule-advanced-panel"]')).not.toBeNull()
    await click('[data-testid="visual-rule-cancel-edit"]')

    // Bulk enable skips same-scope duplicate conflict and surfaces inline error
    await click('[data-testid="visual-rules-select-mode"]')
    await click('[data-testid="visual-rule-select-1"]')
    await click('[data-testid="visual-rules-bulk-enable"]')
    expect(find('[data-testid="visual-rule-error"]').textContent).toContain('重复规则')
    expect(document.querySelector('[data-testid="visual-rule-row-1"]')?.classList.contains('disabled')).toBe(true)

    // Make an unsaved edit and attempt to close -> discard confirmation modal intercepts
    await click('[data-testid="visual-rules-presets-toggle"]')
    await click('[data-testid="visual-rule-preset-cn-ip-direct"]')
    find<HTMLButtonElement>('.modal-head .icon-btn').click()
    await flushPromises()
    expect(document.querySelector('[data-testid="discard-visual-rules"]')).not.toBeNull()
    await click('[data-testid="discard-visual-rules"]')
    expect(wrapper.emitted('close')).toBeTruthy()
  })
})
