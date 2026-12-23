import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h, provide } from 'vue'
import { createDemoBackend } from '../lib/demo'
import { createStore, STORE } from '../lib/store'
import type { DnsQueryResult, DnsQueryType } from '../lib/types'
import DnsQueryDialog from './DnsQueryDialog.vue'

afterEach(() => {
  vi.useRealTimers()
  document.body.innerHTML = ''
})

function body() {
  return document.body
}

function find(selector: string) {
  return body().querySelector<HTMLElement>(selector)
}

async function typeName(value: string) {
  const input = find('[data-testid="dns-query-name"]') as HTMLInputElement
  input.value = value
  input.dispatchEvent(new Event('input', { bubbles: true }))
  await flushPromises()
}

async function submit() {
  find('[data-testid="dns-query-form"]')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
  await flushPromises()
}

/** A demo backend whose kernel is running, so `dnsQuery` answers. */
async function runningDemo() {
  const backend = createDemoBackend()
  await backend.connect()
  return backend
}

function mountDialog(props: { running: boolean; query: (name: string, qtype: DnsQueryType) => Promise<DnsQueryResult> }) {
  return mount(DnsQueryDialog, { attachTo: body(), props })
}

describe('DnsQueryDialog', () => {
  it('shows each answer with its TTL and the elapsed time', async () => {
    vi.useFakeTimers()
    const backendPromise = runningDemo()
    await vi.runAllTimersAsync()
    const backend = await backendPromise
    const query = vi.fn(backend.dnsQuery)
    mountDialog({ running: true, query })
    await flushPromises()

    await typeName('example.com')
    await submit()
    await vi.advanceTimersByTimeAsync(200)
    await flushPromises()

    expect(query).toHaveBeenCalledWith('example.com', 'A')
    const answers = body().querySelectorAll('[data-testid="dns-query-answer"]')
    expect(answers.length).toBeGreaterThanOrEqual(1)
    expect(answers[0]!.textContent).toMatch(/A\s*\d+\.\d+\.\d+\.\d+\s*\d+ 秒/)
    expect(find('[data-testid="dns-query-meta"]')!.textContent).toMatch(/耗时 \d+ ms/)
    expect(find('[data-testid="dns-query-error"]')).toBeNull()
  })

  it('rejects an invalid or empty name without calling the backend', async () => {
    const query = vi.fn(async () => ({ name: '', qtype: 'A', status: 0, answers: [], elapsed_ms: 0, error: null }))
    mountDialog({ running: true, query })
    await flushPromises()

    await submit()
    expect(find('[data-testid="dns-query-input-error"]')!.textContent).toContain('请输入域名')

    await typeName('not a domain')
    await submit()
    expect(find('[data-testid="dns-query-input-error"]')!.textContent).toContain('格式无效')
    expect(query).not.toHaveBeenCalled()

    // Editing the name clears the hint until the next attempt.
    await typeName('example.com')
    expect(find('[data-testid="dns-query-input-error"]')).toBeNull()
  })

  it('opens while the kernel is down but disables the query and says why', async () => {
    const query = vi.fn()
    mountDialog({ running: false, query })
    await flushPromises()

    const button = find('[data-testid="dns-query-submit"]') as HTMLButtonElement
    expect(button.disabled).toBe(true)
    expect(find('[data-testid="dns-query-blocked"]')!.textContent).toContain('内核没有运行')
    await typeName('example.com')
    await submit()
    expect(query).not.toHaveBeenCalled()
  })

  it('shows the kernel reason and status code when no record comes back', async () => {
    const query = vi.fn(async () => ({
      name: 'missing.example',
      qtype: 'A',
      status: 3,
      answers: [],
      elapsed_ms: 12,
      error: '没有找到记录（NXDOMAIN）',
    }))
    mountDialog({ running: true, query })
    await flushPromises()
    await typeName('missing.example')
    await submit()

    expect(find('[data-testid="dns-query-error"]')!.textContent).toContain('没有找到记录（NXDOMAIN）')
    expect(find('[data-testid="dns-query-meta"]')!.textContent).toContain('状态码 3 (NXDOMAIN)')
    expect(body().querySelectorAll('[data-testid="dns-query-answer"]')).toHaveLength(0)
  })

  it('shows human-readable RCODE labels and an explicit NOERROR empty state when no records return', async () => {
    const query = vi.fn(async (name: string, qtype: DnsQueryType) => {
      if (name === 'broken.example') {
        return { name, qtype, status: 2, answers: [], elapsed_ms: 19, error: null }
      }
      return { name, qtype, status: 0, answers: [], elapsed_ms: 7, error: null }
    })
    mountDialog({ running: true, query })
    await flushPromises()

    await typeName('ipv4only.example')
    await submit()
    expect(find('[data-testid="dns-query-empty"]')!.textContent).toContain('NOERROR')
    expect(find('[data-testid="dns-query-empty"]')!.textContent).toContain('A')

    await typeName('broken.example')
    await submit()
    expect(find('[data-testid="dns-query-meta"]')!.textContent).toContain('SERVFAIL')
    expect(find('[data-testid="dns-query-empty"]')!.textContent).toContain('SERVFAIL')
  })

  it('prefills domain from store.openDnsQuery and supports collapsible history in compact layout', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    const query = vi.fn(async (name: string, qtype: DnsQueryType) => ({
      name,
      qtype,
      status: 0,
      answers: [{ type: 'A', value: '93.184.216.34', ttl: 60 }],
      elapsed_ms: 6,
      error: null,
    }))
    store.openDnsQuery('https://api.example.com/v1')
    const Harness = defineComponent({
      setup() {
        provide(STORE, store)
        return () => h(DnsQueryDialog, { running: true, query, compact: true, onClose: () => undefined })
      },
    })
    const wrapper = mount(Harness, { attachTo: body() })
    await flushPromises()

    const input = find('[data-testid="dns-query-name"]') as HTMLInputElement
    expect(input.value).toBe('api.example.com')
    expect(find('.dns-query-row')!.classList.contains('compact')).toBe(true)

    await submit()
    // Compact mode keeps history collapsed by default to preserve result space; toggle expands it.
    expect(find('[data-testid="dns-history-toggle"]')!.getAttribute('aria-expanded')).toBe('false')
    expect(find('[data-testid="dns-history-list"]')).toBeNull()

    find('[data-testid="dns-history-toggle"]')!.click()
    await flushPromises()
    expect(find('[data-testid="dns-history-toggle"]')!.getAttribute('aria-expanded')).toBe('true')
    expect(body().querySelectorAll('[data-testid="dns-history-item"]')).toHaveLength(1)

    wrapper.unmount()
    store.stop()
  })

  it('keeps the record-type SelectField popover interactive inside the modal focus trap', async () => {
    const query = vi.fn(async (name: string, qtype: DnsQueryType) => ({
      name,
      qtype,
      status: 0,
      answers: [{ type: qtype, value: '2606:2800:220:1::', ttl: 60 }],
      elapsed_ms: 8,
      error: null,
    }))
    mountDialog({ running: true, query })
    await flushPromises()

    find('[data-testid="dns-query-type"]')!.click()
    await flushPromises()
    const popover = find('[data-testid="select-popover"]')
    expect(popover).not.toBeNull()
    expect(popover!.hasAttribute('data-focus-portal')).toBe(true)
    expect(popover!.contains(document.activeElement)).toBe(true)

    find('[data-option-value="AAAA"]')!.click()
    await flushPromises()
    expect(find('[data-testid="select-popover"]')).toBeNull()

    await typeName('example.com')
    await submit()
    expect(query).toHaveBeenCalledWith('example.com', 'AAAA')
  })

  it('copies formatted DNS results to the clipboard', async () => {
    const writeText = vi.fn(async (_text: string) => undefined)
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })
    const query = vi.fn(async (name: string, qtype: DnsQueryType) => ({
      name,
      qtype,
      status: 0,
      answers: [
        { type: 'A', value: '93.184.216.34', ttl: 300 },
        { type: 'A', value: '93.184.216.35', ttl: 120 },
      ],
      elapsed_ms: 14,
      error: null,
    }))
    mountDialog({ running: true, query })
    await flushPromises()

    await typeName('example.com')
    await submit()
    find('[data-testid="dns-query-copy"]')!.click()
    await flushPromises()

    expect(writeText).toHaveBeenCalledTimes(1)
    const copied = writeText.mock.calls[0]![0] as string
    expect(copied).toContain('example.com (A)')
    expect(copied).toContain('93.184.216.34')
    expect(copied).toContain('TTL 300s')
  })

  it('maintains a deduplicated 20-item session history in store without persisting to localStorage', async () => {
    localStorage.clear()
    const setItemSpy = vi.spyOn(Storage.prototype, 'setItem')
    const backend = createDemoBackend()
    const store = createStore(backend)
    const query = vi.fn(async (name: string, qtype: DnsQueryType) => ({
      name,
      qtype,
      status: 0,
      answers: [{ type: qtype, value: '1.1.1.1', ttl: 60 }],
      elapsed_ms: 5,
      error: null,
    }))
    const mountWithStore = () => {
      const Harness = defineComponent({
        setup() {
          provide(STORE, store)
          return () => h(DnsQueryDialog, { running: true, query, onClose: () => undefined })
        },
      })
      return mount(Harness, { attachTo: body() })
    }

    const wrapper = mountWithStore()
    await flushPromises()

    for (let i = 1; i <= 22; i += 1) {
      await typeName(`host${i}.example.com`)
      await submit()
    }
    // Re-querying an existing item deduplicates and moves it to the top.
    await typeName('host5.example.com')
    await submit()

    const items = [...body().querySelectorAll('[data-testid="dns-history-item"]')]
    expect(items).toHaveLength(20)
    expect(items[0]!.textContent).toContain('host5.example.com')
    // The two oldest (host1 and host2) were evicted.
    expect(items.some((el) => el.textContent?.includes('host1.example.com'))).toBe(false)
    expect(items.some((el) => el.textContent?.includes('host2.example.com'))).toBe(false)
    expect(setItemSpy).not.toHaveBeenCalled()

    // Remounting keeps session history via store, and clicking a history chip re-runs it.
    wrapper.unmount()
    const wrapper2 = mountWithStore()
    await flushPromises()
    const itemsAfterRemount = [...body().querySelectorAll('[data-testid="dns-history-item"]')]
    expect(itemsAfterRemount).toHaveLength(20)
    query.mockClear()
    ;(itemsAfterRemount[1] as HTMLButtonElement).click()
    await flushPromises()
    expect(query).toHaveBeenCalledWith('host22.example.com', 'A')

    find('[data-testid="dns-history-clear"]')!.click()
    await flushPromises()
    expect(body().querySelector('[data-testid="dns-history"]')).toBeNull()

    wrapper2.unmount()
    store.stop()
    setItemSpy.mockRestore()
  })

  it('jumps directly to the Rules page rule matcher and closes the dialog', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    const onClose = vi.fn()
    const query = vi.fn(async (name: string, qtype: DnsQueryType) => ({
      name,
      qtype,
      status: 0,
      answers: [{ type: 'A', value: '93.184.216.34', ttl: 60 }],
      elapsed_ms: 9,
      error: null,
    }))
    const Harness = defineComponent({
      setup() {
        provide(STORE, store)
        return () => h(DnsQueryDialog, { running: true, query, onClose })
      },
    })
    const wrapper = mount(Harness, { attachTo: body() })
    await flushPromises()

    await typeName('api.github.com')
    await submit()
    find('[data-testid="dns-query-test-rule"]')!.click()
    await flushPromises()

    expect(store.page.value).toBe('rules')
    expect(store.diagnosticTarget.value).toEqual({
      kind: 'rule-match',
      target: 'api.github.com',
      dstPort: null,
      process: null,
    })
    expect(onClose).toHaveBeenCalledTimes(1)

    wrapper.unmount()
    store.stop()
  })

  it('resets result, failure, inputError and name when open turns false while preserving history', async () => {
    let shouldFail = false
    const query = vi.fn(async (name: string, qtype: DnsQueryType) => {
      if (shouldFail) throw new Error('upstream DNS failed')
      return {
        name,
        qtype,
        status: 0,
        answers: [{ type: 'A', value: '93.184.216.34', ttl: 60 }],
        elapsed_ms: 8,
        error: null,
      }
    })
    const wrapper = mount(DnsQueryDialog, {
      attachTo: body(),
      props: { open: true, running: true, query },
    })
    await flushPromises()

    await typeName('example.com')
    await submit()
    expect(find('[data-testid="dns-query-result"]')).not.toBeNull()
    expect(body().querySelectorAll('[data-testid="dns-history-item"]')).toHaveLength(1)

    // Close and reopen: previous query result and input value must be cleared, history retained.
    await wrapper.setProps({ open: false })
    await flushPromises()
    await wrapper.setProps({ open: true })
    await flushPromises()

    expect(find('[data-testid="dns-query-result"]')).toBeNull()
    expect(find('[data-testid="dns-query-error"]')).toBeNull()
    expect(find('[data-testid="dns-query-input-error"]')).toBeNull()
    expect((find('[data-testid="dns-query-name"]') as HTMLInputElement).value).toBe('')
    expect(body().querySelectorAll('[data-testid="dns-history-item"]')).toHaveLength(1)

    // Trigger both a query failure and an input validation error, then close & reopen.
    shouldFail = true
    await typeName('broken.example')
    await submit()
    expect(find('[data-testid="dns-query-error"]')!.textContent).toContain('upstream DNS failed')

    await typeName('invalid domain')
    await submit()
    expect(find('[data-testid="dns-query-input-error"]')!.textContent).toContain('格式无效')

    await wrapper.setProps({ open: false })
    await flushPromises()
    await wrapper.setProps({ open: true })
    await flushPromises()

    expect(find('[data-testid="dns-query-error"]')).toBeNull()
    expect(find('[data-testid="dns-query-input-error"]')).toBeNull()
    expect(find('[data-testid="dns-query-result"]')).toBeNull()

    wrapper.unmount()
  })

  it('clears pending state and discards stale in-flight responses after closing', async () => {
    let resolveSlow!: (value: DnsQueryResult) => void
    const query = vi.fn(
      () =>
        new Promise<DnsQueryResult>((resolve) => {
          resolveSlow = resolve
        }),
    )
    const wrapper = mount(DnsQueryDialog, {
      attachTo: body(),
      props: { open: true, running: true, query },
    })
    await flushPromises()

    await typeName('slow.example.com')
    await submit()
    const submitBtn = () => find('[data-testid="dns-query-submit"]') as HTMLButtonElement
    expect(submitBtn().disabled).toBe(true)
    expect(submitBtn().textContent).toContain('查询中')

    // Closing resets pending and increments generation.
    await wrapper.setProps({ open: false })
    await flushPromises()
    await wrapper.setProps({ open: true })
    await flushPromises()

    expect(submitBtn().disabled).toBe(false)
    expect(submitBtn().textContent).toContain('查询')

    // Late arrival from the pre-close request must not repopulate the reopened dialog.
    resolveSlow({
      name: 'slow.example.com',
      qtype: 'A',
      status: 0,
      answers: [{ type: 'A', value: '198.51.100.1', ttl: 30 }],
      elapsed_ms: 420,
      error: null,
    })
    await flushPromises()

    expect(find('[data-testid="dns-query-result"]')).toBeNull()
    expect(find('[data-testid="dns-query-error"]')).toBeNull()

    wrapper.unmount()
  })

  it('aligns record-type selector and submit button full-width in compact mobile layout', async () => {
    const query = vi.fn(async (name: string, qtype: DnsQueryType) => ({
      name,
      qtype,
      status: 0,
      answers: [],
      elapsed_ms: 4,
      error: null,
    }))
    const wrapper = mount(DnsQueryDialog, {
      attachTo: body(),
      props: { open: true, running: true, query, compact: true },
    })
    await flushPromises()

    const row = find('.dns-query-row')!
    expect(row.classList.contains('compact')).toBe(true)
    const controls = row.querySelector('.dns-query-controls')!
    const typeTrigger = controls.querySelector('[data-testid="dns-query-type"]')!
    const submitBtn = controls.querySelector('[data-testid="dns-query-submit"]')!
    expect(typeTrigger.classList.contains('dns-query-type')).toBe(true)
    expect(typeTrigger.classList.contains('select-trigger')).toBe(true)
    expect(submitBtn.classList.contains('dns-query-submit')).toBe(true)

    // Verify full-width grid alignment style is present rather than right-aligned flex-end.
    const source = readFileSync(join(__dirname, 'DnsQueryDialog.vue'), 'utf8')
    expect(source).toContain('.dns-query-row.compact .dns-query-controls')
    expect(source).toContain('grid-template-columns:')
    expect(source).not.toContain('justify-content: flex-end')

    wrapper.unmount()
  })

  it('guards initial-focus on coarse pointers so touch devices do not auto-pop the soft keyboard', async () => {
    const origMatchMedia = window.matchMedia
    Object.defineProperty(window, 'matchMedia', {
      configurable: true,
      value: vi.fn((query: string) => ({
        matches: query === '(pointer: coarse)',
        media: query,
        onchange: null,
        addListener: () => undefined,
        removeListener: () => undefined,
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
        dispatchEvent: () => false,
      })),
    })
    try {
      const query = vi.fn(async (name: string, qtype: DnsQueryType) => ({
        name,
        qtype,
        status: 0,
        answers: [],
        elapsed_ms: 4,
        error: null,
      }))
      const wrapper = mount(DnsQueryDialog, {
        attachTo: body(),
        props: { open: true, running: true, query, compact: true },
      })
      await flushPromises()
      const input = find('[data-testid="dns-query-name"]')
      expect(document.activeElement).not.toBe(input)
      wrapper.unmount()
    } finally {
      Object.defineProperty(window, 'matchMedia', {
        configurable: true,
        value: origMatchMedia,
      })
    }
  })

  it('supports Direct vs Proxy comparison mode with diff highlights, FakeIP badge, and custom direct upstream (R7)', async () => {
    const query = vi.fn(async (name: string, qtype: DnsQueryType) => ({
      name,
      qtype,
      status: 0,
      answers: [{ type: 'A', value: '93.184.215.14', ttl: 300 }],
      elapsed_ms: 10,
      error: null,
    }))
    const compare = vi.fn(async (name: string, qtype: DnsQueryType, directServer?: string | null) => ({
      name,
      qtype,
      direct: {
        name,
        qtype,
        status: 0,
        answers: [{ type: 'A', value: '93.184.215.14', ttl: 300 }],
        elapsed_ms: 15,
        error: null,
      },
      proxy: {
        name,
        qtype,
        status: 0,
        answers: [{ type: 'A', value: '198.18.0.10', ttl: 1 }],
        elapsed_ms: 22,
        error: null,
      },
      direct_server: directServer || '223.5.5.5:53',
      differs: true,
      fake_ip_detected: true,
    }))

    const wrapper = mount(DnsQueryDialog, {
      attachTo: body(),
      props: { open: true, running: true, query, compare },
    })
    await flushPromises()

    find('[data-testid="dns-query-mode"] [data-value="compare"]')!.click()
    await flushPromises()

    const upstreamInput = find('[data-testid="dns-direct-server"]') as HTMLInputElement
    upstreamInput.value = '119.29.29.29:53'
    upstreamInput.dispatchEvent(new Event('input', { bubbles: true }))

    await typeName('example.fakeip.test')
    await submit()

    expect(compare).toHaveBeenCalledWith('example.fakeip.test', 'A', '119.29.29.29:53')
    expect(find('[data-testid="dns-compare-result"]')).not.toBeNull()
    expect(find('[data-testid="dns-compare-differs"]')?.textContent).toContain('存在差异')
    expect(find('[data-testid="dns-compare-fakeip"]')?.textContent).toContain('命中 FakeIP')
    expect(find('[data-testid="dns-compare-direct"]')?.textContent).toContain('119.29.29.29:53')
    expect(find('[data-testid="dns-compare-direct-answer"]')?.classList.contains('is-diff')).toBe(true)
    expect(find('[data-testid="dns-compare-proxy-answer"]')?.classList.contains('is-diff')).toBe(true)

    // Clicking history chip in compare mode re-runs comparison query.
    compare.mockClear()
    find('[data-testid="dns-history-item"]')!.click()
    await flushPromises()
    expect(compare).toHaveBeenCalledTimes(1)

    wrapper.unmount()
  })

  const answering = () => vi.fn(async (name: string, qtype: DnsQueryType): Promise<DnsQueryResult> => ({
    name, qtype, status: 0, answers: [{ type: qtype, value: qtype === 'A' ? '192.0.2.1' : '2001:db8::1', ttl: 60 }], elapsed_ms: 3, error: null,
  }))
  async function pickType(value: string) {
    find('[data-testid="dns-query-type"]')!.click()
    await flushPromises()
    find(`[data-option-value="${value}"]`)!.click()
    await flushPromises()
  }

  it('takes the domain out of a pasted address and refuses IP addresses', async () => {
    const query = answering()
    mountDialog({ running: true, query })
    await flushPromises()
    await typeName('https://www.example.com/path?a=1')
    await submit()
    expect(query).toHaveBeenCalledWith('www.example.com', 'A')
    expect((find('[data-testid="dns-query-name"]') as HTMLInputElement).value).toBe('www.example.com')

    query.mockClear()
    for (const address of ['1.1.1.1', 'https://8.8.8.8/dns-query', '2001:db8::1', '[::1]:53']) {
      await typeName(address)
      await submit()
      expect(find('[data-testid="dns-query-input-error"]')!.textContent, address).toContain('IP 地址')
    }
    expect(query).not.toHaveBeenCalled()
  })

  it('queries again when the type or the mode changes', async () => {
    const query = answering()
    const compare = vi.fn(async (name: string, qtype: DnsQueryType) => {
      const side = await answering()(name, qtype)
      return { name, qtype, direct: side, proxy: side, direct_server: '223.5.5.5:53', differs: false, fake_ip_detected: false }
    })
    mount(DnsQueryDialog, { attachTo: body(), props: { running: true, query, compare } })
    await flushPromises()
    await pickType('MX')
    expect(query).not.toHaveBeenCalled()
    await pickType('A')
    await typeName('example.com')
    await submit()
    await pickType('AAAA')
    expect(query).toHaveBeenLastCalledWith('example.com', 'AAAA')
    expect(find('[data-testid="dns-query-answer"]')!.textContent).toContain('2001:db8::1')
    find('[data-testid="dns-query-mode"] [data-value="compare"]')!.click()
    await flushPromises()
    expect(compare).toHaveBeenCalledWith('example.com', 'AAAA', null)
    expect(find('[data-testid="dns-compare-result"]')!.textContent).toContain('两边返回相同的记录')
  })

  it.each([
    ['failed', 'failed', '查询失败', '两边都查询失败', 'danger'],
    ['failed', 'empty', '无法对照', '直连侧查询失败', 'warn'],
    ['empty', 'failed', '无法对照', '代理侧查询失败', 'warn'],
    ['failed', 'answers', '存在差异', '直连侧查询失败，只有代理侧返回了记录', 'warn'],
    ['missing', 'missing', '结果一致', '两边都返回域名不存在', ''],
    ['missing', 'empty', '存在差异', '直连侧返回域名不存在，代理侧没有返回记录', 'warn'],
    ['empty', 'missing', '存在差异', '代理侧返回域名不存在，直连侧没有返回记录', 'warn'],
    ['empty', 'empty', '结果一致', '两边都没有返回记录', 'ok'],
  ] as const)('concludes a comparison of %s and %s without calling a failure a match', async (left, right, label, reason, tone) => {
    const sides = {
      answers: { status: 0, answers: [{ type: 'A', value: '192.0.2.1', ttl: 60 }], error: null },
      empty: { status: 0, answers: [], error: '没有找到 A 记录' },
      missing: { status: 3, answers: [], error: '没有找到记录（NXDOMAIN）' },
      failed: { status: null, answers: [], error: 'timed out' },
    }
    const side = (kind: keyof typeof sides) => ({ name: 'example.com', qtype: 'A', elapsed_ms: 3, ...sides[kind] })
    // The backend only compares records and whether there is an error text.
    const differs = (left as string === 'answers') !== (right as string === 'answers')
    const compare = vi.fn(async (name: string, qtype: DnsQueryType) => (
      { name, qtype, direct: side(left), proxy: side(right), direct_server: '223.5.5.5:53', differs, fake_ip_detected: false }))
    mount(DnsQueryDialog, { attachTo: body(), props: { running: true, query: answering(), compare } })
    await flushPromises()
    find('[data-testid="dns-query-mode"] [data-value="compare"]')!.click()
    await typeName('example.com')
    await submit()
    const conclusion = find('.dns-conclusion')!
    const tag = conclusion.querySelector('.tag')!
    expect(tag.textContent).toBe(label)
    expect(conclusion.textContent).toContain(reason)
    expect(['ok', 'warn', 'danger'].filter((name) => tag.classList.contains(name))).toEqual(tone ? [tone] : [])
  })

  it('asks for A and AAAA together and keeps one when the other fails', async () => {
    const query = vi.fn(async (name: string, qtype: DnsQueryType) => {
      if (qtype === 'AAAA') throw new Error('timed out')
      return answering()(name, qtype)
    })
    mountDialog({ running: true, query })
    await flushPromises()
    await typeName('example.com')
    await pickType('A+AAAA')
    expect(query.mock.calls.map((call) => call[1])).toEqual(['A', 'AAAA'])
    expect(find('[data-qtype="A"]')!.textContent).toContain('192.0.2.1')
    expect(find('[data-qtype="AAAA"] [data-testid="dns-query-error"]')!.textContent).toContain('timed out')
    expect(find('[data-testid="dns-history-item"]')!.textContent).toContain('A + AAAA')
  })

  it('copies a single value, explains FakeIP and starts with common domains', async () => {
    const writeText = vi.fn(async () => undefined)
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText } })
    const query = vi.fn(async (name: string, qtype: DnsQueryType) => ({
      name, qtype, status: 0, answers: [{ type: 'A', value: '198.18.0.9', ttl: 1 }], elapsed_ms: 3, error: null,
    }))
    mountDialog({ running: true, query })
    await flushPromises()
    find('[data-testid="dns-suggestion"]')!.click()
    await flushPromises()
    expect(query).toHaveBeenCalledTimes(1)
    expect(find('[data-testid="dns-fakeip-note"]')).not.toBeNull()
    find('[data-testid="dns-copy-value"]')!.click()
    await flushPromises()
    expect(writeText).toHaveBeenCalledWith('198.18.0.9')
  })
})
