import { flushPromises } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from './demo'
import { createUpdateGate, isInlineSet, useResources, type CustomSets } from './resources'
import { createStore, type Store } from './store'

const stores: Store[] = []

afterEach(() => {
  stores.splice(0).forEach((store) => store.stop())
  localStorage.clear()
  vi.restoreAllMocks()
})

async function setup() {
  const backend = createDemoBackend()
  const store = createStore(backend)
  stores.push(store)
  store.start()
  await flushPromises()
  await store.connect()
  const resources = useResources(store)
  const close = resources.view()
  await vi.waitFor(() => expect(resources.rows.value.length).toBeGreaterThan(0))
  await resources.loadGeo()
  return { backend, store, resources, close }
}

/** Calls that finish when the test says so. */
function held() {
  const open: { name: string; finish: () => void; fail: (reason: string) => void }[] = []
  return {
    open,
    names: () => open.map((item) => item.name),
    call: (name: string) =>
      new Promise<void>((resolve, reject) => {
        const leave = () => open.splice(open.findIndex((item) => item.name === name), 1)
        open.push({
          name,
          finish: () => { leave(); resolve() },
          fail: (reason) => { leave(); reject(new Error(reason)) },
        })
      }),
  }
}

const ruleSet = (patch: Partial<CustomSets['rule']> = {}): CustomSets['rule'] => ({
  id: '', enabled: true, name: 'mine', url: 'https://example.com/mine.mrs', behavior: 'domain', format: 'mrs',
  interval: 86400, policy: 'DIRECT', no_resolve: false, pack_id: null, note: '', ...patch,
})
const proxySet = (patch: Partial<CustomSets['proxy']> = {}): CustomSets['proxy'] => ({
  id: '', enabled: true, name: 'backup', url: 'https://example.com/backup.yaml', interval: 3600,
  health_check_enable: true, health_check_url: 'https://www.gstatic.com/generate_204', health_check_interval: 300,
  filter: '', exclude_filter: '', override_prefix: '', target_groups: [], note: '', ...patch,
})

describe('createUpdateGate', () => {
  it('lets sets run together, GEO only alone, and newer sets wait for a running GEO update', async () => {
    const gate = createUpdateGate()
    const jobs = held()
    void gate.forSets(() => jobs.call('proxy'))
    void gate.forSets(() => jobs.call('rule'))
    void gate.forGeo(() => jobs.call('geo'))
    await flushPromises()
    expect(jobs.names()).toEqual(['proxy', 'rule'])
    jobs.open[0]!.finish()
    await flushPromises()
    expect(jobs.names()).toEqual(['rule'])
    jobs.open[0]!.finish()
    await flushPromises()
    expect(jobs.names()).toEqual(['geo'])
    void gate.forSets(() => jobs.call('later'))
    await flushPromises()
    expect(jobs.names()).toEqual(['geo'])
    jobs.open[0]!.finish()
    await flushPromises()
    expect(jobs.names()).toEqual(['later'])
  })
})

describe('updates across the two pages', () => {

  it('finishes with its page closed, reports the failures and retries only those', async () => {
    const { backend, resources, close } = await setup()
    const targets = resources.rowsOf('proxy').filter((row) => !isInlineSet(row))
    const action = vi.spyOn(backend, 'providerAction').mockResolvedValue()
    action.mockRejectedValueOnce(new Error('upstream timeout'))
    const run = resources.updateAll('proxy')
    close()
    await run
    expect(action).toHaveBeenCalledTimes(targets.length)
    expect(resources.runs.proxy.reported).toBe(true)
    expect(resources.failedRows('proxy').map((row) => resources.progressOf(row)!.reason)).toEqual(['upstream timeout'])
    await resources.updateAll('proxy', { onlyFailed: true })
    expect(action).toHaveBeenCalledTimes(targets.length + 1)
    expect(resources.runs.proxy.reported).toBe(false)
  })
})

describe('custom sets', () => {

  it('routes missing visual targets directly while keeping the originals and blank policies', async () => {
    const backend = createDemoBackend()
    const saved = await backend.saveVisualRules([{
      id: 'vr1', enabled: true, scope: { kind: 'global' }, rule_type: 'DOMAIN-SUFFIX',
      value: 'example.org', policy: 'Gone', no_resolve: false, note: '', position: 'before_match',
    }])
    const visual = await backend.previewVisualRules('p1', saved.visual_rules.rules)
    expect(visual.before_match_lines).toEqual(['DOMAIN-SUFFIX,example.org,DIRECT'])
    expect(visual.warnings[0]).toMatchObject({ rule_id: 'vr1', policy: 'Gone' })
    expect(visual.warnings[0]?.reason).toContain('DIRECT')
    expect(saved.visual_rules.rules[0]?.policy).toBe('Gone')

    const providers = await backend.saveVisualProviders({
      ...saved.visual_providers,
      rule_providers: [
        ruleSet({ policy: 'OldGroup', no_resolve: true }),
        ruleSet({ name: 'manual', policy: '' }),
      ],
    })
    expect(providers.visual_provider_warnings).toHaveLength(1)
    expect(providers.visual_provider_warnings[0]?.reason).toContain('OldGroup')
    expect(providers.visual_providers.rule_providers[0]?.policy).toBe('OldGroup')
    const preview = await backend.previewFullOverridePipeline('p1')
    expect(preview.final_yaml).toContain('RULE-SET,mine,DIRECT,no-resolve')
    expect(preview.final_yaml).not.toContain('RULE-SET,manual,')
  })

  it('builds on what is saved now, not on the page it was opened from', async () => {
    const { backend, store, resources } = await setup()
    await resources.saveCustom('rule', null, ruleSet())
    const base = { ...store.snapshot.value.visual_providers.rule_providers[0]! }
    // Meanwhile another window turns the set off and adds one of the other kind.
    const now = (await backend.state()).visual_providers
    await backend.saveVisualProviders({
      ...now,
      rule_providers: now.rule_providers.map((item) => ({ ...item, enabled: false })),
      proxy_providers: [proxySet()],
    })
    expect(await resources.saveCustom('rule', base, { ...base, policy: 'REJECT' })).toBeNull()
    const saved = store.snapshot.value.visual_providers
    expect(saved.rule_providers[0]).toMatchObject({ id: base.id, policy: 'REJECT', enabled: false })
    expect(saved.proxy_providers).toHaveLength(1)
  })
})
