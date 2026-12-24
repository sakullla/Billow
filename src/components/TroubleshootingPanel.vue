<script lang="ts">
import { reactive } from 'vue'
import type { Store } from '../lib/store'
import type { Findings, Probe } from '../lib/troubleshooting'

interface Progress {
  /** Connection the findings were collected on; another one makes them outdated. */
  session: string
  /** What the user typed, and the domain the findings belong to. */
  input: string
  domain: string
  findings: Findings
  running: Probe | null
  /** The connection dropped during the run. */
  interrupted: boolean
  at: number
}

// Shared by every panel of a store, so results survive page jumps. Memory only:
// it holds domains and addresses.
const progress = new WeakMap<Store, Progress>()

function progressOf(store: Store): Progress {
  let state = progress.get(store)
  if (!state) {
    state = reactive<Progress>({ session: '', input: '', domain: '', findings: {}, running: null, interrupted: false, at: 0 })
    progress.set(store, state)
  }
  return state
}
</script>

<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { formatClock } from '../lib/format'
import { tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import {
  assess,
  checkStatusLabel,
  connectionsOf,
  dnsFinding,
  hasConnectionFilter,
  routeFacts,
  serviceFinding,
  type Conclusion,
  type FixId,
} from '../lib/troubleshooting'
import { isCancellation, isMeasured } from '../lib/toolResults'
import { parseDnsInput } from '../lib/types'
import { useServerMode } from '../lib/webSession'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import ConnectButton from './network-check/ConnectButton.vue'
import { useRunFocus } from './network-check/keepFocus'

/**
 * Connection troubleshooting (R8). Kernel and takeover are judged from the live
 * state as soon as it opens; one click then checks DNS, the exit and the
 * services. It never switches nodes or changes settings.
 */
const store = useStore()
const server = useServerMode()
const snap = store.snapshot
const state = progressOf(store)
const opened = ref(false)
const root = ref<HTMLElement | null>(null)
useRunFocus(root, () => state.running !== null)
const inputError = ref('')

const session = computed(() => JSON.stringify([
  store.connectionSessionId.value, snap.value.active_id, store.exitIpSignature.value, snap.value.kernel_running, snap.value.mode,
]))
const filtered = computed(() => hasConnectionFilter(store.connectionReturn.value)
  || store.diagnosticTarget.value?.kind === 'connection-search')
const canProbe = computed(() => snap.value.connected && snap.value.kernel_running && snap.value.packet_controller_ready !== false)
const hasFindings = computed(() => Object.keys(state.findings).length > 0)
const report = computed(() => assess({
  snap: snap.value,
  isIos: store.isIos.value,
  server: server.value,
  filtered: filtered.value,
  findings: state.findings,
  domain: state.domain,
  running: state.running,
  stale: hasFindings.value && state.session !== session.value,
}))

/** With `run`, the click that opened it also starts the check. */
function open(run = false) {
  inputError.value = ''
  opened.value = true
  if (run) void start()
}
defineExpose({ open })

// ── Run ──

/** Resolved when no domain is given: it has stable records everywhere. */
const SAMPLE_DOMAIN = 'example.com'
let generation = 0
let exitRequest: AbortController | undefined

async function check(step: Probe, target: string, current: () => boolean) {
  const { findings } = state
  if (step === 'dns') {
    const ipv4 = await store.dnsQuery(target, 'A')
    let found = dnsFinding(ipv4)
    let addresses = ipv4.answers.filter((answer) => answer.type === 'A')
    if (found === 'empty' && current()) {
      const ipv6 = await store.dnsQuery(target, 'AAAA')
      if (dnsFinding(ipv6, 'AAAA') === 'ok') {
        found = 'ok'
        addresses = ipv6.answers.filter((answer) => answer.type === 'AAAA')
      }
    }
    if (!current()) return
    findings.addresses = addresses.map((answer) => answer.value)
    findings.dns = found
  } else if (step === 'route') {
    // Polling away from the Connections page only carries the count, so ask for the rows.
    const live = await store.backend.state(true).catch(() => null)
    if (!current()) return
    const rows = connectionsOf(target, live?.connections ?? [], store.closedConnections.value)
    const latest = rows.open[0] ?? rows.closed[0]
    findings.recent = { open: rows.open.length, closed: rows.closed.length, unreadable: !live || Boolean(live.connections_error) }
    const needsRules = !latest && snap.value.mode === 'rule'
    const match = needsRules ? await store.matchRule({ target, resolve_dns: true }) : null
    if (!current()) return
    findings.routeFacts = routeFacts(snap.value, latest, match)
    findings.route = 'ok'
  } else if (step === 'exit') {
    exitRequest = new AbortController()
    const { ip } = await store.backend.exitIp(exitRequest.signal)
    if (!current()) return
    findings.exitIp = ip
    findings.exit = ip ? 'ok' : 'unknown'
  } else {
    const results = await store.serviceProbe(null, null, store.nextProbeRunId())
    if (!current()) return
    const measured = results.filter(isMeasured)
    findings.serviceTotal = measured.length
    findings.serviceIssues = measured.filter((row) => row.status !== 'available').map((row) => row.name)
    findings.services = serviceFinding(results)
  }
}

async function start() {
  if (state.running || !canProbe.value) return
  inputError.value = ''
  const parsed = parseDnsInput(state.input)
  if (parsed.problem && parsed.problem !== 'empty') {
    inputError.value = parsed.problem === 'ip' ? tr('这是 IP 地址，请输入域名') : tr('域名格式无效，例如 example.com')
    return
  }
  const domain = parsed.name ?? ''
  const run = ++generation
  const current = () => run === generation
  Object.assign(state, { session: session.value, input: domain, domain, findings: {}, interrupted: false, at: 0 })
  const steps: Probe[] = domain ? ['dns', 'route', 'exit', 'services'] : ['dns', 'exit', 'services']
  for (const step of steps) {
    state.running = step
    try {
      await check(step, domain || SAMPLE_DOMAIN, current)
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      if (current()) state.findings[step] = isCancellation(message) ? 'cancelled' : 'failed'
    }
    if (!current()) return
  }
  exitRequest = undefined
  state.running = null
  state.at = Date.now()
}

function cancel() {
  const step = state.running
  if (!step) return
  generation += 1
  if (step === 'services') void store.cancelServiceProbe()
  exitRequest?.abort()
  exitRequest = undefined
  state.findings[step] = 'cancelled'
  state.running = null
  state.at = Date.now()
}

watch(canProbe, (ready) => {
  if (ready || !opened.value || !state.running) return
  cancel()
  state.interrupted = true
})

function close() {
  cancel()
  opened.value = false
}

/** Only the open panel owns a run. */
onBeforeUnmount(() => {
  if (opened.value) cancel()
})

// ── Follow-ups ──

function visit(navigate: () => void) {
  close()
  navigate()
}

function showConnections() {
  if (filtered.value) {
    store.connectionReturn.value = null
    if (store.diagnosticTarget.value?.kind === 'connection-search') store.diagnosticTarget.value = null
  }
  visit(() => (state.domain && state.findings.recent ? store.openConnectionSearch(state.domain) : store.go('connections')))
}

const FIXES: Record<FixId, { label: () => string; run: () => void }> = {
  logs: { label: () => tr('查看日志'), run: () => visit(() => store.go('logs')) },
  tun: { label: () => tr('TUN 设置'), run: () => visit(() => store.openSettings('tun')) },
  apps: { label: () => tr('应用分流'), run: () => visit(() => store.go('apps')) },
  mode: { label: () => tr('切换模式'), run: () => visit(() => store.go('home')) },
  nodes: { label: () => tr('更换节点'), run: () => visit(() => store.go('proxies')) },
  dns: { label: () => tr('DNS 设置'), run: () => visit(() => store.openSettings('dns')) },
  'dns-query': { label: () => tr('查询其他记录'), run: () => visit(() => store.openDnsQuery(state.domain)) },
  connections: { label: () => (filtered.value ? tr('清除筛选并查看连接') : tr('查看活动连接')), run: showConnections },
  rules: {
    label: () => tr('查看规则'),
    run: () => visit(() => (state.domain ? store.openRuleMatch({ target: state.domain }) : store.go('rules'))),
  },
  services: { label: () => tr('查看各项服务'), run: () => visit(() => store.openNetworkCheck('services')) },
}

/** `cancelled` keeps the neutral base style of the conclusion and the rows. */
const ICONS: Record<Conclusion['status'], string> = { ok: 'check-circle', fail: 'alert', warn: 'alert', unknown: 'help', cancelled: 'info', todo: 'clock', running: 'clock' }

function copy() {
  const lines = report.value.items.map((item) => [item.title, checkStatusLabel(item.status), item.safe].filter(Boolean).join(' · '))
  void store.copyText([report.value.conclusion.safe, ...lines].join('\n'), tr('已复制脱敏排障摘要'))
}
</script>

<template>
  <Modal :open="opened" :title="tr('连接排障')" detent="medium" @close="close">
    <div ref="root" class="checks" data-testid="troubleshooting">
      <div class="conclusion" :class="report.conclusion.status" :data-status="report.conclusion.status" role="status" data-testid="trouble-conclusion">
        <span v-if="state.running" class="spinner sm" aria-hidden="true" />
        <Icon v-else :name="ICONS[report.conclusion.status]" :size="18" />
        <div class="min0">
          <strong>{{ report.conclusion.text }}</strong>
          <p v-if="state.interrupted" class="small" data-testid="trouble-interrupted">{{ tr('连接中途断开，检查已停止，已完成的结果保留在下方') }}</p>
          <p v-else-if="state.at && !state.running" class="small muted">{{ tr('检查于 {0}', { 0: formatClock(state.at) }) }}</p>
        </div>
      </div>

      <form @submit.prevent="start">
        <label class="small" for="trouble-domain">{{ tr('无法访问的域名（可选）') }}</label>
        <input
          id="trouble-domain" v-model="state.input" class="input" type="text" inputmode="url" autocomplete="off" autocapitalize="none" spellcheck="false"
          placeholder="example.com" :disabled="!!state.running" :aria-invalid="inputError ? 'true' : undefined" data-testid="trouble-domain"
          @input="inputError = ''"
        />
        <p v-if="inputError" class="field-error small" role="alert" data-testid="trouble-domain-error"><Icon name="alert" :size="13" /> {{ inputError }}</p>
      </form>

      <ul>
        <li v-for="item in report.items" :key="item.id" :class="item.status" :data-check="item.id" :data-status="item.status">
          <span v-if="item.status === 'running'" class="spinner xs mark" aria-hidden="true" />
          <Icon v-else :name="ICONS[item.status]" :size="16" class="mark" />
          <div class="min0">
            <div class="head">
              <strong>{{ item.title }}</strong>
              <span class="small state">{{ checkStatusLabel(item.status) }}</span>
            </div>
            <p v-if="item.text && item.status !== 'running'" class="small">{{ item.text }}</p>
          </div>
          <button v-if="item.fix" class="link-btn small" type="button" :data-testid="`trouble-${item.fix}`" @click="FIXES[item.fix].run()">
            {{ FIXES[item.fix].label() }}
          </button>
        </li>
      </ul>
    </div>
    <template #footer>
      <button type="button" class="btn ghost" data-testid="trouble-copy" @click="copy">{{ tr('复制脱敏摘要') }}</button>
      <button v-if="state.running" type="button" class="btn" data-run-button data-testid="trouble-cancel" @click="cancel"><Icon name="stop" :size="14" />{{ tr('取消检查') }}</button>
      <ConnectButton v-else-if="!snap.connected" data-testid="trouble-connect" @leave="close" />
      <button v-else type="button" class="btn primary" data-run-button data-testid="trouble-start" :disabled="!canProbe" @click="start">
        {{ hasFindings ? tr('重新检查') : tr('开始检查') }}
      </button>
    </template>
  </Modal>
</template>

<style scoped>
.checks {
  display: grid;
  gap: 14px;
  overflow-wrap: anywhere;
}
.checks p {
  margin: 0;
}
.conclusion {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 12px 14px;
  border-radius: var(--radius-control);
  background: var(--surface-2);
  border: 1px solid var(--card-border);
}
.conclusion .icon,
.conclusion .spinner {
  flex: none;
  margin-top: 1px;
}
.conclusion strong {
  font-weight: 620;
}
.conclusion.fail {
  background: var(--poor-soft);
}
.conclusion.unknown,
.conclusion.warn {
  background: var(--fair-soft);
}
.conclusion.ok {
  background: var(--good-soft);
}
.checks form {
  display: grid;
  gap: 6px;
}
.checks form .input {
  width: 100%;
}
.checks ul {
  margin: 0;
  padding: 0;
  list-style: none;
}
.checks li {
  display: grid;
  grid-template-columns: 16px minmax(0, 1fr) auto;
  gap: 10px;
  align-items: center;
  padding: 10px 0;
  border-top: 1px solid var(--separator);
}
.checks li:first-child {
  border-top: 0;
}
.mark {
  align-self: start;
  margin-top: 2px;
  color: var(--text-3);
}
.head {
  display: flex;
  align-items: baseline;
  gap: 8px;
}
.head strong {
  font-weight: 600;
}
.state,
.checks li p {
  color: var(--text-2);
}
.fail .mark,
.fail .state {
  color: var(--poor-ink);
}
.warn .mark,
.warn .state,
.unknown .mark,
.unknown .state {
  color: var(--fair-ink);
}
.ok .mark,
.ok .state {
  color: var(--good-ink);
}
.checks li .link-btn {
  max-width: 40vw;
  min-height: 32px;
  font-size: var(--text-sm);
  text-align: right;
}
</style>
