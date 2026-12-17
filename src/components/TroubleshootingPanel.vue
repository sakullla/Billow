<script lang="ts">
import type { Store } from '../lib/store'
import type { Findings } from '../lib/troubleshooting'
import type { ProbeStatus } from '../lib/types'

interface Progress {
  session: string
  forwarding: boolean
  findings: Findings
  services: { name: string; status: ProbeStatus }[]
}

// Preserve progress across page jumps, without persisting domains, IP addresses or log text.
const progress = new WeakMap<Store, Progress>()
</script>

<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import {
  dnsFinding,
  hasConnectionFilter,
  serviceFinding,
  serviceStatus,
  troubleshootingEvidence,
  type Probe,
} from '../lib/troubleshooting'
import { isValidDnsName, PROBE_SERVICES } from '../lib/types'
import Modal from './Modal.vue'

const store = useStore()
const snap = store.snapshot
const session = computed(() => JSON.stringify([
  store.connectionSessionId.value, snap.value.active_id, store.exitIpSignature.value, snap.value.kernel_running,
]))
const opened = ref(false)
const state = reactive<Progress>({ session: '', forwarding: false, findings: {}, services: [] })
const domain = ref('')
const ip = ref('')
const running = ref<Probe | null>(null)
const desktop = computed(() => !store.isIos.value && !store.isAndroid.value && !snap.value.packet_tunnel)
const filtered = computed(() => hasConnectionFilter(store.connectionReturn.value)
  || store.diagnosticTarget.value?.kind === 'connection-search')
const evidence = computed(() => troubleshootingEvidence(snap.value, filtered.value, state.findings, store.isIos.value))
const canProbe = computed(() => snap.value.connected && snap.value.kernel_running && snap.value.packet_controller_ready !== false)

function open() {
  const saved = progress.get(store)
  if (saved && saved.session === session.value) Object.assign(state, saved)
  else Object.assign(state, { session: session.value, forwarding: false, findings: {}, services: [] })
  progress.set(store, state)
  opened.value = true
}
defineExpose({ open })

let generation = 0
let exitRequest: AbortController | undefined
function cancel() {
  if (!running.value) return
  generation++
  if (running.value === 'services') void store.cancelServiceProbe()
  if (running.value === 'exit') {
    exitRequest?.abort()
    exitRequest = undefined
  }
  state.findings[running.value] = 'cancelled'
  running.value = null
}

function close() {
  cancel()
  opened.value = false
  progress.delete(store)
  domain.value = ''
  ip.value = ''
}

function visit(navigate: () => void) {
  cancel()
  opened.value = false
  navigate()
}

function showConnections() {
  if (filtered.value) {
    store.connectionReturn.value = null
    if (store.diagnosticTarget.value?.kind === 'connection-search') store.diagnosticTarget.value = null
  }
  visit(() => store.go('connections'))
}

watch(session, () => {
  if (!opened.value) return
  cancel()
  state.session = session.value
  state.findings = {}
  state.services = []
  ip.value = ''
})
onBeforeUnmount(cancel)

async function probe(type: Probe) {
  if (running.value || !canProbe.value || (type === 'dns' && !isValidDnsName(domain.value))) return
  const run = ++generation
  running.value = type
  delete state.findings[type]
  try {
    if (type === 'dns') {
      const result = await store.dnsQuery(domain.value.trim(), 'A')
      if (run === generation) state.findings.dns = dnsFinding(result)
    } else if (type === 'exit') {
      ip.value = ''
      exitRequest = new AbortController()
      const result = await store.backend.exitIp(exitRequest.signal)
      if (run !== generation) return
      ip.value = result.ip
      state.findings.exit = result.ip ? 'ok' : 'unknown'
    } else {
      state.services = []
      const results = await store.serviceProbe(null, null, store.nextProbeRunId())
      if (run !== generation) return
      state.findings.services = serviceFinding(results)
      state.services = results.map(({ name, status }) => ({ name, status }))
    }
  } catch {
    if (run === generation) state.findings[type] = 'failed'
  } finally {
    if (run === generation) {
      exitRequest = undefined
      running.value = null
    }
  }
}

function copy() {
  const { kernel, takeover, records, rules, dns, exit, services } = evidence.value
  const text = [
    [tr('内核'), kernel], [tr('流量接管'), takeover], [tr('连接记录'), records],
    [tr('DNS 查询'), dns], [tr('规则命中'), rules], [tr('出口 IP'), exit], [tr('服务可用性'), services],
  ].map(([label, value]) => `${label} · ${value}`).join('\n')
  void store.copyText(text, tr('已复制脱敏排障摘要'))
}
</script>

<template>
  <Modal
    :open="opened"
    :title="tr('连接排障')"
    :subtitle="state.forwarding ? tr('2 / 2 · 检查转发') : tr('1 / 2 · 检查流量接管')"
    @close="close"
  >
    <div class="checks" data-testid="troubleshooting">
      <template v-if="!state.forwarding">
        <section>
          <strong>{{ tr('内核') }}</strong>
          <p>{{ evidence.kernel }}</p>
          <button class="link-btn" type="button" @click="visit(() => store.go('logs'))">{{ tr('查看日志') }}</button>
        </section>
        <section>
          <strong>{{ tr('流量接管') }}</strong>
          <p>{{ evidence.takeover }}</p>
          <template v-if="desktop">
            <button class="link-btn" type="button" data-testid="trouble-tun" @click="visit(() => store.openSettings('tun'))">{{ tr('TUN 设置') }}</button>
            <button class="link-btn" type="button" @click="visit(() => store.openSettings('proxy'))">{{ tr('系统代理') }}</button>
          </template>
          <button v-else-if="store.isAndroid.value" class="link-btn" type="button" @click="visit(() => store.go('apps'))">{{ tr('应用分流') }}</button>
          <button v-else class="link-btn" type="button" @click="visit(() => store.openSettings('kernel'))">{{ tr('内核设置') }}</button>
        </section>
        <section>
          <strong>{{ tr('连接记录') }}</strong>
          <p>{{ evidence.records }}</p>
          <button class="link-btn" type="button" data-testid="trouble-connections" @click="showConnections">
            {{ filtered ? tr('清除筛选并查看连接') : tr('查看活动连接') }}
          </button>
          <button class="link-btn" type="button" @click="visit(() => store.openSettings('kernel', 'log-level'))">{{ tr('日志级别') }}</button>
        </section>
        <p class="small muted">{{ tr('没有记录时，请先清空筛选并恢复实时显示，再重现问题。') }}</p>
      </template>
      <template v-else>
        <p class="small muted">{{ canProbe ? tr('点击检测才会发送请求，使用当前出口，不会切换节点。') : tr('连接并等待内核就绪后可检测。') }}</p>
        <section>
          <strong>{{ tr('DNS 查询') }}</strong>
          <form @submit.prevent="probe('dns')">
            <input
              v-model="domain" class="input" type="text" autocomplete="off" autocapitalize="none" spellcheck="false"
              :aria-label="tr('要查询的域名')" placeholder="example.com" :disabled="!!running" data-testid="trouble-domain"
              @input="delete state.findings.dns"
            />
            <button class="btn ghost sm" type="submit" data-testid="trouble-dns" :disabled="!canProbe || !!running || !isValidDnsName(domain)">{{ tr('查询 A 记录') }}</button>
          </form>
          <p role="status">{{ running === 'dns' ? tr('查询中…') : evidence.dns }}</p>
          <button class="link-btn" type="button" @click="store.openDnsQuery(domain)">{{ tr('更多记录类型') }}</button>
          <button class="link-btn" type="button" @click="visit(() => store.openSettings('dns'))">{{ tr('DNS 设置') }}</button>
        </section>
        <section>
          <strong>{{ tr('规则命中') }}</strong>
          <p>{{ evidence.rules }}</p>
          <button class="link-btn" type="button" @click="showConnections">{{ tr('查看活动连接') }}</button>
          <button
            v-if="isValidDnsName(domain)" class="link-btn" type="button" data-testid="trouble-rule"
            @click="visit(() => store.openRuleMatch({ target: domain }))"
          >{{ tr('测试该域名的规则') }}</button>
          <button v-else class="link-btn" type="button" @click="visit(() => store.go('rules'))">{{ tr('查看规则') }}</button>
        </section>
        <section>
          <strong>{{ tr('出口 IP') }}</strong>
          <p role="status">{{ running === 'exit' ? tr('查询中…') : evidence.exit }} <span class="mono">{{ ip }}</span></p>
          <button class="link-btn" type="button" data-testid="trouble-exit" :disabled="!canProbe || !!running" @click="probe('exit')">{{ tr('检测当前出口') }}</button>
        </section>
        <section>
          <strong>{{ tr('服务可用性') }}</strong>
          <p role="status">{{ running === 'services' ? tr('检测中…') : evidence.services }}</p>
          <ul v-if="state.services.length">
            <li v-for="item in state.services" :key="item.name">{{ item.name }} · {{ serviceStatus(item.status) }}</li>
          </ul>
          <p v-else class="small muted">{{ PROBE_SERVICES.map((item) => item.name).join(' · ') }}</p>
          <button class="link-btn" type="button" data-testid="trouble-services" :disabled="!canProbe || !!running" @click="probe('services')">{{ tr('检测服务') }}</button>
        </section>
      </template>
    </div>
    <template #footer>
      <button type="button" class="btn ghost sm" data-testid="trouble-copy" @click="copy">{{ tr('复制脱敏摘要') }}</button>
      <button v-if="running" type="button" class="btn sm" data-testid="trouble-cancel" @click="cancel">{{ tr('取消检测') }}</button>
      <button v-else type="button" class="btn primary sm" data-testid="trouble-step" @click="state.forwarding = !state.forwarding">
        {{ state.forwarding ? tr('返回接管检查') : tr('继续检查转发') }}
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
.checks section {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 14px;
}
.checks section + section {
  padding-top: 12px;
  border-top: 1px solid var(--border);
}
.checks p,
.checks form,
.checks ul {
  width: 100%;
  margin: 0;
}
.checks form,
.checks ul {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 12px;
  list-style: none;
  padding: 0;
}
.checks input {
  min-width: 0;
  flex: 1 1 140px;
}
</style>
