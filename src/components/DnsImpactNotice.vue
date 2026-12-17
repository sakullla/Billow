<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { acknowledgeDns, changedDnsCategories, hasAcknowledgedDns } from '../lib/dnsImpact'
import { tr } from '../lib/i18n'
import { useSettingsSave } from '../lib/settings/save'
import { useStore } from '../lib/store'
import Icon from './Icon.vue'
import Modal from './Modal.vue'

const props = defineProps<{ enable?: boolean }>()
const emit = defineEmits<{ close: [] }>()
const store = useStore()
const { save } = useSettingsSave()
const snap = computed(() => store.snapshot.value)
const impact = computed(() => snap.value.config_values.dns_impact)
const changes = computed(() => {
  if (props.enable || !impact.value) return ''
  return changedDnsCategories(impact.value).map(key => {
    if (key === 'hosts') return 'Hosts'
    if (key === 'nameserver') return tr('主 DNS 服务器（nameserver）')
    if (key === 'other') return tr('其他 DNS 字段')
    return key
  }).join(' / ')
})
const busy = computed(() => Boolean(store.busy.settings))
const details = ref(false)
const failed = ref(false)
const visible = computed(() => {
  const value = impact.value
  if (!value || (!value.fingerprint && !value.invalid)) return false
  return props.enable || (snap.value.settings.dns_override && !hasAcknowledgedDns(value))
})

let reviewed = props.enable ? impact.value : undefined

watch([() => impact.value?.fingerprint, () => impact.value?.invalid, () => snap.value.active_id], () => {
  reviewed = undefined
  details.value = false
  failed.value = false
  if (props.enable) emit('close')
}, { flush: 'sync' })

function view() {
  reviewed = impact.value
  details.value = true
}

function close() {
  reviewed = undefined
  details.value = false
  failed.value = false
  emit('close')
}

function keep() {
  if (reviewed) acknowledgeDns(reviewed)
  close()
}

async function changeOverride(on: boolean) {
  if (!reviewed || busy.value || reviewed.invalid) return
  const preview = reviewed
  failed.value = false
  const result = await save({ dns_override: on, dns_impact_guard: preview.fingerprint })
  if (reviewed !== preview) return
  if (!result || result.input_error || result.settings.dns_override !== on) {
    failed.value = true
    return
  }
  if (on && result.config_values.dns_impact?.fingerprint === preview.fingerprint) acknowledgeDns(preview)
  close()
}
</script>

<template>
  <template v-if="impact && visible">
    <div v-if="!enable" class="banner dns-impact" role="status" data-testid="dns-impact-notice">
      <Icon name="info" :size="16" />
      <span class="grow">{{ impact.invalid ? tr('无法解析配置中的 DNS，现有覆写保持不变') : tr('当前配置自带 DNS 或 Hosts，正在使用全局覆写') }}</span>
      <button class="btn sm" type="button" data-testid="dns-impact-view" @click="view">{{ tr('查看影响') }}</button>
    </div>
    <Modal
      :open="enable || details"
      :title="enable && !impact.invalid ? tr('确认启用 DNS 覆写？') : tr('DNS 覆写的影响')"
      :before-close="() => !busy"
      @close="close"
    >
      <div class="impact-body" data-testid="dns-impact-details">
        <p v-if="impact.invalid" role="alert">{{ tr('无法读取配置中的 DNS 或 Hosts。请检查配置后重试，现有设置未更改。') }}</p>
        <template v-else>
          <p v-if="changes" data-testid="dns-impact-changes">{{ tr('自上次确认后，{0} 有变动。', { 0: changes }) }}</p>
          <p>{{ tr('此开关影响全部配置，不会改写订阅原文。') }}</p>
          <p v-if="impact.dns_fields">{{ tr('当前配置的 DNS 段含 {0} 个字段，启用后整段由全局 DNS 设置替换。', { 0: impact.dns_fields }) }}</p>
          <p v-if="impact.dns_fields && impact.nameserver_count != null && impact.policy_entries != null">
            {{ tr('当前配置 · {0} 个主 DNS 服务器 · {1} 条解析策略', {
              0: impact.nameserver_count, 1: impact.policy_entries,
            }) }}
          </p>
          <p>{{ tr('全局设置 · {0} 个主 DNS 服务器 · {1} 条解析策略 · {2} 条启用的 Hosts 映射', {
            0: snap.settings.dns.nameserver.length,
            1: Object.keys(snap.settings.dns.nameserver_policy).length,
            2: snap.settings.dns.use_hosts ? Object.keys(snap.settings.dns.hosts).length : 0,
          }) }}</p>
          <p v-if="impact.host_entries">
            {{ tr('当前配置含 {0} 条 Hosts 映射。', { 0: impact.host_entries }) }}
            <template v-if="snap.settings.dns.use_hosts">
              {{ impact.overlapping_hosts == null
                ? tr('同名条目优先使用全局映射，其他条目保留。')
                : tr('全局映射替换其中 {0} 条同名映射，其余保留。', { 0: impact.overlapping_hosts }) }}
            </template>
            <template v-else>
              {{ tr('DNS 服务不查询 Hosts，也不合并全局映射。配置中的映射保留。') }}
              <template v-if="(snap.running_engine ?? snap.engine) === 'rust'">
                {{ tr('Billow Rust 在查询 IP 和直连解析时仍优先查找配置中的 Hosts。') }}
              </template>
            </template>
          </p>
          <p class="muted small">{{ tr('关闭覆写后恢复配置的 DNS 和 Hosts。启用 TUN 且配置未开启 DNS 时，仍使用全局 DNS。') }}</p>
        </template>
        <p v-if="failed" role="alert" class="field-error">{{ tr('覆写设置未保存，请重试。') }}</p>
      </div>
      <template #footer>
        <button v-if="enable || impact.invalid" type="button" class="btn ghost" :disabled="busy" @click="close">{{ tr('取消') }}</button>
        <button v-if="!enable && !impact.invalid" type="button" class="btn" :disabled="busy" data-testid="dns-impact-restore" @click="changeOverride(false)">{{ tr('关闭全局覆写') }}</button>
        <button v-if="!impact.invalid" type="button" class="btn primary" :disabled="busy" data-testid="dns-impact-accept" @click="enable ? changeOverride(true) : keep()">
          {{ enable ? tr('启用覆写') : tr('保留覆写') }}
        </button>
      </template>
    </Modal>
  </template>
</template>

<style scoped>
.dns-impact {
  margin: calc(var(--safe-top) + 12px) var(--page-pad-x) 0;
  flex-wrap: wrap;
}
.dns-impact .grow {
  flex-basis: 12em;
}
.impact-body {
  display: grid;
  gap: 12px;
  line-height: 1.6;
  overflow-wrap: anywhere;
}
</style>
