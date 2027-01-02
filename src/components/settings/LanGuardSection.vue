<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import Icon from '../Icon.vue'
import Segmented from '../Segmented.vue'
import Toggle from '../Toggle.vue'
import EditorDialog from './EditorDialog.vue'
import SettingsRow from './SettingsRow.vue'
import { tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'
import type { LanGuardPolicy, LanGuardSettings } from '../../lib/types'

defineProps<{ compact?: boolean }>()
const store = useStore()

const guard = computed(() => store.lanGuard.value)
const settings = computed(() => guard.value.settings)
const status = computed(() => guard.value.status)
const busy = computed(() => Boolean(store.busy.lanGuard))
const isWindows = computed(() => store.isWindows.value && !store.snapshot.value.packet_tunnel)

const POLICIES = computed<{ id: LanGuardPolicy; label: string }[]>(() => [
  { id: 'public_only', label: tr('仅公用网络防护') },
  { id: 'trusted_only', label: tr('仅信任网络允许') },
])

const statusBadge = computed(() => {
  if (!settings.value.enabled) return undefined
  if (status.value.narrowed) return tr('已收窄至本机')
  if (status.value.trust_state === 'trusted') return tr('受信任网络')
  return tr('待确认')
})

const description = computed(() => {
  if (!settings.value.enabled) {
    return tr('在公用或未信任网络下自动将局域网端口收窄至本机')
  }
  return status.value.detail || (status.value.narrowed
    ? tr('已临时收窄至 127.0.0.1，回到信任网络后自动恢复')
    : tr('当前网络受信任，维持原局域网共享设置'))
})

function cloneSettings(): LanGuardSettings {
  return JSON.parse(JSON.stringify(settings.value)) as LanGuardSettings
}

async function saveGuard(patch: Partial<LanGuardSettings>) {
  const next: LanGuardSettings = { ...cloneSettings(), ...patch }
  await store.setLanGuard(next)
}

const trustedSummary = computed(() => {
  const s = settings.value
  const total =
    s.trusted_ssids.length +
    s.trusted_gateways.length +
    s.trusted_cidrs.length +
    s.trusted_interfaces.length +
    s.trusted_dns_suffixes.length
  if (!total && !s.allow_private_and_domain) return tr('未配置信任条件')
  const parts: string[] = []
  if (total) parts.push(tr('{0} 项匹配条件', { 0: total }))
  if (isWindows.value && s.allow_private_and_domain) parts.push(tr('含专用/域网络'))
  return parts.join(' · ')
})

const editorOpen = ref(false)
const fillingCtx = ref(false)
const initialFormSnapshot = ref('')
const form = reactive({
  ssids: '',
  gateways: '',
  cidrs: '',
  interfaces: '',
  dnsSuffixes: '',
  allowPrivateAndDomain: false,
})
const snapshotForm = () => JSON.stringify(form)
const formDirty = computed(() => snapshotForm() !== initialFormSnapshot.value)

const splitTokens = (raw: string) =>
  Array.from(new Set(raw.split(/[\n,，;；]+/).map((item) => item.trim()).filter(Boolean)))

function openEditor() {
  const s = settings.value
  form.ssids = s.trusted_ssids.join('\n')
  form.gateways = s.trusted_gateways.join('\n')
  form.cidrs = s.trusted_cidrs.join('\n')
  form.interfaces = s.trusted_interfaces.join('\n')
  form.dnsSuffixes = s.trusted_dns_suffixes.join('\n')
  form.allowPrivateAndDomain = s.allow_private_and_domain
  initialFormSnapshot.value = snapshotForm()
  editorOpen.value = true
}

function appendUnique(existing: string, items: string[]): string {
  const merged = Array.from(new Set([...splitTokens(existing), ...items.filter(Boolean)]))
  return merged.join('\n')
}

async function fillCurrentNetwork() {
  if (fillingCtx.value) return
  fillingCtx.value = true
  try {
    const ctx = await store.fetchNetworkContext()
    if (!ctx) return
    if (ctx.ssid) form.ssids = appendUnique(form.ssids, [ctx.ssid])
    if (ctx.ipv4_gateways.length) form.gateways = appendUnique(form.gateways, ctx.ipv4_gateways)
    if (ctx.local_cidrs.length) form.cidrs = appendUnique(form.cidrs, ctx.local_cidrs)
    if (ctx.interface_names.length) form.interfaces = appendUnique(form.interfaces, ctx.interface_names)
    if (ctx.dns_suffixes.length) form.dnsSuffixes = appendUnique(form.dnsSuffixes, ctx.dns_suffixes)
  } finally {
    fillingCtx.value = false
  }
}

async function saveTrustedList() {
  await saveGuard({
    trusted_ssids: splitTokens(form.ssids),
    trusted_gateways: splitTokens(form.gateways),
    trusted_cidrs: splitTokens(form.cidrs),
    trusted_interfaces: splitTokens(form.interfaces),
    trusted_dns_suffixes: splitTokens(form.dnsSuffixes),
    allow_private_and_domain: form.allowPrivateAndDomain,
  })
  editorOpen.value = false
}

onMounted(() => {
  void store.refreshLanGuard()
})
</script>

<template>
  <div class="sgroup-part" data-testid="lan-guard-section">
    <SettingsRow
      :title="tr('局域网暴露防护')"
      :description="description"
      :badge="statusBadge"
      setting="lan-guard"
      data-testid="lan-guard-row"
    >
      <Toggle
        :model-value="settings.enabled"
        :busy="busy"
        :label="tr('局域网暴露防护')"
        data-testid="lan-guard-toggle"
        @update:model-value="(on) => saveGuard({ enabled: on })"
      />
    </SettingsRow>

    <template v-if="settings.enabled">
      <SettingsRow
        nested
        :title="tr('防护策略')"
        :description="settings.policy === 'public_only'
          ? tr('检测到公用网络或启动尚未确认信任态时自动收窄')
          : tr('仅在命中下方信任网络条件时开放局域网共享')"
        :stacked="compact"
        data-testid="lan-guard-policy-row"
      >
        <Segmented
          :model-value="settings.policy"
          :options="POLICIES"
          size="sm"
          :disabled="busy"
          :label="tr('防护策略')"
          data-testid="lan-guard-policy"
          @update:model-value="(policy) => saveGuard({ policy })"
        />
      </SettingsRow>

      <SettingsRow
        v-if="settings.policy === 'trusted_only'"
        nav
        nested
        :title="tr('信任网络条件')"
        :value="trustedSummary"
        data-testid="lan-guard-trusted-open"
        @open="openEditor"
      />
    </template>

    <EditorDialog
      :open="editorOpen"
      :title="tr('配置局域网信任网络')"
      :subtitle="tr('满足任一条件即视为受信任网络，可恢复已保存的局域网共享监听')"
      wide
      :dirty="formDirty"
      :saving="busy"
      save-testid="lan-guard-trusted-save"
      @save="saveTrustedList"
      @close="editorOpen = false"
    >
      <div class="form-stack" data-testid="lan-guard-trusted-dialog">
        <div class="lg-ctx-bar">
          <span class="muted small">{{ tr('可一键填入当前实时网络上下文') }}</span>
          <button
            type="button"
            class="btn sm tonal"
            :disabled="fillingCtx"
            data-testid="lan-guard-fill-current"
            @click="fillCurrentNetwork"
          >
            <Icon name="plus" :size="13" />{{ tr('填入当前网络') }}
          </button>
        </div>

        <label class="field">
          <span>{{ tr('受信任 Wi-Fi（SSID，每行一个）') }}</span>
          <textarea v-model="form.ssids" class="input mono" rows="2" placeholder="Home-5G" data-testid="lan-guard-ssids" />
        </label>
        <div class="form-grid">
          <label class="field">
            <span>{{ tr('IPv4 默认网关（每行一个）') }}</span>
            <textarea v-model="form.gateways" class="input mono" rows="2" placeholder="192.168.1.1" data-testid="lan-guard-gateways" />
          </label>
          <label class="field">
            <span>{{ tr('本地子网 CIDR（每行一个）') }}</span>
            <textarea v-model="form.cidrs" class="input mono" rows="2" placeholder="192.168.1.0/24" data-testid="lan-guard-cidrs" />
          </label>
        </div>
        <div class="form-grid">
          <label class="field">
            <span>{{ tr('网卡 / VPN 名称（每行一个）') }}</span>
            <textarea v-model="form.interfaces" class="input mono" rows="2" placeholder="WLAN" data-testid="lan-guard-interfaces" />
          </label>
          <label class="field">
            <span>{{ tr('DNS 后缀（每行一个）') }}</span>
            <textarea v-model="form.dnsSuffixes" class="input mono" rows="2" placeholder="home.local" data-testid="lan-guard-dns-suffixes" />
          </label>
        </div>
        <label v-if="isWindows" class="lg-check">
          <input v-model="form.allowPrivateAndDomain" type="checkbox" data-testid="lan-guard-win-private" />
          <span>{{ tr('自动信任 Windows 专用网络与域网络') }}</span>
        </label>
      </div>
    </EditorDialog>
  </div>
</template>

<style scoped>
.lg-ctx-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.lg-check {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--text-sm);
  color: var(--text);
  cursor: pointer;
}
</style>
