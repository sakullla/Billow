<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import Icon from '../Icon.vue'
import Segmented from '../Segmented.vue'
import Toggle from '../Toggle.vue'
import EditorDialog from './EditorDialog.vue'
import SettingsRow from './SettingsRow.vue'
import { tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'
import type { LanGuardPolicy, LanGuardSettings, NetworkContext } from '../../lib/types'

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
const liveContext = ref<NetworkContext | null>(null)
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

type TextFieldKey = 'ssids' | 'gateways' | 'cidrs' | 'interfaces' | 'dnsSuffixes'
interface LiveContextChip {
  field: TextFieldKey | 'winCategory'
  label: string
  value: string
  display: string
  clickable: boolean
}

function winCategoryLabel(cat: string): string {
  if (cat === 'public') return tr('公用网络')
  if (cat === 'private') return tr('专用网络')
  if (cat === 'domain') return tr('域网络')
  return cat
}

const liveContextItems = computed<LiveContextChip[]>(() => {
  const ctx = liveContext.value
  if (!ctx) return []
  const items: LiveContextChip[] = []
  if (ctx.ssid) {
    items.push({ field: 'ssids', label: 'Wi-Fi', value: ctx.ssid, display: ctx.ssid, clickable: true })
  }
  for (const gw of ctx.ipv4_gateways) {
    items.push({ field: 'gateways', label: tr('网关'), value: gw, display: gw, clickable: true })
  }
  for (const cidr of ctx.local_cidrs) {
    items.push({ field: 'cidrs', label: 'CIDR', value: cidr, display: cidr, clickable: true })
  }
  for (const iface of ctx.interface_names) {
    items.push({ field: 'interfaces', label: tr('网卡'), value: iface, display: iface, clickable: true })
  }
  for (const suffix of ctx.dns_suffixes) {
    items.push({ field: 'dnsSuffixes', label: 'DNS', value: suffix, display: suffix, clickable: true })
  }
  if (isWindows.value && ctx.windows_network_category) {
    const cat = ctx.windows_network_category
    items.push({
      field: 'winCategory',
      label: tr('网络类别'),
      value: cat,
      display: winCategoryLabel(cat),
      clickable: cat === 'private' || cat === 'domain',
    })
  }
  return items
})

function isContextItemFilled(item: LiveContextChip): boolean {
  if (item.field === 'winCategory') return item.clickable && form.allowPrivateAndDomain
  return splitTokens(form[item.field]).includes(item.value)
}

function toggleContextItem(item: LiveContextChip) {
  if (!item.clickable) return
  if (item.field === 'winCategory') {
    form.allowPrivateAndDomain = !form.allowPrivateAndDomain
    return
  }
  const existing = splitTokens(form[item.field])
  const next = existing.includes(item.value)
    ? existing.filter((v) => v !== item.value)
    : [...existing, item.value]
  form[item.field] = next.join('\n')
}

async function refreshLiveContext() {
  if (fillingCtx.value) return
  fillingCtx.value = true
  try {
    liveContext.value = await store.fetchNetworkContext()
  } catch {
    liveContext.value = null
  } finally {
    fillingCtx.value = false
  }
}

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
  void refreshLiveContext()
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
        <div class="lg-ctx-box small" data-testid="lan-guard-live-context">
          <div class="lg-ctx-bar">
            <span class="muted">
              {{ liveContextItems.length ? tr('点击下方任意检测项即可精准填入') : tr('暂未检测到可用网络上下文') }}
            </span>
            <button
              type="button"
              class="icon-btn xs"
              :disabled="fillingCtx"
              :title="tr('刷新当前网络状态')"
              :aria-label="tr('刷新当前网络状态')"
              data-testid="lan-guard-refresh-ctx"
              @click="refreshLiveContext"
            >
              <Icon name="refresh" :size="13" :class="{ spin: fillingCtx }" />
            </button>
          </div>
          <div v-if="liveContextItems.length" class="lg-ctx-chips">
            <button
              v-for="item in liveContextItems"
              :key="`${item.field}:${item.value}`"
              type="button"
              class="chip-btn lg-ctx-chip"
              :class="{ active: isContextItemFilled(item) }"
              :disabled="!item.clickable"
              :aria-pressed="item.clickable ? isContextItemFilled(item) : undefined"
              data-testid="lan-guard-ctx-chip"
              :data-ctx-field="item.field"
              :data-ctx-value="item.value"
              @click="toggleContextItem(item)"
            >
              <span class="muted">{{ item.label }}</span>
              <span class="mono">{{ item.display }}</span>
            </button>
          </div>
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
        <div v-if="isWindows" class="lg-toggle-row">
          <div class="grow">
            <div class="small strong">{{ tr('自动信任 Windows 专用网络与域网络') }}</div>
          </div>
          <Toggle
            :model-value="form.allowPrivateAndDomain"
            :label="tr('自动信任 Windows 专用网络与域网络')"
            data-testid="lan-guard-win-private"
            @update:model-value="(on) => { form.allowPrivateAndDomain = on }"
          />
        </div>
      </div>
    </EditorDialog>
  </div>
</template>

<style scoped>
.lg-ctx-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--radius-control);
  background: var(--sunken);
}
.lg-ctx-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.lg-ctx-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.lg-ctx-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.lg-toggle-row {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 4px 0;
}
</style>
