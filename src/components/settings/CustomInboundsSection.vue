<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import Icon from '../Icon.vue'
import Menu, { type MenuItem } from '../Menu.vue'
import Segmented from '../Segmented.vue'
import SelectField, { type SelectOption } from '../SelectField.vue'
import Toggle from '../Toggle.vue'
import EditorDialog from './EditorDialog.vue'
import SettingsRow from './SettingsRow.vue'
import SettingsSection from './SettingsSection.vue'
import { tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'
import { useServerMode } from '../../lib/webSession'
import type {
  CustomInbound,
  CustomInboundProtocol,
  CustomInboundTargetType,
  FirewallDriftReport,
} from '../../lib/types'

defineProps<{ compact?: boolean }>()
const store = useStore()
const serverMode = useServerMode()

const snap = computed(() => store.snapshot.value)
const inbounds = computed<CustomInbound[]>(() => snap.value.settings.custom_inbounds ?? [])
const enabledCount = computed(() => inbounds.value.filter((item) => item.enabled).length)
const busy = computed(() => Boolean(store.busy.customInbounds || store.busy.settings))
const isWindowsDesktop = computed(() => store.isWindows.value && !snap.value.packet_tunnel && !serverMode.value)
const lanNarrowed = computed(() => store.lanGuard.value.status.narrowed)
const hasLanInbound = computed(() => inbounds.value.some((item) => item.enabled && item.allow_lan))
const mixedPort = computed(() => snap.value.mixed_port ?? snap.value.settings.mixed_port ?? snap.value.config_values.mixed_port ?? 7890)
const wslPort = computed(() => (snap.value.settings.wsl_proxy?.enabled ? snap.value.settings.wsl_proxy.port : null))

const firewallDrift = ref<FirewallDriftReport | null>(null)
const firewallBusy = ref(false)

const openMenuId = ref<string | null>(null)
const menuAnchors = new Map<string, HTMLElement>()
function setMenuAnchor(id: string, el: unknown) {
  if (el instanceof HTMLElement) menuAnchors.set(id, el)
  else menuAnchors.delete(id)
}

function inboundMenuItems(): MenuItem[] {
  return [
    { id: 'copy', label: tr('复制代理地址'), icon: 'copy' },
    { id: 'edit', label: tr('编辑'), icon: 'edit', testId: 'custom-inbound-edit', disabled: busy.value },
    { id: 'delete', label: tr('删除'), icon: 'trash', danger: true, testId: 'custom-inbound-delete', disabled: busy.value },
  ]
}

function onInboundMenuSelect(entry: CustomInbound, item: MenuItem) {
  openMenuId.value = null
  if (item.id === 'copy') void copyInboundUrl(entry)
  else if (item.id === 'edit') openEdit(entry)
  else if (item.id === 'delete') void removeInbound(entry.id)
}

async function checkFirewallDrift() {
  if (!isWindowsDesktop.value || !hasLanInbound.value) {
    firewallDrift.value = null
    return
  }
  try {
    firewallDrift.value = await store.detectInboundFirewallDrift()
  } catch {
    firewallDrift.value = null
  }
}

async function syncFirewall() {
  if (!isWindowsDesktop.value || firewallBusy.value) return
  firewallBusy.value = true
  try {
    await store.syncInboundFirewall()
    await checkFirewallDrift()
  } finally {
    firewallBusy.value = false
  }
}

onMounted(() => {
  if (isWindowsDesktop.value) void checkFirewallDrift()
})

watch(
  () => [isWindowsDesktop.value, inbounds.value.length, hasLanInbound.value] as const,
  ([win]) => {
    if (win) void checkFirewallDrift()
  },
)

const PROTOCOLS: { id: CustomInboundProtocol; label: string }[] = [
  { id: 'mixed', label: 'Mixed' },
  { id: 'socks5', label: 'SOCKS5' },
  { id: 'http', label: 'HTTP' },
]

const TARGET_TYPES = computed(() => [
  { value: 'default', label: tr('跟随默认分流') },
  { value: 'group', label: tr('指定策略组') },
  { value: 'node', label: tr('指定具体节点') },
  { value: 'direct', label: tr('直连') },
])

const groupOptions = computed<SelectOption[]>(() => {
  const list: SelectOption[] = store.nodeCatalog.value
    .filter((g) => !g.hidden && g.name !== 'GLOBAL')
    .map((g) => ({
      value: g.name,
      label: g.name,
      hint: g.now || undefined,
      groupName: g.name,
      groupIcon: g.icon,
      groupType: g.group_type,
    }))
  const cur = form.target.trim()
  if (form.target_type === 'group' && cur && !list.some((o) => o.value === cur)) {
    list.unshift({ value: cur, label: cur })
  }
  return list
})

const nodeOptions = computed<SelectOption[]>(() => {
  const seen = new Set<string>()
  const list: SelectOption[] = []
  for (const g of store.nodeCatalog.value) {
    for (const n of g.nodes) {
      if (n.name && !['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS'].includes(n.name) && !seen.has(n.name)) {
        seen.add(n.name)
        list.push({ value: n.name, label: n.name, hint: n.node_type || undefined })
      }
    }
  }
  const cur = form.target.trim()
  if (form.target_type === 'node' && cur && !seen.has(cur)) {
    list.unshift({ value: cur, label: cur })
  }
  return list
})

const targetSelectOptions = computed<SelectOption[]>(() =>
  form.target_type === 'group' ? groupOptions.value : nodeOptions.value,
)

function protocolLabel(proto: CustomInboundProtocol): string {
  if (proto === 'socks5') return 'SOCKS5'
  if (proto === 'http') return 'HTTP'
  return 'Mixed'
}

function targetLabel(item: CustomInbound): string {
  if (item.target_type === 'direct') return tr('直连')
  if (item.target_type === 'group') return item.target ? tr('策略组：{0}', { 0: item.target }) : tr('默认分流')
  if (item.target_type === 'node') return item.target ? tr('节点：{0}', { 0: item.target }) : tr('默认分流')
  return tr('默认分流')
}

function effectiveListen(item: CustomInbound): string {
  if (!item.allow_lan) return '127.0.0.1'
  if (lanNarrowed.value) return '127.0.0.1'
  return item.listen?.trim() || '0.0.0.0'
}

function proxyUrlForCopy(item: CustomInbound): string {
  const scheme = item.protocol === 'socks5' ? 'socks5' : 'http'
  const host = item.allow_lan && !lanNarrowed.value && item.listen && item.listen !== '0.0.0.0'
    ? item.listen
    : '127.0.0.1'
  return `${scheme}://${host}:${item.port}`
}

async function copyInboundUrl(item: CustomInbound) {
  await store.copyText(proxyUrlForCopy(item), tr('已复制本地入口代理地址'))
}

async function toggleInbound(id: string, enabled: boolean) {
  const next = inbounds.value.map((item) => (item.id === id ? { ...item, enabled } : item))
  await store.setCustomInbounds(next)
}

async function removeInbound(id: string) {
  const next = inbounds.value.filter((item) => item.id !== id)
  await store.setCustomInbounds(next)
}

// ── Editor dialog
const editorOpen = ref(false)
const editingId = ref<string | null>(null)
const advancedOpen = ref(false)
const showPassword = ref(false)
const formError = ref<string | null>(null)
const initialFormSnapshot = ref('')
const form = reactive({
  id: '',
  name: '',
  enabled: true,
  protocol: 'mixed' as CustomInboundProtocol,
  portText: '7891',
  allow_lan: false,
  username: '',
  password: '',
  udp: true,
  bypass_lan: true,
  target_type: 'default' as CustomInboundTargetType,
  target: '',
  fail_closed: true,
})
const snapshotForm = () => JSON.stringify(form)
const formDirty = computed(() => snapshotForm() !== initialFormSnapshot.value)

const advancedCustomCount = computed(() => {
  let count = 0
  if (form.username.trim() || form.password) count += 1
  if (form.allow_lan) count += 1
  if (!form.udp) count += 1
  if (!form.bypass_lan) count += 1
  if (!form.fail_closed) count += 1
  return count
})

function nextAvailablePort(): number {
  const used = new Set<number>([mixedPort.value])
  if (wslPort.value) used.add(wslPort.value)
  for (const item of inbounds.value) used.add(item.port)
  let candidate = mixedPort.value + 1
  if (candidate < 1024 || candidate > 65500) candidate = 7891
  while (used.has(candidate) && candidate < 65535) candidate += 1
  return candidate
}

function openCreate() {
  if (inbounds.value.length >= 16) {
    store.toast(tr('最多支持 16 个自定义本地入口'), 'error')
    return
  }
  editingId.value = null
  showPassword.value = false
  formError.value = null
  form.id = `inbound-${Date.now().toString(36)}`
  form.name = ''
  form.enabled = true
  form.protocol = 'mixed'
  form.portText = String(nextAvailablePort())
  form.allow_lan = false
  form.username = ''
  form.password = ''
  form.udp = true
  form.bypass_lan = true
  form.target_type = 'default'
  form.target = ''
  form.fail_closed = true
  advancedOpen.value = false
  initialFormSnapshot.value = snapshotForm()
  editorOpen.value = true
}

function openEdit(item: CustomInbound) {
  editingId.value = item.id
  showPassword.value = false
  formError.value = null
  form.id = item.id
  form.name = item.name
  form.enabled = item.enabled
  form.protocol = item.protocol
  form.portText = String(item.port)
  form.allow_lan = item.allow_lan
  form.username = item.username ?? ''
  form.password = item.password ?? ''
  form.udp = item.udp
  form.bypass_lan = item.bypass_lan
  form.target_type = item.target_type
  form.target = item.target ?? ''
  form.fail_closed = item.fail_closed
  advancedOpen.value = advancedCustomCount.value > 0
  initialFormSnapshot.value = snapshotForm()
  editorOpen.value = true
}

async function saveInbound() {
  formError.value = null
  const name = form.name.trim()
  if (!name) {
    formError.value = tr('请输入本地入口名称')
    return
  }
  const rawPort = form.portText.trim()
  const port = Number(rawPort)
  if (!/^\d+$/.test(rawPort) || !Number.isInteger(port) || port < 1 || port > 65535) {
    formError.value = tr('监听端口必须是 1–65535 之间的整数')
    return
  }
  if (port === mixedPort.value) {
    formError.value = tr('端口 {0} 与主混合端口冲突，请换用其他端口', { 0: port })
    return
  }
  if (wslPort.value && port === wslPort.value) {
    formError.value = tr('端口 {0} 与 WSL 2 代理端口冲突，请换用其他端口', { 0: port })
    return
  }
  const dupPort = inbounds.value.find((item) => item.id !== editingId.value && item.port === port)
  if (dupPort) {
    formError.value = tr('端口 {0} 已被入口「{1}」占用', { 0: port, 1: dupPort.name })
    return
  }
  const dupName = inbounds.value.find(
    (item) => item.id !== editingId.value && item.name.toLowerCase() === name.toLowerCase(),
  )
  if (dupName) {
    formError.value = tr('入口名称「{0}」已存在', { 0: name })
    return
  }
  const user = form.username.trim()
  const pass = form.password
  if (Boolean(user) !== Boolean(pass)) {
    formError.value = tr('用户名和密码需要同时填写；都留空则不需要认证')
    return
  }
  if (/[\s:]/.test(user) || /\s/.test(pass)) {
    formError.value = tr('用户名不能含空格或冒号，密码不能含空格')
    return
  }
  if ((form.target_type === 'group' || form.target_type === 'node') && !form.target.trim()) {
    formError.value = tr('请选择或填写固定出站目标')
    return
  }

  const nextItem: CustomInbound = {
    id: editingId.value ?? form.id,
    name,
    enabled: form.enabled,
    protocol: form.protocol,
    port,
    allow_lan: form.allow_lan,
    listen: form.allow_lan ? '0.0.0.0' : '127.0.0.1',
    username: user || null,
    password: pass || null,
    udp: form.udp,
    bypass_lan: form.bypass_lan,
    target_type: form.target_type,
    target: form.target_type === 'group' || form.target_type === 'node' ? form.target.trim() : null,
    fail_closed: form.fail_closed,
  }

  const nextList = [...inbounds.value]
  if (editingId.value) {
    const idx = nextList.findIndex((item) => item.id === editingId.value)
    if (idx >= 0) nextList[idx] = nextItem
    else nextList.push(nextItem)
  } else {
    nextList.push(nextItem)
  }

  const saved = await store.setCustomInbounds(nextList)
  if (saved) {
    editorOpen.value = false
    if (isWindowsDesktop.value) void checkFirewallDrift()
  }
}
</script>

<template>
  <SettingsSection :title="tr('自定义本地入口')" data-testid="custom-inbounds-section">
    <SettingsRow
      :title="tr('多本地代理入口')"
      :description="inbounds.length
        ? tr('已启用 {0} / {1} 个独立入口', { 0: enabledCount, 1: inbounds.length })
        : tr('按需添加独立端口并绑定不同出站目标')"
      setting="custom-inbounds"
      :stacked="compact"
      data-testid="custom-inbounds-row"
    >
      <template #below>
        <p v-if="lanNarrowed && hasLanInbound" class="ci-note warn small" role="status" data-testid="custom-inbounds-narrowed">
          <Icon name="shield" :size="13" />
          <span>{{ tr('局域网暴露防护生效中：开放局域网的自定义入口已临时收窄至 127.0.0.1，原配置未改动') }}</span>
        </p>
        <div
          v-if="isWindowsDesktop && hasLanInbound && firewallDrift && !firewallDrift.in_sync"
          class="ci-drift-bar small"
          role="status"
          data-testid="custom-inbounds-firewall-drift"
        >
          <span class="ci-note warn">
            <Icon name="alert" :size="13" />
            <span>{{ tr('检测到 Windows 防火墙入站规则漂移（缺失 {0} / 过期 {1}）', { 0: firewallDrift.missing.length, 1: firewallDrift.stale.length }) }}</span>
          </span>
          <button
            type="button"
            class="btn sm"
            :disabled="firewallBusy"
            data-testid="custom-inbounds-firewall-sync"
            @click="syncFirewall"
          >
            {{ tr('同步防火墙') }}
          </button>
        </div>
      </template>
      <button
        type="button"
        class="btn sm tonal"
        :disabled="busy || inbounds.length >= 16"
        data-testid="custom-inbound-add"
        @click="openCreate"
      >
        <Icon name="plus" :size="14" />{{ tr('添加入口') }}
      </button>
    </SettingsRow>

    <div
      v-for="item in inbounds"
      :key="item.id"
      class="srow ci-item"
      :class="{ disabled: !item.enabled }"
      data-testid="custom-inbound-item"
      :data-inbound-id="item.id"
    >
      <div class="srow-main min0">
        <div class="ci-item-head">
          <span class="srow-title">{{ item.name }}</span>
          <button
            type="button"
            class="ci-endpoint-btn mono"
            :title="tr('复制代理地址')"
            :aria-label="tr('复制代理地址')"
            data-testid="custom-inbound-copy"
            @click="copyInboundUrl(item)"
          >
            <span>{{ effectiveListen(item) }}:{{ item.port }}</span>
            <Icon name="copy" :size="12" />
          </button>
          <span v-if="item.allow_lan && lanNarrowed" class="ci-tag warn">{{ tr('已收窄') }}</span>
          <span v-if="item.username" class="ci-tag" data-testid="custom-inbound-auth-badge">{{ tr('需认证') }}</span>
        </div>
        <div class="srow-desc">
          {{ protocolLabel(item.protocol) }} · {{ targetLabel(item) }}
          <span v-if="item.allow_lan && !lanNarrowed"> · {{ tr('局域网') }}</span>
        </div>
      </div>
      <div class="ci-item-actions">
        <Toggle
          :model-value="item.enabled"
          :disabled="busy"
          :label="item.name"
          data-testid="custom-inbound-toggle"
          @update:model-value="(on) => toggleInbound(item.id, on)"
        />
        <div :ref="(el) => setMenuAnchor(item.id, el)" class="menu-anchor">
          <button
            type="button"
            class="icon-btn sm menu-trigger"
            :disabled="busy"
            :title="tr('更多操作')"
            :aria-label="tr('更多操作')"
            aria-haspopup="menu"
            :aria-expanded="openMenuId === item.id"
            data-testid="custom-inbound-more"
            @click="openMenuId = openMenuId === item.id ? null : item.id"
          >
            <Icon name="more" :size="15" />
          </button>
          <Menu
            :open="openMenuId === item.id"
            :items="inboundMenuItems()"
            :anchor="menuAnchors.get(item.id) ?? null"
            :label="item.name"
            @select="(choice) => onInboundMenuSelect(item, choice)"
            @close="openMenuId = null"
          />
        </div>
      </div>
    </div>

    <EditorDialog
      :open="editorOpen"
      :title="editingId ? tr('编辑自定义本地入口') : tr('新增自定义本地入口')"
      :subtitle="tr('端口与协议校验失败时将保持现有入口不断流')"
      wide
      :dirty="formDirty"
      :saving="busy"
      save-testid="custom-inbound-save"
      @save="saveInbound"
      @close="editorOpen = false"
    >
      <div class="form-stack" data-testid="custom-inbound-dialog">
        <div class="form-grid">
          <label class="field">
            <span>{{ tr('入口名称') }}</span>
            <input
              v-model="form.name"
              class="input"
              :placeholder="tr('例如：AI 开发专用')"
              data-testid="custom-inbound-name"
            />
          </label>
          <label class="field">
            <span>{{ tr('监听端口') }}</span>
            <input
              v-model="form.portText"
              class="input mono"
              inputmode="numeric"
              placeholder="7891"
              data-testid="custom-inbound-port"
            />
          </label>
        </div>

        <div class="field">
          <span>{{ tr('代理协议') }}</span>
          <Segmented
            v-model="form.protocol"
            :options="PROTOCOLS"
            size="sm"
            scrollable
            :label="tr('代理协议')"
            data-testid="custom-inbound-protocol"
          />
        </div>

        <div class="form-grid">
          <label class="field">
            <span>{{ tr('固定出站目标') }}</span>
            <SelectField
              :model-value="form.target_type"
              :options="TARGET_TYPES"
              :sheet="compact"
              :label="tr('固定出站目标')"
              data-testid="custom-inbound-target-type"
              @update:model-value="(v) => { form.target_type = String(v) as CustomInboundTargetType; form.target = '' }"
            />
          </label>
          <label v-if="form.target_type === 'group' || form.target_type === 'node'" class="field">
            <span>{{ form.target_type === 'group' ? tr('目标策略组') : tr('目标节点') }}</span>
            <SelectField
              :model-value="form.target"
              :options="targetSelectOptions"
              :sheet="compact"
              :node-names="form.target_type === 'node'"
              :label="form.target_type === 'group' ? tr('目标策略组') : tr('目标节点')"
              data-testid="custom-inbound-target"
              @update:model-value="(v) => { form.target = String(v) }"
            />
          </label>
        </div>

        <details
          class="ci-advanced-fold"
          :open="advancedOpen || undefined"
          data-testid="custom-inbound-advanced"
          @toggle="advancedOpen = ($event.target as HTMLDetailsElement).open"
        >
          <summary class="ci-advanced-summary">
            <span class="ci-advanced-title">
              {{ tr('高级选项') }}
              <span v-if="advancedCustomCount" class="small muted">
                · {{ tr('已自定义 {0} 项', { 0: advancedCustomCount }) }}
              </span>
            </span>
            <Icon :name="advancedOpen ? 'chevron-down' : 'chevron-right'" :size="14" class="muted" />
          </summary>

          <div class="ci-advanced-body">
            <div class="field">
              <span>{{ tr('可选认证（留空免认证）') }}</span>
              <div class="form-grid">
                <input
                  v-model="form.username"
                  class="input"
                  autocomplete="off"
                  spellcheck="false"
                  :placeholder="tr('用户名')"
                  data-testid="custom-inbound-user"
                />
                <div class="input-with-action">
                  <input
                    v-model="form.password"
                    class="input"
                    :type="showPassword ? 'text' : 'password'"
                    autocomplete="new-password"
                    :placeholder="tr('密码')"
                    data-testid="custom-inbound-pass"
                  />
                  <button
                    type="button"
                    class="icon-btn sm"
                    :aria-label="showPassword ? tr('隐藏密码') : tr('显示密码')"
                    @click="showPassword = !showPassword"
                  >
                    <Icon :name="showPassword ? 'eye-off' : 'eye'" :size="14" />
                  </button>
                </div>
              </div>
            </div>

            <div class="ci-toggle-list">
              <div class="ci-toggle-row">
                <span class="ci-toggle-label">{{ tr('允许局域网访问（Windows 自动同步防火墙）') }}</span>
                <Toggle
                  v-model="form.allow_lan"
                  :label="tr('允许局域网访问（Windows 自动同步防火墙）')"
                  data-testid="custom-inbound-allow-lan"
                />
              </div>
              <div class="ci-toggle-row">
                <span class="ci-toggle-label">{{ tr('允许 UDP 转发') }}</span>
                <Toggle
                  v-model="form.udp"
                  :label="tr('允许 UDP 转发')"
                  data-testid="custom-inbound-udp"
                />
              </div>
              <div class="ci-toggle-row">
                <span class="ci-toggle-label">{{ tr('局域网与私有地址直连绕过') }}</span>
                <Toggle
                  v-model="form.bypass_lan"
                  :label="tr('局域网与私有地址直连绕过')"
                  data-testid="custom-inbound-bypass-lan"
                />
              </div>
              <div class="ci-toggle-row">
                <span class="ci-toggle-label">{{ tr('目标失效时阻断') }}</span>
                <Toggle
                  v-model="form.fail_closed"
                  :label="tr('目标失效时阻断')"
                  data-testid="custom-inbound-fail-closed"
                />
              </div>
            </div>
          </div>
        </details>

        <p v-if="formError" class="field-error small" role="alert" data-testid="custom-inbound-error">
          <Icon name="alert" :size="13" /><span>{{ formError }}</span>
        </p>
      </div>
    </EditorDialog>
  </SettingsSection>
</template>

<style scoped>
.ci-item-actions {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.ci-item {
  gap: 10px;
}
.ci-item:has(.menu) {
  z-index: var(--z-menu);
}
.ci-item.disabled > .srow-main {
  opacity: 0.68;
}
.ci-item-head {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.ci-endpoint-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 6px;
  border-radius: var(--radius-xs);
  font-size: var(--text-sm);
  color: var(--text-2);
  background: var(--sunken);
  transition: color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
}
.ci-endpoint-btn:hover {
  color: var(--accent-ink);
  background: var(--accent-soft);
}
.ci-tag {
  font-size: var(--text-sm);
  font-weight: 540;
  color: var(--text-2);
}
.ci-tag.warn {
  color: var(--fair-ink);
}
.ci-note {
  display: inline-flex;
  align-items: flex-start;
  gap: 6px;
  margin: 6px 0 0;
}
.ci-note.warn {
  color: var(--fair-ink);
}
.ci-drift-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  margin-top: 6px;
}
.ci-advanced-fold {
  border-top: 1px solid var(--separator);
  padding-top: 10px;
}
.ci-advanced-summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  cursor: pointer;
  user-select: none;
  list-style: none;
  padding: 4px 0;
}
.ci-advanced-summary::-webkit-details-marker {
  display: none;
}
.ci-advanced-title {
  font-size: var(--text-md);
  font-weight: 560;
  color: var(--text);
}
.ci-advanced-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding-top: 12px;
}
.ci-toggle-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.ci-toggle-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.ci-toggle-label {
  font-size: var(--text-md);
  color: var(--text);
  line-height: 1.4;
}
</style>
