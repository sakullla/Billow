<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import {
  CLIENT_FINGERPRINTS,
  countPreservedExtras,
  defaultCustomNodeForm,
  defaultPortForProtocol,
  EMPTY_TAILSCALE_FIELD_ERRORS,
  emptyPreservedNested,
  hasTailscaleAdvancedValues,
  isServerlessProtocol,
  isSupportedFormProtocol,
  normalizeFormProtocol,
  parseCustomNodeYaml,
  parseTailscaleNodeMeta,
  PROTOCOL_OPTIONS,
  serializeCustomNodeForm,
  SS_CIPHERS,
  toSimpleProxyForm,
  TRANSPORT_NETWORKS,
  TUIC_CONGESTION_CONTROLLERS,
  TUIC_UDP_RELAY_MODES,
  uniqueCustomNodeName,
  validateCustomNodeForm,
  validateTailscaleFormFields,
  VLESS_FLOWS,
  VMESS_CIPHERS,
  type CustomNodeForm,
  type CustomNodeProtocol,
  type PreservedNestedBlocks,
  type TailscaleAuthMode,
} from '../lib/customNodeForm'
import { t, tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import {
  LANDING_GROUP_NAME,
  type CustomNode,
  type DialerTarget,
  type SaveCustomNodeInput,
} from '../lib/types'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import SelectField, { type SelectOption } from './SelectField.vue'
import Toggle from './Toggle.vue'
import YamlEditor from './YamlEditor.vue'

export interface TailscaleExitNodeOption {
  name: string
  dns_name?: string
  ips: readonly string[]
  online?: boolean
}

const props = defineProps<{
  open: boolean
  node: CustomNode | null
  compact?: boolean
  initialProtocol?: CustomNodeProtocol
  exitNodePeers?: readonly TailscaleExitNodeOption[]
}>()

const emit = defineEmits<{
  close: []
  saved: []
}>()

const store = useStore()
const mode = ref<'simple' | 'yaml'>('simple')
const enabled = ref(true)
const note = ref('')
const dialerChoice = ref('direct')
const fixedProxyName = ref('')
const fixedProxyManual = ref(false)
const showPassword = ref(false)
const showAuthKey = ref(false)
const submitAttempted = ref(false)
const error = ref<string | null>(null)
const discardOpen = ref(false)
const initialSnapshot = ref('')
const preservedExtraLines = ref<string[]>([])
const preservedExtraNested = ref<PreservedNestedBlocks>(emptyPreservedNested())

const MANUAL_FIXED_PROXY = '__manual__'

const advancedOpen = ref(false)

const form = ref<CustomNodeForm>(defaultCustomNodeForm('socks5'))
const yamlName = ref('')
const yamlText = ref('')

const hasSubscription = computed(() => store.snapshot.value.profiles.length > 0 && !store.customProfileActive.value)
const isChainedMode = computed(() => dialerChoice.value !== 'direct')
const canUseSimpleMode = computed(
  () => !props.node || isSupportedFormProtocol(props.node.protocol),
)
const extraFieldCount = computed(() =>
  countPreservedExtras(preservedExtraLines.value, preservedExtraNested.value),
)

const proto = computed<CustomNodeProtocol>(() => form.value.protocol)
const isTailscale = computed(() => isServerlessProtocol(proto.value))
const isRustEngine = computed(() => (store.snapshot.value.running_engine ?? store.displayedKernel.value.id) === 'rust')
const currentEngine = computed(() => (isRustEngine.value ? 'rust' : 'mihomo'))
const tsFieldErrors = computed(() =>
  isTailscale.value
    ? validateTailscaleFormFields(form.value, { engine: currentEngine.value })
    : EMPTY_TAILSCALE_FIELD_ERRORS,
)
/** Tailscale advanced options (control-url, state-dir, ephemeral, dialer) are progressively disclosed. */
const tsAdvancedWrap = computed(() => isTailscale.value && mode.value === 'simple')
const tsAdvancedSet = computed(() => {
  const items: string[] = []
  if (form.value.control_url.trim()) items.push('control-url')
  if (form.value.state_dir.trim()) items.push('state-dir')
  if (form.value.ephemeral) items.push('ephemeral')
  if (dialerChoice.value !== 'direct') items.push(tr('前置代理'))
  return items
})
function tsAdvancedNonDefault(): boolean {
  return hasTailscaleAdvancedValues(form.value) || dialerChoice.value !== 'direct'
}
function onAdvancedToggle(event: Event) {
  const target = event.target as HTMLElement | null
  if (target instanceof HTMLDetailsElement) advancedOpen.value = target.open
}
const otherCustomNodeNames = computed(() => {
  const selfId = props.node?.id ?? null
  return store.customNodes.value.nodes.filter((item) => item.id !== selfId).map((item) => item.name)
})
/** Name used when the Tailscale name field is left blank; never collides with existing custom nodes. */
const suggestedTailscaleName = computed(() =>
  uniqueCustomNodeName(form.value.hostname.trim() || 'Tailscale', otherCustomNodeNames.value),
)
function useAuthKeyMode() {
  form.value.auth_mode = 'key'
  error.value = null
}
const tsAuthModeOptions = computed((): readonly { id: TailscaleAuthMode; label: string }[] => [
  { id: 'browser', label: tr('浏览器交互授权') },
  { id: 'key', label: tr('入网密钥 (auth-key)') },
])
const availableExitPeers = computed<readonly TailscaleExitNodeOption[]>(() => {
  if (props.exitNodePeers && props.exitNodePeers.length > 0) {
    return props.exitNodePeers
  }
  if (!isTailscale.value) return []
  const nodeName = props.node?.name?.trim() || form.value.name.trim()
  if (!nodeName) return []
  const status = store.tailscaleStatuses.value[nodeName]
  if (!status) return []
  return status.peers
    .filter((peer) => peer.is_exit_node)
    .map((peer) => ({
      name: peer.name,
      dns_name: peer.dns_name || undefined,
      ips: peer.ips,
      online: peer.online,
    }))
})
const supportsAuthUserPass = computed(() => proto.value === 'socks5' || proto.value === 'http')
const supportsPassword = computed(() =>
  ['socks5', 'http', 'ss', 'trojan', 'hysteria2', 'tuic', 'anytls'].includes(proto.value),
)
const supportsUuid = computed(() => ['vmess', 'vless', 'tuic'].includes(proto.value))
const supportsCipher = computed(() => proto.value === 'ss' || proto.value === 'vmess')
const supportsTlsToggle = computed(() => ['socks5', 'http', 'vmess', 'vless'].includes(proto.value))
const tlsAlwaysOn = computed(() => ['trojan', 'hysteria2', 'tuic', 'anytls'].includes(proto.value))
const supportsSni = computed(() => ['trojan', 'vmess', 'vless', 'hysteria2', 'tuic', 'anytls'].includes(proto.value))
const supportsFingerprint = computed(() => ['trojan', 'vmess', 'vless', 'anytls'].includes(proto.value))
const supportsAlpn = computed(() => ['trojan', 'vless', 'hysteria2', 'tuic', 'anytls'].includes(proto.value))
const supportsTransport = computed(() => ['trojan', 'vmess', 'vless'].includes(proto.value))
const supportsUdp = computed(() => ['socks5', 'ss', 'trojan', 'vmess', 'vless', 'anytls', 'tailscale'].includes(proto.value))
const showTlsFields = computed(() => tlsAlwaysOn.value || form.value.tls)

const cipherOptions = computed<SelectOption[]>(() => {
  const list = proto.value === 'vmess' ? VMESS_CIPHERS : SS_CIPHERS
  const opts: SelectOption[] = list.map((c) => ({ value: c, label: c }))
  const current = form.value.cipher.trim()
  if (current && !list.includes(current as never)) {
    opts.unshift({ value: current, label: current })
  }
  return opts
})

const flowOptions = computed<SelectOption[]>(() => {
  const opts: SelectOption[] = VLESS_FLOWS.map((f) => ({ value: f, label: f || tr('无') }))
  const current = form.value.flow.trim()
  if (current && !VLESS_FLOWS.includes(current as never)) {
    opts.push({ value: current, label: current })
  }
  return opts
})

const transportOptions = computed<SelectOption[]>(() => {
  const opts: SelectOption[] = TRANSPORT_NETWORKS.map((n) => ({ value: n, label: n.toUpperCase() }))
  const current = form.value.network.trim().toLowerCase()
  if (current && !TRANSPORT_NETWORKS.includes(current as never)) {
    opts.push({ value: current, label: current.toUpperCase() })
  }
  return opts
})

const fingerprintOptions = computed<SelectOption[]>(() => {
  const opts: SelectOption[] = CLIENT_FINGERPRINTS.map((fp) => ({ value: fp, label: fp || tr('默认') }))
  const current = form.value.client_fingerprint.trim()
  if (current && !CLIENT_FINGERPRINTS.includes(current as never)) {
    opts.push({ value: current, label: current })
  }
  return opts
})

const tuicCongestionOptions: SelectOption[] = TUIC_CONGESTION_CONTROLLERS.map((c) => ({ value: c, label: c }))
const tuicUdpRelayOptions: SelectOption[] = TUIC_UDP_RELAY_MODES.map((m) => ({ value: m, label: m }))
const obfsOptions = computed<SelectOption[]>(() => [
  { value: '', label: tr('无') },
  { value: 'salamander', label: 'salamander' },
])

function onProtocolChange(value: string | number) {
  const next = normalizeFormProtocol(String(value))
  if (!next || next === form.value.protocol) return
  const prev = form.value.protocol
  const prevDefaultPort = defaultPortForProtocol(prev)
  form.value.protocol = next
  if (Number(form.value.port) === prevDefaultPort) {
    form.value.port = defaultPortForProtocol(next)
  }
  if (['trojan', 'vless', 'hysteria2', 'tuic', 'anytls'].includes(next)) {
    form.value.tls = true
  } else if (['socks5', 'http', 'ss'].includes(next) && ['trojan', 'vless', 'hysteria2', 'tuic', 'anytls'].includes(prev)) {
    form.value.tls = false
  }
  if (next === 'ss' && (!form.value.cipher || VMESS_CIPHERS.includes(form.value.cipher as never))) {
    form.value.cipher = 'aes-256-gcm'
  } else if (next === 'vmess' && (!form.value.cipher || SS_CIPHERS.includes(form.value.cipher as never))) {
    form.value.cipher = 'auto'
  }
  if (next === 'tailscale' && !props.node && dialerChoice.value === 'profile_group:') {
    dialerChoice.value = 'direct'
  }
  submitAttempted.value = false
  error.value = null
}

const knownNames = store.catalogNames

const fixedProxyOptions = computed<SelectOption[]>(() => {
  const seen = new Set<string>()
  const options: SelectOption[] = []
  for (const group of store.nodeCatalog.value) {
    if (group.hidden || group.name === LANDING_GROUP_NAME || seen.has(group.name)) continue
    seen.add(group.name)
    options.push({
      value: group.name,
      label: group.name,
      hint: tr('代理组'),
      groupIcon: group.icon,
      groupType: group.group_type || 'select',
    })
  }
  for (const group of store.nodeCatalog.value) {
    for (const node of group.nodes) {
      if (!node.name || seen.has(node.name)) continue
      seen.add(node.name)
      options.push({
        value: node.name,
        label: node.name,
        hint: node.node_type || undefined,
        icon: 'globe',
      })
    }
  }
  const current = fixedProxyName.value.trim()
  if (current && !seen.has(current)) {
    options.unshift({ value: current, label: current, hint: tr('当前值'), icon: 'locate' })
  }
  options.push({ value: MANUAL_FIXED_PROXY, label: tr('手动输入名称…'), icon: 'edit' })
  return options
})

const hasFixedProxyCatalog = computed(() => fixedProxyOptions.value.length > 1)

function onFixedProxySelect(value: string | number) {
  const next = String(value)
  error.value = null
  if (next === MANUAL_FIXED_PROXY) {
    fixedProxyManual.value = true
    return
  }
  fixedProxyManual.value = false
  fixedProxyName.value = next
}

const modalSubtitle = computed(() => {
  if (!props.node) return tr('填写主流协议参数或直接粘贴单节点 YAML')
  const p = props.node.protocol.toUpperCase()
  if (props.node.protocol.toLowerCase() === 'tailscale') {
    const meta = parseTailscaleNodeMeta(props.node.raw_yaml, props.node.name)
    const parts = [p]
    if (meta.hostname) parts.push(meta.hostname)
    if (meta.controlHost) parts.push(meta.controlHost)
    return parts.join(' · ')
  }
  let server = ''
  let port = ''
  for (const line of props.node.raw_yaml.split(/\r?\n/)) {
    const trimmed = line.trim().replace(/^-\s+/, '')
    if (!trimmed || trimmed.startsWith('#')) continue
    const idx = trimmed.indexOf(':')
    if (idx <= 0) continue
    const key = trimmed.slice(0, idx).trim()
    const val = trimmed.slice(idx + 1).trim().replace(/^['"]|['"]$/g, '')
    if (key === 'server' && !server) server = val
    else if (key === 'port' && !port) port = val
    if (server && port) break
  }
  return server ? `${p} · ${port ? `${server}:${port}` : server}` : p
})

function selectRouteMode(routeMode: 'chain' | 'direct') {
  error.value = null
  if (routeMode === 'direct') {
    dialerChoice.value = 'direct'
  } else if (dialerChoice.value === 'direct') {
    dialerChoice.value = 'profile_group:'
  }
}

const modeOptions = computed((): readonly { id: 'simple' | 'yaml'; label: string }[] => [
  { id: 'simple', label: tr('可视化表单') },
  { id: 'yaml', label: t('customNodes.yamlEdit') },
])

const dialerOptions = computed<SelectOption[]>(() => {
  const options: SelectOption[] = hasSubscription.value
    ? [
        { value: 'profile_group:', label: t('customNodes.dialer.profileGroup'), icon: 'globe', hint: tr('推荐') },
        { value: 'direct', label: t('customNodes.dialer.direct'), icon: 'zap' },
      ]
    : [
        { value: 'direct', label: t('customNodes.dialer.direct'), icon: 'zap', hint: tr('推荐') },
        { value: 'profile_group:', label: t('customNodes.dialer.profileGroup'), icon: 'globe' },
      ]
  for (const group of store.nodeCatalog.value) {
    if (group.kind === 'manual' && !group.hidden && group.name !== LANDING_GROUP_NAME) {
      options.push({
        value: `profile_group:${group.name}`,
        label: group.name,
        hint: group.now || undefined,
        groupIcon: group.icon,
        groupType: group.group_type || 'select',
      })
    }
  }
  const selfId = props.node?.id ?? null
  for (const candidate of store.customNodes.value.nodes) {
    if (candidate.id === selfId) continue
    options.push({
      value: `custom_node:${candidate.id}`,
      label: candidate.enabled
        ? candidate.name
        : `${candidate.name}（${tr('已停用')}）`,
      hint: tr('自建'),
      icon: 'layers',
    })
  }
  const current = dialerChoice.value
  if (current && current !== 'fixed_proxy' && !options.some((item) => item.value === current)) {
    if (current.startsWith('custom_node:')) {
      const missingId = current.slice('custom_node:'.length)
      options.push({
        value: current,
        label: tr('经自建节点「{0}」中转（已删除）', { 0: missingId }),
        icon: 'alert',
      })
    } else if (current.startsWith('profile_group:')) {
      const missingGroup = current.slice('profile_group:'.length).trim()
      if (missingGroup) {
        options.push({
          value: current,
          label: tr('通过订阅组「{0}」中转（当前订阅不存在）', { 0: missingGroup }),
          icon: 'alert',
        })
      }
    }
  }
  options.push({ value: 'fixed_proxy', label: tr('指定订阅节点名…'), icon: 'locate' })
  return options
})

const dialerWarning = computed(() => {
  const current = dialerChoice.value
  if (current.startsWith('custom_node:')) {
    const id = current.slice('custom_node:'.length)
    const node = store.customNodes.value.nodes.find((item) => item.id === id)
    if (!node) return tr('当前前置自建节点已删除，请重新选择中转方式')
    if (!node.enabled) return tr('当前前置自建节点「{0}」已停用，链路暂不可用', { 0: node.name })
  } else if (current.startsWith('profile_group:')) {
    const group = current.slice('profile_group:'.length).trim()
    if (
      group &&
      !store.nodeCatalog.value.some(
        (item) => item.kind === 'manual' && !item.hidden && item.name === group,
      )
    ) {
      return tr('当前订阅中未找到代理组「{0}」，请确认或重新选择', { 0: group })
    }
  }
  return null
})

function switchEditMode(next: 'simple' | 'yaml') {
  if (next === mode.value) return
  error.value = null
  if (next === 'yaml') {
    const hasFormContent = Boolean(
      form.value.name.trim() ||
        form.value.server.trim() ||
        form.value.username.trim() ||
        form.value.password ||
        form.value.uuid.trim() ||
        form.value.protocol === 'tailscale' ||
        form.value.hostname.trim() ||
        form.value.auth_key.trim() ||
        form.value.control_url.trim() ||
        form.value.exit_node.trim() ||
        form.value.state_dir.trim() ||
        extraFieldCount.value > 0,
    )
    if (hasFormContent) {
      yamlName.value = form.value.name
      yamlText.value = serializeCustomNodeForm(
        form.value,
        preservedExtraLines.value,
        preservedExtraNested.value,
      )
    }
    mode.value = 'yaml'
    return
  }
  if (!yamlText.value.trim()) {
    preservedExtraLines.value = []
    preservedExtraNested.value = emptyPreservedNested()
    mode.value = 'simple'
    return
  }
  const parsed = parseCustomNodeYaml(yamlText.value, yamlName.value)
  if (!parsed.form) {
    error.value = tr('当前 YAML 不是表单支持的协议或缺少有效参数，请继续使用 YAML 编辑')
    return
  }
  form.value = parsed.form
  preservedExtraLines.value = parsed.extraLines
  preservedExtraNested.value = parsed.extraNested
  mode.value = 'simple'
  if (tsAdvancedNonDefault()) advancedOpen.value = true
}

function currentDraftSnapshot(): string {
  return JSON.stringify({
    mode: mode.value,
    enabled: enabled.value,
    note: note.value,
    dialerChoice: dialerChoice.value,
    fixedProxyName: fixedProxyName.value,
    form: form.value,
    yamlName: yamlName.value,
    yamlText: yamlText.value,
  })
}

const isDirty = computed(() => props.open && currentDraftSnapshot() !== initialSnapshot.value)

function beforeClose(): boolean {
  if (store.busy['customNodes:save']) return false
  if (isDirty.value) {
    discardOpen.value = true
    return false
  }
  return true
}

function requestClose() {
  if (store.busy['customNodes:save']) return
  if (isDirty.value) {
    discardOpen.value = true
    return
  }
  emit('close')
}

async function confirmDiscard() {
  discardOpen.value = false
  await nextTick()
  emit('close')
}

function encodeDialer(dialer: DialerTarget): { choice: string; fixedName: string } {
  if (dialer.kind === 'direct') return { choice: 'direct', fixedName: '' }
  if (dialer.kind === 'profile_group') {
    return { choice: `profile_group:${dialer.group ?? ''}`, fixedName: '' }
  }
  if (dialer.kind === 'custom_node') {
    return { choice: `custom_node:${dialer.id}`, fixedName: '' }
  }
  return { choice: 'fixed_proxy', fixedName: dialer.name }
}

function decodeDialer(): DialerTarget {
  const choice = dialerChoice.value
  if (choice === 'direct') return { kind: 'direct' }
  if (choice.startsWith('profile_group:')) {
    const group = choice.slice('profile_group:'.length).trim()
    return { kind: 'profile_group', group: group || null }
  }
  if (choice.startsWith('custom_node:')) {
    return { kind: 'custom_node', id: choice.slice('custom_node:'.length) }
  }
  if (choice === 'fixed_proxy') {
    return { kind: 'fixed_proxy', name: fixedProxyName.value.trim() }
  }
  return { kind: 'direct' }
}

watch(
  () => [props.open, props.node, props.initialProtocol] as const,
  ([open, node, initialProtocol]) => {
    if (!open) {
      discardOpen.value = false
      return
    }
    error.value = null
    discardOpen.value = false
    showPassword.value = false
    showAuthKey.value = false
    submitAttempted.value = false
    fixedProxyManual.value = false
    if (!node) {
      const startProto = initialProtocol ?? 'socks5'
      mode.value = 'simple'
      enabled.value = true
      note.value = ''
      dialerChoice.value = startProto === 'tailscale' ? 'direct' : hasSubscription.value ? 'profile_group:' : 'direct'
      fixedProxyName.value = ''
      preservedExtraLines.value = []
      preservedExtraNested.value = emptyPreservedNested()
      form.value = defaultCustomNodeForm(startProto, { engine: currentEngine.value })
      yamlName.value = ''
      yamlText.value = ''
      advancedOpen.value = false
      initialSnapshot.value = currentDraftSnapshot()
      return
    }
    enabled.value = node.enabled
    note.value = node.note
    const encoded = encodeDialer(node.dialer)
    dialerChoice.value = encoded.choice
    fixedProxyName.value = encoded.fixedName
    yamlName.value = node.name
    yamlText.value = node.raw_yaml
    const parsed = parseCustomNodeYaml(node.raw_yaml, node.name, node.protocol)
    if (parsed.form) {
      form.value = { ...parsed.form, name: node.name || parsed.form.name }
      preservedExtraLines.value = parsed.extraLines
      preservedExtraNested.value = parsed.extraNested
      mode.value = 'simple'
    } else {
      preservedExtraLines.value = []
      preservedExtraNested.value = emptyPreservedNested()
      form.value = defaultCustomNodeForm('socks5', { engine: currentEngine.value })
      form.value.name = node.name
      mode.value = 'yaml'
    }
    advancedOpen.value = tsAdvancedNonDefault()
    initialSnapshot.value = currentDraftSnapshot()
  },
  { immediate: true },
)

async function submit() {
  if (store.busy['customNodes:save']) return
  submitAttempted.value = true
  error.value = null
  const dialer = decodeDialer()
  if (dialer.kind === 'fixed_proxy' && !dialer.name) {
    error.value = tr('请填写中转节点或代理组名称')
    return
  }

  let input: SaveCustomNodeInput
  if (mode.value === 'simple') {
    const validationErr = validateCustomNodeForm(form.value, { engine: currentEngine.value })
    if (validationErr) {
      error.value = validationErr
      if (tsFieldErrors.value.control_url || tsFieldErrors.value.state_dir) advancedOpen.value = true
      return
    }
    const serverless = isServerlessProtocol(form.value.protocol)
    const server = serverless ? '' : form.value.server.trim()
    const port = serverless ? 0 : Number(form.value.port)
    const name = serverless
      ? form.value.name.trim() || suggestedTailscaleName.value
      : form.value.name.trim() || `${server}:${port}`
    const normalizedForm: CustomNodeForm = {
      ...form.value,
      name,
      server,
      port,
    }
    const simplePayload = extraFieldCount.value === 0 ? toSimpleProxyForm(normalizedForm) : null
    if (simplePayload) {
      input = {
        id: props.node?.id ?? null,
        name,
        enabled: enabled.value,
        note: note.value.trim(),
        dialer,
        simple: simplePayload,
        raw_yaml: null,
      }
    } else {
      input = {
        id: props.node?.id ?? null,
        name,
        enabled: enabled.value,
        note: note.value.trim(),
        dialer,
        simple: null,
        raw_yaml: serializeCustomNodeForm(
          normalizedForm,
          preservedExtraLines.value,
          preservedExtraNested.value,
        ),
      }
    }
  } else {
    const rawYaml = yamlText.value.trim()
    if (!rawYaml) {
      error.value = tr('请填写单节点 YAML 片段')
      return
    }
    input = {
      id: props.node?.id ?? null,
      name: yamlName.value.trim() || null,
      enabled: enabled.value,
      note: note.value.trim(),
      dialer,
      simple: null,
      raw_yaml: rawYaml,
    }
  }

  const result = await store.saveCustomNode(input)
  if (!result) {
    error.value = store.lastRunError.value ?? tr('保存自建节点失败')
    return
  }
  emit('saved')
  emit('close')
}
</script>

<template>
  <Modal
    :open="open"
    wide
    :title="node ? t('customNodes.edit.titleEdit') : t('customNodes.edit.titleAdd')"
    :subtitle="modalSubtitle"
    :before-close="beforeClose"
    @close="emit('close')"
  >
    <form id="custom-node-edit-form" class="stack custom-edit-form" novalidate @submit.prevent="submit">
      <Segmented
        v-if="canUseSimpleMode"
        :model-value="mode"
        :options="modeOptions"
        size="sm"
        block
        :label="tr('编辑方式')"
        data-testid="custom-node-edit-mode"
        @update:model-value="(value) => switchEditMode(value === 'yaml' ? 'yaml' : 'simple')"
      />

      <template v-if="mode === 'simple'">
        <div class="custom-form-section" data-testid="custom-node-simple-form">
          <div class="custom-form-card stack-sm">
            <label class="field">
              <span>{{ t('customNodes.edit.name') }}</span>
              <input
                v-model="form.name"
                type="text"
                :placeholder="isTailscale ? tr('留空使用「{0}」', { 0: suggestedTailscaleName }) : tr('例如：美国住宅落地')"
                data-testid="custom-node-name"
              />
            </label>

            <div class="custom-form-grid" :class="{ 'custom-server-grid': !isTailscale }">
              <div class="field">
                <span>{{ t('customNodes.edit.protocol') }}</span>
                <SelectField
                  :model-value="form.protocol"
                  :options="PROTOCOL_OPTIONS"
                  :sheet="compact"
                  :label="t('customNodes.edit.protocol')"
                  class="field-select"
                  data-testid="custom-node-protocol"
                  @update:model-value="onProtocolChange"
                />
              </div>

              <template v-if="!isTailscale">
                <label class="field">
                  <span>{{ t('customNodes.edit.server') }}</span>
                  <input
                    v-model="form.server"
                    type="text"
                    spellcheck="false"
                    placeholder="1.2.3.4"
                    data-testid="custom-node-server"
                  />
                </label>

                <label class="field">
                  <span>{{ t('customNodes.edit.port') }}</span>
                  <input
                    v-model.number="form.port"
                    type="number"
                    min="1"
                    max="65535"
                    data-testid="custom-node-port"
                  />
                </label>
              </template>

              <label v-else class="field">
                <span>{{ tr('设备主机名 (hostname)') }}</span>
                <input
                  v-model="form.hostname"
                  type="text"
                  class="mono"
                  spellcheck="false"
                  placeholder="billow"
                  :aria-invalid="Boolean(tsFieldErrors.hostname)"
                  data-testid="custom-node-ts-hostname"
                />
                <span
                  v-if="tsFieldErrors.hostname"
                  class="field-error small"
                  role="alert"
                  data-testid="custom-node-ts-hostname-error"
                >{{ tsFieldErrors.hostname }}</span>
              </label>
            </div>

            <!-- Tailscale dedicated visual fields -->
            <template v-if="isTailscale">
              <div class="field">
                <span>{{ tr('认证方式') }}</span>
                <Segmented
                  :model-value="form.auth_mode"
                  :options="tsAuthModeOptions"
                  size="sm"
                  block
                  :label="tr('认证方式')"
                  data-testid="custom-node-ts-auth-mode"
                  @update:model-value="(val) => { form.auth_mode = val === 'key' ? 'key' : 'browser'; error = null }"
                />
                <p
                  v-if="tsFieldErrors.auth_mode"
                  class="field-error small custom-ts-auth-error"
                  role="alert"
                  data-testid="custom-node-ts-auth-mode-error"
                >
                  <Icon name="alert" :size="13" />
                  <span class="grow">{{ tsFieldErrors.auth_mode }}</span>
                  <button
                    type="button"
                    class="link-btn small"
                    data-testid="custom-node-ts-use-auth-key"
                    @click="useAuthKeyMode"
                  >
                    {{ tr('改用入网密钥') }}
                  </button>
                </p>
              </div>

              <label v-if="form.auth_mode === 'key'" class="field">
                <span>{{ tr('入网密钥 (auth-key)') }}</span>
                <div class="input-with-action">
                  <input
                    v-model="form.auth_key"
                    class="input mono"
                    :type="showAuthKey ? 'text' : 'password'"
                    autocomplete="off"
                    spellcheck="false"
                    placeholder="tskey-auth-..."
                    :aria-invalid="Boolean(submitAttempted && tsFieldErrors.auth_key)"
                    data-testid="custom-node-ts-auth-key"
                  />
                  <button
                    type="button"
                    class="icon-btn xs"
                    :title="showAuthKey ? tr('隐藏入网密钥') : tr('显示入网密钥')"
                    :aria-label="showAuthKey ? tr('隐藏入网密钥') : tr('显示入网密钥')"
                    :aria-pressed="showAuthKey"
                    data-testid="custom-node-ts-auth-key-toggle"
                    @click="showAuthKey = !showAuthKey"
                  >
                    <Icon :name="showAuthKey ? 'eye-off' : 'eye'" :size="15" />
                  </button>
                </div>
                <span
                  v-if="submitAttempted && tsFieldErrors.auth_key"
                  class="field-error small"
                  role="alert"
                  data-testid="custom-node-ts-auth-key-error"
                >{{ tsFieldErrors.auth_key }}</span>
              </label>

              <div class="field">
                <span>{{ tr('出口节点 (exit-node)') }}</span>
                <div class="ts-exit-combo" data-testid="custom-node-ts-exit-field">
                  <input
                    v-model="form.exit_node"
                    type="text"
                    class="mono grow min0"
                    spellcheck="false"
                    :placeholder="tr('留空不使用，可填 auto:any、设备名或 Tailscale IP')"
                    data-testid="custom-node-ts-exit-node"
                  />
                  <button
                    type="button"
                    class="custom-filter-chip ts-exit-auto"
                    :class="{ active: form.exit_node.trim() === 'auto:any' }"
                    :aria-pressed="form.exit_node.trim() === 'auto:any'"
                    data-testid="custom-node-ts-exit-auto"
                    @click="form.exit_node = form.exit_node.trim() === 'auto:any' ? '' : 'auto:any'"
                  >
                    {{ tr('自动 (auto:any)') }}
                  </button>
                </div>
                <div v-if="availableExitPeers.length > 0 || form.exit_node.trim()" class="ts-exit-chips">
                  <button
                    v-for="peer in availableExitPeers"
                    :key="peer.name"
                    type="button"
                    class="custom-filter-chip mono"
                    :class="{
                      active:
                        Boolean(form.exit_node.trim()) &&
                        (form.exit_node.trim() === peer.name || peer.ips.includes(form.exit_node.trim())),
                    }"
                    :data-testid="`custom-node-ts-exit-peer-${peer.name}`"
                    @click="form.exit_node = peer.ips[0] || peer.name"
                  >
                    {{ peer.name }}
                  </button>
                  <button
                    v-if="form.exit_node.trim()"
                    type="button"
                    class="custom-filter-chip"
                    @click="form.exit_node = ''"
                  >
                    {{ tr('清除') }}
                  </button>
                </div>
              </div>

              <div class="custom-inline-toggles custom-toggle-grid" :class="{ single: compact }" data-testid="custom-node-ts-toggles">
                <div class="custom-inline-toggle" :title="tr('接受 Tailnet 中其他设备通告的子网路由')">
                  <span class="custom-inline-toggle-label">{{ tr('接收子网路由') }}</span>
                  <Toggle
                    v-model="form.accept_routes"
                    :label="tr('接收子网路由')"
                    data-testid="custom-node-ts-accept-routes"
                  />
                </div>
                <div class="custom-inline-toggle" :title="tr('使用出口节点时仍允许访问本地局域网地址')">
                  <span class="custom-inline-toggle-label">{{ tr('出口节点允许局域网') }}</span>
                  <Toggle
                    v-model="form.exit_node_allow_lan_access"
                    :label="tr('出口节点允许局域网')"
                    data-testid="custom-node-ts-exit-lan"
                  />
                </div>
                <div class="custom-inline-toggle" :title="tr('允许 DNS 与 QUIC/UDP 流量经此节点转发')">
                  <span class="custom-inline-toggle-label">{{ t('customNodes.edit.udp') }}</span>
                  <Toggle v-model="form.udp" :label="t('customNodes.edit.udp')" data-testid="custom-node-udp" />
                </div>
              </div>
            </template>

            <!-- Auth fields by protocol -->
            <div v-else-if="supportsAuthUserPass" class="custom-form-grid">
              <label class="field">
                <span>{{ t('customNodes.edit.username') }}</span>
                <input
                  v-model="form.username"
                  type="text"
                  spellcheck="false"
                  autocomplete="off"
                  data-testid="custom-node-username"
                />
              </label>
              <label class="field">
                <span>{{ t('customNodes.edit.password') }}</span>
                <div class="input-with-action">
                  <input
                    v-model="form.password"
                    class="input"
                    :type="showPassword ? 'text' : 'password'"
                    autocomplete="off"
                    data-testid="custom-node-password"
                  />
                  <button
                    type="button"
                    class="icon-btn xs"
                    :title="showPassword ? tr('隐藏密码') : tr('显示密码')"
                    :aria-label="showPassword ? tr('隐藏密码') : tr('显示密码')"
                    :aria-pressed="showPassword"
                    @click="showPassword = !showPassword"
                  >
                    <Icon :name="showPassword ? 'eye-off' : 'eye'" :size="15" />
                  </button>
                </div>
              </label>
            </div>

            <div v-else class="custom-form-grid">
              <label v-if="supportsUuid" class="field">
                <span>UUID</span>
                <input
                  v-model="form.uuid"
                  type="text"
                  class="mono"
                  spellcheck="false"
                  autocomplete="off"
                  placeholder="11111111-1111-1111-1111-111111111111"
                  data-testid="custom-node-uuid"
                />
              </label>

              <div v-if="supportsCipher" class="field">
                <span>{{ tr('加密方式') }}</span>
                <SelectField
                  :model-value="form.cipher"
                  :options="cipherOptions"
                  :sheet="compact"
                  :label="tr('加密方式')"
                  class="field-select"
                  data-testid="custom-node-cipher"
                  @update:model-value="(val) => { form.cipher = String(val) }"
                />
              </div>

              <label v-if="proto === 'vmess'" class="field">
                <span>AlterId</span>
                <input
                  v-model.number="form.alterId"
                  type="number"
                  min="0"
                  max="65535"
                  data-testid="custom-node-alter-id"
                />
              </label>

              <div v-if="proto === 'vless'" class="field">
                <span>Flow</span>
                <SelectField
                  :model-value="form.flow"
                  :options="flowOptions"
                  :sheet="compact"
                  label="Flow"
                  class="field-select"
                  data-testid="custom-node-flow"
                  @update:model-value="(val) => { form.flow = String(val) }"
                />
              </div>

              <label v-if="supportsPassword" class="field">
                <span>{{ t('customNodes.edit.password') }}</span>
                <div class="input-with-action">
                  <input
                    v-model="form.password"
                    class="input"
                    :type="showPassword ? 'text' : 'password'"
                    autocomplete="off"
                    data-testid="custom-node-password"
                  />
                  <button
                    type="button"
                    class="icon-btn xs"
                    :title="showPassword ? tr('隐藏密码') : tr('显示密码')"
                    :aria-label="showPassword ? tr('隐藏密码') : tr('显示密码')"
                    :aria-pressed="showPassword"
                    @click="showPassword = !showPassword"
                  >
                    <Icon :name="showPassword ? 'eye-off' : 'eye'" :size="15" />
                  </button>
                </div>
              </label>
            </div>

            <!-- TLS / Reality / Fingerprint / ALPN -->
            <div v-if="supportsSni && showTlsFields" class="custom-form-grid">
              <label class="field">
                <span>SNI / ServerName</span>
                <input
                  v-model="form.sni"
                  type="text"
                  spellcheck="false"
                  placeholder="example.com"
                  data-testid="custom-node-sni"
                />
              </label>

              <div v-if="supportsFingerprint" class="field">
                <span>{{ tr('客户端指纹') }}</span>
                <SelectField
                  :model-value="form.client_fingerprint"
                  :options="fingerprintOptions"
                  :sheet="compact"
                  :label="tr('客户端指纹')"
                  class="field-select"
                  data-testid="custom-node-fingerprint"
                  @update:model-value="(val) => { form.client_fingerprint = String(val) }"
                />
              </div>

              <label v-if="supportsAlpn" class="field">
                <span>ALPN</span>
                <input
                  v-model="form.alpn"
                  type="text"
                  spellcheck="false"
                  placeholder="h2, http/1.1"
                  data-testid="custom-node-alpn"
                />
              </label>
            </div>

            <!-- VLESS Reality -->
            <div v-if="proto === 'vless' && showTlsFields" class="custom-form-grid">
              <label class="field">
                <span>Reality Public Key</span>
                <input
                  v-model="form.reality_public_key"
                  type="text"
                  class="mono"
                  spellcheck="false"
                  :placeholder="tr('留空不使用 Reality')"
                  data-testid="custom-node-reality-public-key"
                />
              </label>
              <label class="field">
                <span>Reality Short ID</span>
                <input
                  v-model="form.reality_short_id"
                  type="text"
                  class="mono"
                  spellcheck="false"
                  placeholder="0123456789abcdef"
                  data-testid="custom-node-reality-short-id"
                />
              </label>
            </div>

            <!-- Transport (Trojan / VMess / VLESS) -->
            <div v-if="supportsTransport" class="custom-form-grid">
              <div class="field">
                <span>{{ tr('传输协议') }}</span>
                <SelectField
                  :model-value="form.network"
                  :options="transportOptions"
                  :sheet="compact"
                  :label="tr('传输协议')"
                  class="field-select"
                  data-testid="custom-node-network"
                  @update:model-value="(val) => { form.network = String(val) }"
                />
              </div>
              <template v-if="form.network === 'ws'">
                <label class="field">
                  <span>WebSocket Path</span>
                  <input
                    v-model="form.ws_path"
                    type="text"
                    class="mono"
                    spellcheck="false"
                    placeholder="/ws"
                    data-testid="custom-node-ws-path"
                  />
                </label>
                <label class="field">
                  <span>WebSocket Host</span>
                  <input
                    v-model="form.ws_host"
                    type="text"
                    spellcheck="false"
                    placeholder="cdn.example.com"
                    data-testid="custom-node-ws-host"
                  />
                </label>
              </template>
              <label v-else-if="form.network === 'grpc'" class="field">
                <span>gRPC Service Name</span>
                <input
                  v-model="form.grpc_service_name"
                  type="text"
                  class="mono"
                  spellcheck="false"
                  placeholder="grpc"
                  data-testid="custom-node-grpc-service"
                />
              </label>
            </div>

            <!-- Hysteria2 options -->
            <div v-if="proto === 'hysteria2'" class="custom-form-grid">
              <div class="field">
                <span>{{ tr('混淆') }} (obfs)</span>
                <SelectField
                  :model-value="form.obfs"
                  :options="obfsOptions"
                  :sheet="compact"
                  :label="tr('混淆')"
                  class="field-select"
                  data-testid="custom-node-obfs"
                  @update:model-value="(val) => { form.obfs = String(val) }"
                />
              </div>
              <label v-if="form.obfs" class="field">
                <span>{{ tr('混淆密码') }}</span>
                <input
                  v-model="form.obfs_password"
                  type="text"
                  spellcheck="false"
                  data-testid="custom-node-obfs-password"
                />
              </label>
              <label class="field">
                <span>{{ tr('上行带宽 (up)') }}</span>
                <input
                  v-model="form.up"
                  type="text"
                  spellcheck="false"
                  placeholder="50 Mbps"
                  data-testid="custom-node-up"
                />
              </label>
              <label class="field">
                <span>{{ tr('下行带宽 (down)') }}</span>
                <input
                  v-model="form.down"
                  type="text"
                  spellcheck="false"
                  placeholder="200 Mbps"
                  data-testid="custom-node-down"
                />
              </label>
            </div>

            <!-- TUIC options -->
            <div v-if="proto === 'tuic'" class="custom-form-grid">
              <div class="field">
                <span>{{ tr('拥塞控制') }}</span>
                <SelectField
                  :model-value="form.congestion_controller"
                  :options="tuicCongestionOptions"
                  :sheet="compact"
                  :label="tr('拥塞控制')"
                  class="field-select"
                  data-testid="custom-node-congestion"
                  @update:model-value="(val) => { form.congestion_controller = String(val) }"
                />
              </div>
              <div class="field">
                <span>UDP Relay Mode</span>
                <SelectField
                  :model-value="form.udp_relay_mode"
                  :options="tuicUdpRelayOptions"
                  :sheet="compact"
                  label="UDP Relay Mode"
                  class="field-select"
                  data-testid="custom-node-udp-relay"
                  @update:model-value="(val) => { form.udp_relay_mode = String(val) }"
                />
              </div>
            </div>

            <div v-if="!isTailscale" class="custom-inline-toggles">
              <div v-if="supportsTlsToggle" class="custom-inline-toggle" :title="tr('服务端启用 TLS/HTTPS 时开启')">
                <span class="custom-inline-toggle-label">{{ t('customNodes.edit.tls') }}</span>
                <Toggle v-model="form.tls" :label="t('customNodes.edit.tls')" data-testid="custom-node-tls" />
              </div>
              <div v-if="showTlsFields" class="custom-inline-toggle" :title="tr('仅自签证书时开启')">
                <span class="custom-inline-toggle-label">{{ t('customNodes.edit.skipCert') }}</span>
                <Toggle
                  v-model="form.skip_cert_verify"
                  :label="t('customNodes.edit.skipCert')"
                  data-testid="custom-node-skip-cert"
                />
              </div>
              <div v-if="supportsUdp" class="custom-inline-toggle" :title="tr('允许 DNS 与 QUIC/UDP 流量经此节点转发')">
                <span class="custom-inline-toggle-label">{{ t('customNodes.edit.udp') }}</span>
                <Toggle v-model="form.udp" :label="t('customNodes.edit.udp')" data-testid="custom-node-udp" />
              </div>
            </div>

            <p v-if="extraFieldCount > 0" class="muted small" data-testid="custom-node-extra-keys-hint">
              {{ tr('已保留 {0} 项扩展 YAML 字段，保存时不会丢失', { 0: extraFieldCount }) }}
            </p>
          </div>
        </div>
      </template>

      <template v-else>
        <div class="custom-form-section" data-testid="custom-node-yaml-form">
          <div class="custom-form-card stack-sm">
            <label class="field">
              <span>{{ t('customNodes.edit.name') }}</span>
              <input
                v-model="yamlName"
                type="text"
                :placeholder="tr('留空使用 YAML 中的 name')"
                data-testid="custom-node-yaml-name"
              />
            </label>
            <div class="field">
              <span>{{ t('customNodes.yamlEdit') }}</span>
              <div class="custom-yaml-editor-wrap" data-testid="custom-node-yaml-input">
                <YamlEditor
                  class="editor custom-yaml-editor"
                  :model-value="yamlText"
                  :names="knownNames"
                  language="yaml"
                  :label="t('customNodes.yamlEdit')"
                  :placeholder="tr('name: 我的节点\ntype: anytls\nserver: example.com\nport: 443\npassword: secret')"
                  @update:model-value="(value) => { yamlText = value; error = null }"
                  @save="submit"
                />
              </div>
            </div>
          </div>
        </div>
      </template>

      <component
        :is="tsAdvancedWrap ? 'details' : 'div'"
        :class="tsAdvancedWrap ? 'custom-ts-advanced' : 'custom-advanced-passthrough'"
        :open="tsAdvancedWrap ? advancedOpen || undefined : undefined"
        :data-testid="tsAdvancedWrap ? 'custom-node-ts-advanced' : undefined"
        @toggle="onAdvancedToggle"
      >
        <summary v-if="tsAdvancedWrap" class="custom-ts-advanced-summary" data-testid="custom-node-ts-advanced-toggle">
          <Icon name="chevron-right" :size="14" class="custom-ts-advanced-chevron" />
          <span class="grow">{{ tr('高级') }}</span>
          <span class="muted small custom-ts-advanced-meta">
            {{ tsAdvancedSet.length > 0 ? tsAdvancedSet.join(' · ') : tr('控制服务器、状态目录、临时设备、前置代理') }}
          </span>
        </summary>

        <div v-if="tsAdvancedWrap" class="custom-form-card stack-sm custom-ts-advanced-body">
          <div class="custom-form-grid">
            <label class="field">
              <span>{{ tr('自定义控制服务器 (control-url)') }}</span>
              <input
                v-model="form.control_url"
                type="url"
                class="mono"
                spellcheck="false"
                placeholder="https://controlplane.tailscale.com"
                :aria-invalid="Boolean(tsFieldErrors.control_url)"
                data-testid="custom-node-ts-control-url"
              />
              <span
                v-if="tsFieldErrors.control_url"
                class="field-error small"
                role="alert"
                data-testid="custom-node-ts-control-url-error"
              >{{ tsFieldErrors.control_url }}</span>
            </label>

            <label class="field">
              <span>{{ tr('状态目录 (state-dir)') }}</span>
              <input
                v-model="form.state_dir"
                type="text"
                class="mono"
                spellcheck="false"
                placeholder="tailscale"
                :aria-invalid="Boolean(tsFieldErrors.state_dir)"
                data-testid="custom-node-ts-state-dir"
              />
              <span
                v-if="tsFieldErrors.state_dir"
                class="field-error small"
                role="alert"
                data-testid="custom-node-ts-state-dir-error"
              >{{ tsFieldErrors.state_dir }}</span>
            </label>
          </div>

          <div class="custom-inline-toggles custom-toggle-grid" :class="{ single: compact }">
            <div class="custom-inline-toggle" :title="tr('仅在内存中保存设备身份，断开后不落盘')">
              <span class="custom-inline-toggle-label">{{ tr('临时设备 (ephemeral)') }}</span>
              <Toggle
                v-model="form.ephemeral"
                :label="tr('临时设备 (ephemeral)')"
                data-testid="custom-node-ts-ephemeral"
              />
            </div>
          </div>
        </div>

      <div class="custom-form-section">
        <p class="custom-section-title">{{ tr('出站与中转') }}</p>

        <div class="custom-form-card custom-route-panel">
          <div class="custom-route-cards" role="radiogroup" :aria-label="t('customNodes.dialer.label')">
            <button
              type="button"
              class="custom-route-card"
              :class="{ active: isChainedMode }"
              role="radio"
              :aria-checked="isChainedMode"
              data-testid="edit-mode-chain"
              @click="selectRouteMode('chain')"
            >
              <div class="custom-route-card-head">
                <span class="custom-route-card-icon chain"><Icon name="globe" :size="14" /></span>
                <strong>{{ tr('链式落地') }}</strong>
                <span class="custom-route-card-check" aria-hidden="true">
                  <Icon v-if="isChainedMode" name="check" :size="11" />
                </span>
              </div>
              <p class="custom-route-card-flow">
                <span>{{ tr('前置中转') }}</span>
                <span aria-hidden="true">→</span>
                <span>{{ tr('此节点') }}</span>
              </p>
            </button>

            <button
              type="button"
              class="custom-route-card"
              :class="{ active: !isChainedMode }"
              role="radio"
              :aria-checked="!isChainedMode"
              data-testid="edit-mode-direct"
              @click="selectRouteMode('direct')"
            >
              <div class="custom-route-card-head">
                <span class="custom-route-card-icon direct"><Icon name="zap" :size="14" /></span>
                <strong>{{ tr('直连出口') }}</strong>
                <span class="custom-route-card-check" aria-hidden="true">
                  <Icon v-if="!isChainedMode" name="check" :size="11" />
                </span>
              </div>
              <p class="custom-route-card-flow">
                <span>{{ tr('本机') }}</span>
                <span aria-hidden="true">→</span>
                <span>{{ tr('此节点') }}</span>
              </p>
            </button>
          </div>

          <div class="custom-route-panel-divider" aria-hidden="true" />

          <div class="custom-dialer-select-wrap" :class="{ muted: !isChainedMode }">
            <div class="custom-inline-field" data-testid="custom-node-dialer">
              <span class="custom-inline-field-label">{{ isChainedMode ? tr('前置中转') : t('customNodes.dialer.label') }}</span>
              <div class="grow min0">
                <SelectField
                  :model-value="dialerChoice"
                  :options="dialerOptions"
                  :sheet="compact"
                  :label="t('customNodes.dialer.label')"
                  class="field-select"
                  @update:model-value="(value) => { dialerChoice = String(value); error = null }"
                />
              </div>
            </div>
            <p v-if="dialerWarning" class="field-error small custom-target-warning" role="status" data-testid="custom-node-dialer-warning">
              <Icon name="alert" :size="13" />
              <span>{{ dialerWarning }}</span>
            </p>
            <p
              v-if="isTailscale && isChainedMode"
              class="muted small custom-ts-dialer-hint"
              role="status"
              data-testid="custom-node-ts-dialer-hint"
            >
              <Icon name="info" :size="13" />
              <span>{{ tr('开启前置代理后，Tailscale 控制面与 DERP 流量均经前置代理出站，不绕过前置代理发起公网直连探测。') }}</span>
            </p>

            <div v-if="dialerChoice === 'fixed_proxy'" class="field">
              <div class="field-label-row">
                <span>{{ tr('固定中转节点或组名') }}</span>
                <button
                  v-if="fixedProxyManual && hasFixedProxyCatalog"
                  type="button"
                  class="link-btn small"
                  data-testid="custom-node-fixed-proxy-use-select"
                  @click="fixedProxyManual = false"
                >
                  {{ tr('从列表选择') }}
                </button>
              </div>
              <SelectField
                v-if="hasFixedProxyCatalog && !fixedProxyManual"
                :model-value="fixedProxyName"
                :options="fixedProxyOptions"
                :sheet="compact"
                :label="tr('固定中转节点或组名')"
                class="field-select"
                data-testid="custom-node-fixed-proxy"
                @update:model-value="onFixedProxySelect"
              />
              <input
                v-else
                v-model="fixedProxyName"
                type="text"
                spellcheck="false"
                :placeholder="tr('例如：香港 01')"
                data-testid="custom-node-fixed-proxy"
              />
            </div>
          </div>
        </div>
      </div>
      </component>

      <label class="field">
        <span>{{ t('customNodes.edit.note') }}</span>
        <input
          v-model="note"
          type="text"
          :placeholder="tr('可选备注，便于区分用途')"
          data-testid="custom-node-note"
        />
      </label>

      <p v-if="error" class="field-error small" role="alert" data-testid="custom-node-edit-error">
        <Icon name="alert" :size="13" />
        <span>{{ error }}</span>
      </p>
      <button type="submit" hidden aria-hidden="true" tabindex="-1" />
    </form>

    <template #footer>
      <div class="custom-modal-foot-toggle grow" :title="tr('停用后保留配置，不注入运行配置')">
        <Toggle v-model="enabled" :label="tr('启用此节点')" data-testid="custom-node-enabled" />
        <span class="custom-modal-foot-label">{{ tr('启用此节点') }}</span>
      </div>
      <button type="button" class="btn ghost" @click="requestClose">{{ tr('取消') }}</button>
      <button
        type="submit"
        form="custom-node-edit-form"
        class="btn primary"
        :disabled="Boolean(store.busy['customNodes:save'])"
        data-testid="custom-node-save"
        @click.prevent="submit"
      >
        <span v-if="store.busy['customNodes:save']" class="spinner xs" aria-hidden="true" />
        {{ t('customNodes.edit.save') }}
      </button>
    </template>
  </Modal>

  <Modal :open="discardOpen" :title="tr('放弃未保存的修改？')" @close="discardOpen = false">
    <p>{{ tr('关闭后，这次对自建节点的编辑不会保存。') }}</p>
    <template #footer>
      <button type="button" class="btn ghost" @click="discardOpen = false">{{ tr('继续编辑') }}</button>
      <button type="button" class="btn danger" data-testid="discard-custom-node-edit" @click="confirmDiscard">{{ tr('放弃修改') }}</button>
    </template>
  </Modal>
</template>

<style scoped>
.custom-yaml-editor-wrap {
  min-width: 0;
}

.custom-yaml-editor {
  height: min(32vh, 240px);
  min-height: 168px;
}

.ts-exit-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 6px;
}

/* Exit-node input and its "auto" shortcut read as one field. */
.ts-exit-combo {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.ts-exit-combo > input {
  flex: 1 1 auto;
  min-width: 0;
}

.ts-exit-auto {
  flex: none;
  white-space: nowrap;
}

.custom-ts-auth-error {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  margin: 6px 0 0;
  line-height: 1.45;
}

.custom-ts-auth-error .link-btn {
  flex: none;
}

/* Toggles sit in a two-column grid; one column on narrow screens. */
.custom-toggle-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px 16px;
}

.custom-toggle-grid .custom-inline-toggle {
  justify-content: space-between;
  min-width: 0;
}

.custom-toggle-grid.single {
  grid-template-columns: minmax(0, 1fr);
}

@media (max-width: 560px) {
  .custom-toggle-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}

.custom-advanced-passthrough {
  display: contents;
}

.custom-ts-advanced {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.custom-ts-advanced-summary {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  padding: 4px 2px;
  cursor: pointer;
  list-style: none;
  font-weight: 500;
}

.custom-ts-advanced-summary::-webkit-details-marker {
  display: none;
}

.custom-ts-advanced-meta {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-weight: 400;
}

.custom-ts-advanced-chevron {
  flex: none;
  transition: transform var(--dur-fast) var(--ease);
}

.custom-ts-advanced[open] .custom-ts-advanced-chevron {
  transform: rotate(90deg);
}

@media (prefers-reduced-motion: reduce) {
  .custom-ts-advanced-chevron {
    transition: none;
  }
}

.custom-ts-dialer-hint {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  margin: 8px 0 0;
  line-height: 1.45;
}
</style>
