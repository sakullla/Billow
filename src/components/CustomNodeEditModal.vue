<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { t, tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import {
  LANDING_GROUP_NAME,
  type CustomNode,
  type DialerTarget,
  type SaveCustomNodeInput,
  type SimpleProxyForm,
} from '../lib/types'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import SelectField, { type SelectOption } from './SelectField.vue'
import Toggle from './Toggle.vue'
import YamlEditor from './YamlEditor.vue'

const props = defineProps<{
  open: boolean
  node: CustomNode | null
  compact?: boolean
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
const error = ref<string | null>(null)
const discardOpen = ref(false)
const initialSnapshot = ref('')
const preservedExtraLines = ref<string[]>([])

const MANUAL_FIXED_PROXY = '__manual__'
const SIMPLE_YAML_KEYS = new Set([
  'name',
  'type',
  'server',
  'port',
  'username',
  'password',
  'tls',
  'skip-cert-verify',
  'udp',
  'dialer-proxy',
])

const simple = ref<SimpleProxyForm>({
  name: '',
  protocol: 'socks5',
  server: '',
  port: 1080,
  username: '',
  password: '',
  tls: false,
  skip_cert_verify: false,
  udp: true,
})

const yamlName = ref('')
const yamlText = ref('')

const hasSubscription = computed(() => store.snapshot.value.profiles.length > 0 && !store.customProfileActive.value)
const isChainedMode = computed(() => dialerChoice.value !== 'direct')
const canUseSimpleMode = computed(
  () => !props.node || ['socks5', 'http'].includes(props.node.protocol.toLowerCase()),
)
const knownNames = computed(() => {
  const catalog = store.snapshot.value.node_catalog
  return {
    groups: catalog.map((group) => group.name),
    proxies: [...new Set(catalog.flatMap((group) => group.nodes.map((node) => node.name)))],
  }
})

const fixedProxyOptions = computed<SelectOption[]>(() => {
  const seen = new Set<string>()
  const options: SelectOption[] = []
  for (const group of store.snapshot.value.node_catalog) {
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
  for (const group of store.snapshot.value.node_catalog) {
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
  if (!props.node) return tr('填写节点参数或直接粘贴单节点 YAML')
  const proto = props.node.protocol.toUpperCase()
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
  return server ? `${proto} · ${port ? `${server}:${port}` : server}` : proto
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
  { id: 'simple', label: t('customNodes.quickForm') },
  { id: 'yaml', label: t('customNodes.yamlEdit') },
])

const protocolOptions = [
  { value: 'socks5', label: 'SOCKS5' },
  { value: 'http', label: 'HTTP / HTTPS' },
]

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
  for (const group of store.snapshot.value.node_catalog) {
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
      !store.snapshot.value.node_catalog.some(
        (item) => item.kind === 'manual' && !item.hidden && item.name === group,
      )
    ) {
      return tr('当前订阅中未找到代理组「{0}」，请确认或重新选择', { 0: group })
    }
  }
  return null
})

function unquoteYamlScalar(raw: string): string {
  const trimmed = raw.trim()
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    return trimmed.slice(1, -1)
  }
  return trimmed
}

function quoteYamlScalar(value: string): string {
  if (!value) return '""'
  if (
    /^[\s]|[\s]$/.test(value) ||
    /[:#{}[\],&*?|<>=!%@`'"\\]/.test(value) ||
    /^(true|false|null|~|-?\d+(\.\d+)?)$/i.test(value)
  ) {
    return JSON.stringify(value)
  }
  return value
}

function dedentLine(line: string, amount: number): string {
  if (amount <= 0) return line
  let strip = 0
  while (strip < amount && strip < line.length && line[strip] === ' ') strip++
  return line.slice(strip)
}

function parseSimpleFromYaml(
  rawYaml: string,
  fallbackName = '',
  fallbackProto = '',
): { form: SimpleProxyForm | null; extraLines: string[]; protocol: string } {
  const fields: Record<string, string> = {}
  const extraLines: string[] = []
  const lines = rawYaml.split(/\r?\n/)
  let skippingNested = false
  let capturingExtraBlock = false
  let baseIndent = 0
  let itemIndent: number | null = null

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i]!
    const trimmed = rawLine.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const indent = rawLine.length - rawLine.trimStart().length
    const isListHead: boolean = itemIndent === null && trimmed.startsWith('- ')
    if (itemIndent === null) {
      itemIndent = isListHead ? indent + 2 : indent
    }
    const normalized = isListHead ? trimmed.slice(2).trim() : trimmed

    if (capturingExtraBlock && indent > baseIndent) {
      extraLines.push(dedentLine(rawLine, itemIndent))
      continue
    }
    if (skippingNested && indent > baseIndent) {
      continue
    }
    capturingExtraBlock = false
    skippingNested = false

    const idx = normalized.indexOf(':')
    if (idx <= 0) {
      extraLines.push(dedentLine(rawLine, itemIndent))
      continue
    }
    const key = normalized.slice(0, idx).trim()
    const rawVal = normalized.slice(idx + 1).trim()
    baseIndent = isListHead ? itemIndent : indent
    if (SIMPLE_YAML_KEYS.has(key)) {
      fields[key] = unquoteYamlScalar(rawVal)
      skippingNested = rawVal === ''
    } else {
      extraLines.push(isListHead ? normalized : dedentLine(rawLine, itemIndent))
      capturingExtraBlock = rawVal === ''
    }
  }

  const proto = (fields.type || fallbackProto).toLowerCase()
  if (proto !== 'socks5' && proto !== 'http') {
    return { form: null, extraLines, protocol: proto }
  }
  const server = fields.server ?? ''
  const port = Number(fields.port)
  if (!server || !Number.isInteger(port) || port < 1 || port > 65535) {
    return { form: null, extraLines, protocol: proto }
  }
  return {
    protocol: proto,
    extraLines,
    form: {
      name: fields.name || fallbackName || '',
      protocol: proto,
      server,
      port,
      username: fields.username ?? '',
      password: fields.password ?? '',
      tls: fields.tls === 'true',
      skip_cert_verify: fields['skip-cert-verify'] === 'true',
      udp: fields.udp !== 'false',
    },
  }
}

function serializeSimpleToYaml(f: SimpleProxyForm, extraLines: string[] = []): string {
  const out: string[] = []
  const name = f.name.trim()
  if (name) out.push(`name: ${quoteYamlScalar(name)}`)
  out.push(`type: ${f.protocol}`)
  const server = f.server.trim()
  if (server) out.push(`server: ${quoteYamlScalar(server)}`)
  if (Number.isInteger(Number(f.port)) && Number(f.port) >= 1 && Number(f.port) <= 65535) {
    out.push(`port: ${Number(f.port)}`)
  }
  const username = f.username.trim()
  if (username) out.push(`username: ${quoteYamlScalar(username)}`)
  if (f.password) out.push(`password: ${quoteYamlScalar(f.password)}`)
  if (f.tls) {
    out.push('tls: true')
    if (f.skip_cert_verify) out.push('skip-cert-verify: true')
  }
  if (f.protocol === 'socks5') {
    out.push(`udp: ${f.udp ? 'true' : 'false'}`)
  }
  for (const line of extraLines) out.push(line)
  return out.join('\n')
}

function switchEditMode(next: 'simple' | 'yaml') {
  if (next === mode.value) return
  error.value = null
  if (next === 'yaml') {
    const hasSimpleContent = Boolean(
      simple.value.name.trim() ||
        simple.value.server.trim() ||
        simple.value.username.trim() ||
        simple.value.password ||
        preservedExtraLines.value.length,
    )
    if (hasSimpleContent) {
      yamlName.value = simple.value.name
      yamlText.value = serializeSimpleToYaml(simple.value, preservedExtraLines.value)
    }
    mode.value = 'yaml'
    return
  }
  if (!yamlText.value.trim()) {
    preservedExtraLines.value = []
    mode.value = 'simple'
    return
  }
  const parsed = parseSimpleFromYaml(yamlText.value, yamlName.value)
  if (!parsed.form) {
    error.value = tr('当前 YAML 不是 SOCKS5/HTTP 节点或缺少有效服务器与端口，请继续使用 YAML 编辑')
    return
  }
  simple.value = parsed.form
  preservedExtraLines.value = parsed.extraLines
  mode.value = 'simple'
}

function currentDraftSnapshot(): string {
  return JSON.stringify({
    mode: mode.value,
    enabled: enabled.value,
    note: note.value,
    dialerChoice: dialerChoice.value,
    fixedProxyName: fixedProxyName.value,
    simple: simple.value,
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
  () => [props.open, props.node] as const,
  ([open, node]) => {
    if (!open) {
      discardOpen.value = false
      return
    }
    error.value = null
    discardOpen.value = false
    showPassword.value = false
    fixedProxyManual.value = false
    if (!node) {
      mode.value = 'simple'
      enabled.value = true
      note.value = ''
      dialerChoice.value = hasSubscription.value ? 'profile_group:' : 'direct'
      fixedProxyName.value = ''
      preservedExtraLines.value = []
      simple.value = {
        name: '',
        protocol: 'socks5',
        server: '',
        port: 1080,
        username: '',
        password: '',
        tls: false,
        skip_cert_verify: false,
        udp: true,
      }
      yamlName.value = ''
      yamlText.value = ''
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
    const parsed = parseSimpleFromYaml(node.raw_yaml, node.name, node.protocol)
    if (parsed.form) {
      simple.value = { ...parsed.form, name: node.name || parsed.form.name }
      preservedExtraLines.value = parsed.extraLines
      mode.value = 'simple'
    } else {
      preservedExtraLines.value = []
      simple.value = {
        name: node.name,
        protocol: 'socks5',
        server: '',
        port: 1080,
        username: '',
        password: '',
        tls: false,
        skip_cert_verify: false,
        udp: true,
      }
      mode.value = 'yaml'
    }
    initialSnapshot.value = currentDraftSnapshot()
  },
  { immediate: true },
)

async function submit() {
  if (store.busy['customNodes:save']) return
  error.value = null
  const dialer = decodeDialer()
  if (dialer.kind === 'fixed_proxy' && !dialer.name) {
    error.value = tr('请填写中转节点或代理组名称')
    return
  }

  let input: SaveCustomNodeInput
  if (mode.value === 'simple') {
    const server = simple.value.server.trim()
    const port = Number(simple.value.port)
    if (!server) {
      error.value = tr('请填写服务器地址')
      return
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      error.value = tr('端口需在 1 到 65535 之间')
      return
    }
    const name = simple.value.name.trim() || `${server}:${port}`
    const normalizedSimple: SimpleProxyForm = {
      ...simple.value,
      name,
      server,
      port,
      username: simple.value.username.trim(),
      password: simple.value.password,
    }
    if (preservedExtraLines.value.length > 0) {
      input = {
        id: props.node?.id ?? null,
        name,
        enabled: enabled.value,
        note: note.value.trim(),
        dialer,
        simple: null,
        raw_yaml: serializeSimpleToYaml(normalizedSimple, preservedExtraLines.value),
      }
    } else {
      input = {
        id: props.node?.id ?? null,
        name,
        enabled: enabled.value,
        note: note.value.trim(),
        dialer,
        simple: normalizedSimple,
        raw_yaml: null,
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
                v-model="simple.name"
                type="text"
                :placeholder="tr('例如：美国住宅落地')"
                data-testid="custom-node-name"
              />
            </label>

            <div class="custom-form-grid custom-server-grid">
              <div class="field">
                <span>{{ t('customNodes.edit.protocol') }}</span>
                <SelectField
                  :model-value="simple.protocol"
                  :options="protocolOptions"
                  :sheet="compact"
                  :label="t('customNodes.edit.protocol')"
                  class="field-select"
                  data-testid="custom-node-protocol"
                  @update:model-value="(value) => { simple.protocol = String(value) }"
                />
              </div>

              <label class="field">
                <span>{{ t('customNodes.edit.server') }}</span>
                <input
                  v-model="simple.server"
                  type="text"
                  spellcheck="false"
                  placeholder="1.2.3.4"
                  data-testid="custom-node-server"
                />
              </label>

              <label class="field">
                <span>{{ t('customNodes.edit.port') }}</span>
                <input
                  v-model.number="simple.port"
                  type="number"
                  min="1"
                  max="65535"
                  data-testid="custom-node-port"
                />
              </label>
            </div>

            <div class="custom-form-grid">
              <label class="field">
                <span>{{ t('customNodes.edit.username') }}</span>
                <input
                  v-model="simple.username"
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
                    v-model="simple.password"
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

            <div class="custom-inline-toggles">
              <div class="custom-inline-toggle" :title="tr('服务端启用 TLS/HTTPS 时开启')">
                <span class="custom-inline-toggle-label">{{ t('customNodes.edit.tls') }}</span>
                <Toggle v-model="simple.tls" :label="t('customNodes.edit.tls')" data-testid="custom-node-tls" />
              </div>
              <div v-if="simple.tls" class="custom-inline-toggle" :title="tr('仅自签证书时开启')">
                <span class="custom-inline-toggle-label">{{ t('customNodes.edit.skipCert') }}</span>
                <Toggle
                  v-model="simple.skip_cert_verify"
                  :label="t('customNodes.edit.skipCert')"
                  data-testid="custom-node-skip-cert"
                />
              </div>
              <div v-if="simple.protocol === 'socks5'" class="custom-inline-toggle" :title="tr('允许 DNS 与 QUIC/UDP 流量经此节点转发')">
                <span class="custom-inline-toggle-label">{{ t('customNodes.edit.udp') }}</span>
                <Toggle v-model="simple.udp" :label="t('customNodes.edit.udp')" data-testid="custom-node-udp" />
              </div>
            </div>
            <p v-if="preservedExtraLines.length > 0" class="muted small" data-testid="custom-node-extra-keys-hint">
              {{ tr('已保留 {0} 项扩展 YAML 字段，保存时不会丢失', { 0: preservedExtraLines.length }) }}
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
</style>
