<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import Icon from '../Icon.vue'
import Menu, { type MenuItem } from '../Menu.vue'
import SelectField, { type SelectOption } from '../SelectField.vue'
import Toggle from '../Toggle.vue'
import EditorDialog from './EditorDialog.vue'
import SettingsRow from './SettingsRow.vue'
import { tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'
import type {
  CliShimDoctorReport,
  CliShimEntry,
  CliShimsConfig,
  CliShimSyncResult,
} from '../../lib/types'

defineProps<{ compact?: boolean }>()
const store = useStore()

const cfg = computed<CliShimsConfig>(() => store.cliShims.value)
const busy = computed(() => Boolean(store.busy.cliShims))
const syncing = computed(() => Boolean(store.busy.cliShimSync))
const doctoring = computed(() => Boolean(store.busy.cliShimDoctor))
const activeCount = computed(() => cfg.value.shims.filter((item) => item.enabled).length)
const existingNames = computed(() => new Set(cfg.value.shims.map((item) => item.name.toLowerCase())))

const POPULAR_CLIS = ['claude', 'codex', 'cursor', 'gemini', 'gh', 'npm', 'pip', 'cargo', 'curl', 'git'] as const

const discoverUserOverride = ref<boolean | null>(null)
const discoverOpen = computed(() => discoverUserOverride.value ?? cfg.value.shims.length === 0)

function toggleDiscover() {
  discoverUserOverride.value = !discoverOpen.value
}

const syncResult = ref<CliShimSyncResult | null>(null)
const doctorReport = ref<CliShimDoctorReport | null>(null)
const feedbackKind = ref<'sync' | 'doctor' | null>(null)

const openMenuName = ref<string | null>(null)
const menuAnchors = new Map<string, HTMLElement>()
function setMenuAnchor(name: string, el: unknown) {
  if (el instanceof HTMLElement) menuAnchors.set(name, el)
  else menuAnchors.delete(name)
}

function shimMenuItems(): MenuItem[] {
  return [
    { id: 'edit', label: tr('编辑'), icon: 'edit', testId: 'cli-shim-edit', disabled: busy.value },
    { id: 'delete', label: tr('删除'), icon: 'trash', danger: true, testId: 'cli-shim-delete', disabled: busy.value },
  ]
}

function onShimMenuSelect(entry: CliShimEntry, item: MenuItem) {
  openMenuName.value = null
  if (item.id === 'edit') openEdit(entry)
  else if (item.id === 'delete') void removeShim(entry.name)
}

const targetOptions = computed<SelectOption[]>(() => {
  const options: SelectOption[] = [{ value: '', label: tr('跟随默认分流') }]
  const seen = new Set<string>()
  for (const g of store.nodeCatalog.value) {
    if (!g.hidden && g.name && g.name !== 'GLOBAL' && !seen.has(g.name)) {
      seen.add(g.name)
      options.push({
        value: g.name,
        label: g.name,
        hint: tr('策略组'),
        groupName: g.name,
        groupIcon: g.icon,
        groupType: g.group_type,
      })
    }
  }
  for (const g of store.nodeCatalog.value) {
    for (const n of g.nodes) {
      if (n.name && !['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS'].includes(n.name) && !seen.has(n.name)) {
        seen.add(n.name)
        options.push({ value: n.name, label: n.name, hint: tr('节点') })
      }
    }
  }
  const current = form.target.trim()
  if (current && !seen.has(current)) {
    options.push({ value: current, label: current })
  }
  return options
})

function cloneConfig(): CliShimsConfig {
  return JSON.parse(JSON.stringify(cfg.value)) as CliShimsConfig
}

async function togglePathEnabled(enabled: boolean) {
  const next = cloneConfig()
  next.pathEnabled = enabled
  await store.setCliShims(next)
}

async function toggleShimMode(name: string, enabled: boolean) {
  const next = cloneConfig()
  const target = next.shims.find((item) => item.name === name)
  if (!target) return
  target.enabled = enabled
  await store.setCliShims(next)
}

async function removeShim(name: string) {
  const next = cloneConfig()
  next.shims = next.shims.filter((item) => item.name !== name)
  await store.setCliShims(next)
}

async function quickAddCli(name: string) {
  if (existingNames.value.has(name.toLowerCase())) return
  const next = cloneConfig()
  next.shims.push({
    name,
    enabled: true,
    target: null,
    strict: false,
    inheritChildren: true,
    allowQuic: false,
    bypassTailscale: false,
    bypassLan: false,
    cwd: null,
    prependArgs: [],
    targetBinary: null,
    notes: '',
  })
  await store.setCliShims(next)
}

async function runSync() {
  const res = await store.runCliShimSync()
  if (res) {
    syncResult.value = res
    feedbackKind.value = 'sync'
  }
}

async function runDoctor() {
  const res = await store.runCliShimDoctor()
  if (res) {
    doctorReport.value = res
    feedbackKind.value = 'doctor'
  }
}

function dismissFeedback() {
  feedbackKind.value = null
}

async function copyCliCommand(cmd: string) {
  await store.copyText(cmd, tr('已复制终端命令'))
}

function issueTone(severity: string): string {
  const lower = (severity || '').toLowerCase()
  if (lower === 'error') return 'poor'
  if (lower === 'warning' || lower === 'warn') return 'warn'
  return 'muted'
}

const doctorHasErrors = computed(() =>
  Boolean(doctorReport.value?.issues.some((i) => (i.severity || '').toLowerCase() === 'error')),
)

const doctorFailed = computed(() =>
  Boolean(
    doctorReport.value &&
      doctorReport.value.available &&
      !doctorReport.value.ok &&
      !doctorReport.value.issues.length,
  ),
)

const doctorTone = computed(() => {
  const report = doctorReport.value
  if (!report || !report.available) return 'warn'
  if (report.ok && !report.issues.length) return 'ok'
  if (doctorFailed.value || doctorHasErrors.value || !report.ok) return 'poor'
  return 'warn'
})

// ── Editor dialog
const editorOpen = ref(false)
const editingName = ref<string | null>(null)
const advancedOpen = ref(false)
const formError = ref<string | null>(null)
const initialFormSnapshot = ref('')
const form = reactive({
  name: '',
  enabled: true,
  target: '',
  strict: false,
  inheritChildren: true,
  allowQuic: false,
  bypassTailscale: false,
  bypassLan: false,
  cwd: '',
  prependArgsText: '',
  targetBinary: '',
  notes: '',
})
const snapshotForm = () => JSON.stringify(form)
const formDirty = computed(() => snapshotForm() !== initialFormSnapshot.value)

const advancedCustomCount = computed(() => {
  let count = 0
  if (form.cwd.trim()) count += 1
  if (form.prependArgsText.trim()) count += 1
  if (form.targetBinary.trim()) count += 1
  if (form.notes.trim()) count += 1
  if (!form.inheritChildren) count += 1
  if (form.allowQuic) count += 1
  if (form.bypassTailscale) count += 1
  if (form.bypassLan) count += 1
  return count
})

function openCreate(prefillName = '') {
  editingName.value = null
  formError.value = null
  form.name = prefillName
  form.enabled = true
  form.target = ''
  form.strict = false
  form.inheritChildren = true
  form.allowQuic = false
  form.bypassTailscale = false
  form.bypassLan = false
  form.cwd = ''
  form.prependArgsText = ''
  form.targetBinary = ''
  form.notes = ''
  advancedOpen.value = false
  initialFormSnapshot.value = snapshotForm()
  editorOpen.value = true
}

function openEdit(item: CliShimEntry) {
  editingName.value = item.name
  formError.value = null
  form.name = item.name
  form.enabled = item.enabled
  form.target = item.target ?? ''
  form.strict = item.strict
  form.inheritChildren = item.inheritChildren
  form.allowQuic = item.allowQuic
  form.bypassTailscale = item.bypassTailscale
  form.bypassLan = item.bypassLan
  form.cwd = item.cwd ?? ''
  form.prependArgsText = item.prependArgs.join(' ')
  form.targetBinary = item.targetBinary ?? ''
  form.notes = item.notes ?? ''
  advancedOpen.value = advancedCustomCount.value > 0
  initialFormSnapshot.value = snapshotForm()
  editorOpen.value = true
}

async function saveShim() {
  formError.value = null
  const name = form.name.trim()
  if (!name) {
    formError.value = tr('请输入命令名称，例如 claude')
    return
  }
  if (/[\s/\\:*?"<>|]/.test(name)) {
    formError.value = tr('命令名称不能包含空格或路径分隔符')
    return
  }
  if (
    !editingName.value &&
    cfg.value.shims.some((item) => item.name.toLowerCase() === name.toLowerCase())
  ) {
    formError.value = tr('命令「{0}」已在托管列表中', { 0: name })
    return
  }

  const nextEntry: CliShimEntry = {
    name,
    enabled: form.enabled,
    target: form.target.trim() || null,
    strict: form.strict,
    inheritChildren: form.inheritChildren,
    allowQuic: form.allowQuic,
    bypassTailscale: form.bypassTailscale,
    bypassLan: form.bypassLan,
    cwd: form.cwd.trim() || null,
    prependArgs: form.prependArgsText.trim() ? form.prependArgsText.trim().split(/\s+/) : [],
    targetBinary: form.targetBinary.trim() || null,
    notes: form.notes.trim(),
  }

  const next = cloneConfig()
  if (editingName.value) {
    const idx = next.shims.findIndex((item) => item.name === editingName.value)
    if (idx >= 0) next.shims[idx] = nextEntry
    else next.shims.push(nextEntry)
  } else {
    next.shims.push(nextEntry)
  }

  const saved = await store.setCliShims(next)
  if (saved) editorOpen.value = false
}

onMounted(() => {
  void store.refreshCliShims()
})
</script>

<template>
  <div class="sgroup-part" data-testid="cli-shims-section">
    <SettingsRow
      :title="tr('CLI 命令托管')"
      :description="cfg.shims.length
        ? tr('已托管 {0} 个命令（{1} 个代理中）', { 0: cfg.shims.length, 1: activeCount })
        : tr('为常用终端命令创建透明代理入口')"
      setting="cli-shims"
      :stacked="compact"
      data-testid="cli-shims-row"
    >
      <div class="shim-head-actions">
        <button
          v-if="cfg.pathEnabled || cfg.shims.length"
          type="button"
          class="btn sm tonal"
          :disabled="busy"
          data-testid="cli-shim-add"
          @click="openCreate()"
        >
          <Icon name="plus" :size="14" />{{ tr('添加命令') }}
        </button>
        <Toggle
          :model-value="cfg.pathEnabled"
          :busy="busy"
          :label="tr('启用用户 PATH 托管目录')"
          data-testid="cli-shims-path-toggle"
          @update:model-value="togglePathEnabled"
        />
      </div>
    </SettingsRow>

    <template v-if="cfg.pathEnabled || cfg.shims.length">
      <div class="srow srow-form shim-toolbar" data-testid="cli-shims-toolbar">
        <div class="shim-toolbar-actions">
          <button
            type="button"
            class="btn sm"
            :disabled="busy || syncing"
            data-testid="cli-shim-sync"
            @click="runSync"
          >
            <Icon name="refresh" :size="13" :class="{ spin: syncing }" />
            <span>{{ syncing ? tr('正在同步…') : tr('同步托管入口') }}</span>
          </button>
          <button
            type="button"
            class="btn sm"
            :disabled="busy || doctoring"
            data-testid="cli-shim-doctor"
            @click="runDoctor"
          >
            <Icon name="shield-check" :size="13" />
            <span>{{ doctoring ? tr('正在体检…') : tr('环境体检') }}</span>
          </button>
        </div>

        <button
          type="button"
          class="btn ghost sm shim-discover-toggle"
          :aria-expanded="discoverOpen"
          data-testid="cli-shims-discover-toggle"
          @click="toggleDiscover"
        >
          <span>{{ tr('快速添加常用 CLI') }}</span>
          <Icon :name="discoverOpen ? 'chevron-down' : 'chevron-right'" :size="13" />
        </button>
      </div>

      <div
        v-if="feedbackKind === 'sync' && syncResult"
        class="srow srow-form shim-feedback"
        role="status"
        data-testid="cli-shim-feedback"
      >
        <div class="shim-feedback-card" data-testid="cli-shim-sync-result">
          <div class="shim-feedback-head">
            <span
              class="shim-feedback-title"
              :class="!syncResult.available ? 'warn' : syncResult.ok ? 'ok' : 'poor'"
            >
              <Icon
                :name="!syncResult.available ? 'alert' : syncResult.ok ? 'check-circle' : 'alert'"
                :size="14"
              />
              <span v-if="!syncResult.available">{{ tr('未检测到内置 billow CLI') }}</span>
              <span v-else-if="syncResult.ok">{{ tr('托管入口同步完成') }}</span>
              <span v-else>{{ syncResult.error || tr('失败') }}</span>
            </span>
            <div class="shim-feedback-actions">
              <button
                type="button"
                class="btn ghost sm"
                data-testid="cli-shim-copy-sync"
                @click="copyCliCommand('billow shim sync')"
              >
                <Icon name="copy" :size="13" />{{ tr('复制命令') }}
              </button>
              <button
                type="button"
                class="icon-btn sm"
                :aria-label="tr('关闭')"
                @click="dismissFeedback"
              >
                <Icon name="x" :size="13" />
              </button>
            </div>
          </div>

          <template v-if="!syncResult.available">
            <p v-if="syncResult.error" class="small muted shim-feedback-line">{{ syncResult.error }}</p>
            <p class="small muted shim-feedback-line">
              {{ tr('可在终端运行以下命令：') }} <code class="mono">billow shim sync</code>
            </p>
          </template>
          <template v-else-if="syncResult.ok && syncResult.report">
            <p class="small muted shim-feedback-line tabular">
              {{
                tr('新增 {0} · 更新 {1} · 未变更 {2} · 移除 {3}', {
                  0: syncResult.report.created.length,
                  1: syncResult.report.updated.length,
                  2: syncResult.report.unchanged.length,
                  3: syncResult.report.removed.length,
                })
              }}
            </p>
            <p v-if="syncResult.report.shimsDir" class="small muted mono shim-feedback-line">
              {{ syncResult.report.shimsDir }}
            </p>
          </template>
        </div>
      </div>

      <div
        v-if="feedbackKind === 'doctor' && doctorReport"
        class="srow srow-form shim-feedback"
        role="status"
        data-testid="cli-shim-feedback"
      >
        <div class="shim-feedback-card" data-testid="cli-shim-doctor-result">
          <div class="shim-feedback-head">
            <span
              class="shim-feedback-title"
              :class="doctorTone"
              data-testid="cli-shim-doctor-title"
            >
              <Icon
                :name="!doctorReport.available ? 'alert' : doctorReport.ok && !doctorReport.issues.length ? 'check-circle' : 'alert'"
                :size="14"
              />
              <span v-if="!doctorReport.available">{{ tr('未检测到内置 billow CLI') }}</span>
              <span v-else-if="doctorReport.ok && !doctorReport.issues.length">{{ tr('环境体检通过') }}</span>
              <span v-else-if="doctorFailed">{{ tr('检测失败') }}</span>
              <span v-else>{{ tr('发现 {0} 项异常', { 0: doctorReport.issues.length }) }}</span>
            </span>
            <div class="shim-feedback-actions">
              <button
                type="button"
                class="btn ghost sm"
                data-testid="cli-shim-copy-doctor"
                @click="copyCliCommand('billow shim doctor --json')"
              >
                <Icon name="copy" :size="13" />{{ tr('复制命令') }}
              </button>
              <button
                type="button"
                class="icon-btn sm"
                :aria-label="tr('关闭')"
                @click="dismissFeedback"
              >
                <Icon name="x" :size="13" />
              </button>
            </div>
          </div>

          <template v-if="!doctorReport.available">
            <p v-if="doctorReport.error" class="small muted shim-feedback-line" data-testid="cli-shim-doctor-error">{{ doctorReport.error }}</p>
            <p class="small muted shim-feedback-line">
              {{ tr('可在终端运行以下命令：') }} <code class="mono">billow shim doctor --json</code>
            </p>
          </template>
          <template v-else>
            <p
              v-if="doctorReport.error"
              class="small shim-feedback-line shim-feedback-error"
              data-testid="cli-shim-doctor-error"
            >
              {{ doctorReport.error }}
            </p>
            <div v-if="doctorReport.pathStatus || doctorReport.shimsDir" class="shim-doctor-meta small">
              <span
                v-if="doctorReport.pathStatus"
                class="shim-status"
                :class="doctorReport.pathStatus.inUserPath ? 'ok' : 'warn'"
              >
                {{ doctorReport.pathStatus.inUserPath ? tr('PATH 已启用') : tr('PATH 未启用') }}
              </span>
              <span v-if="doctorReport.shimsDir" class="muted mono">{{ doctorReport.shimsDir }}</span>
            </div>

            <ul v-if="doctorReport.issues.length" class="shim-issue-list" data-testid="cli-shim-doctor-issues">
              <li
                v-for="(issue, idx) in doctorReport.issues"
                :key="`${issue.code}-${issue.shim ?? idx}`"
                class="shim-issue-item small"
              >
                <span class="shim-issue-sev mono" :class="issueTone(issue.severity)">
                  {{ issue.shim || issue.code }}
                </span>
                <span class="shim-issue-msg">
                  {{ issue.message }}
                  <span v-if="issue.shadowedBy" class="mono muted"> ({{ issue.shadowedBy }})</span>
                </span>
              </li>
            </ul>
            <p v-if="doctorFailed" class="small muted shim-feedback-line">
              {{ tr('可在终端运行以下命令：') }} <code class="mono">billow shim doctor --json</code>
            </p>
          </template>
        </div>
      </div>

      <div v-if="discoverOpen" class="srow srow-form shim-discover" data-testid="cli-shims-discover">
        <div class="shim-preset-chips">
          <button
            v-for="name in POPULAR_CLIS"
            :key="name"
            type="button"
            class="chip-btn mono"
            :class="{ active: existingNames.has(name) }"
            :disabled="busy || existingNames.has(name)"
            :data-testid="`cli-shim-quick-${name}`"
            @click="quickAddCli(name)"
          >
            <Icon :name="existingNames.has(name) ? 'check' : 'plus'" :size="12" />{{ name }}
          </button>
        </div>
      </div>

      <div
        v-for="item in cfg.shims"
        :key="item.name"
        class="srow shim-item"
        data-testid="cli-shim-item"
        :data-shim-name="item.name"
      >
        <div class="srow-main min0">
          <div class="shim-item-head">
            <span class="srow-title mono">{{ item.name }}</span>
            <span class="shim-status" :class="item.enabled ? 'ok' : 'muted'">
              {{ item.enabled ? tr('代理中') : tr('直通模式') }}
            </span>
            <span v-if="item.strict" class="shim-status warn">strict</span>
          </div>
          <div class="srow-desc">
            {{ item.target ? tr('目标：{0}', { 0: item.target }) : tr('跟随默认分流') }}
            <span v-if="item.cwd"> · {{ item.cwd }}</span>
            <span v-if="item.notes"> · {{ item.notes }}</span>
          </div>
        </div>
        <div class="shim-item-actions">
          <button
            type="button"
            class="btn ghost sm"
            :disabled="busy"
            data-testid="cli-shim-mode-toggle"
            @click="toggleShimMode(item.name, !item.enabled)"
          >
            {{ item.enabled ? tr('直通') : tr('代理') }}
          </button>
          <div :ref="(el) => setMenuAnchor(item.name, el)" class="menu-anchor">
            <button
              type="button"
              class="icon-btn sm menu-trigger"
              :disabled="busy"
              :title="tr('更多操作')"
              :aria-label="tr('更多操作')"
              aria-haspopup="menu"
              :aria-expanded="openMenuName === item.name"
              data-testid="cli-shim-more"
              @click="openMenuName = openMenuName === item.name ? null : item.name"
            >
              <Icon name="more" :size="15" />
            </button>
            <Menu
              :open="openMenuName === item.name"
              :items="shimMenuItems()"
              :anchor="menuAnchors.get(item.name) ?? null"
              :label="item.name"
              @select="(choice) => onShimMenuSelect(item, choice)"
              @close="openMenuName = null"
            />
          </div>
        </div>
      </div>
    </template>

    <EditorDialog
      :open="editorOpen"
      :title="editingName ? tr('编辑 CLI 托管命令') : tr('添加 CLI 托管命令')"
      :subtitle="tr('在用户 PATH 目录生成透明入口，可通过 billow shim sync 同步二进制')"
      wide
      :dirty="formDirty"
      :saving="busy"
      save-testid="cli-shim-save"
      @save="saveShim"
      @close="editorOpen = false"
    >
      <div class="form-stack" data-testid="cli-shim-dialog">
        <div class="form-grid">
          <label class="field">
            <span>{{ tr('命令名称') }}</span>
            <input
              v-model="form.name"
              class="input mono"
              :disabled="Boolean(editingName)"
              placeholder="claude"
              data-testid="cli-shim-name"
            />
          </label>
          <label class="field">
            <span>{{ tr('绑定出站目标（可选）') }}</span>
            <SelectField
              :model-value="form.target"
              :options="targetOptions"
              :sheet="compact"
              :label="tr('绑定出站目标（可选）')"
              data-testid="cli-shim-target"
              @update:model-value="(v) => { form.target = String(v) }"
            />
          </label>
        </div>

        <div class="shim-toggle-list">
          <div class="shim-toggle-row">
            <span class="shim-toggle-label">{{ tr('启用代理托管（取消则以直通模式运行）') }}</span>
            <Toggle
              v-model="form.enabled"
              :label="tr('启用代理托管（取消则以直通模式运行）')"
              data-testid="cli-shim-enabled"
            />
          </div>
          <div class="shim-toggle-row">
            <span class="shim-toggle-label">{{ tr('严格防泄漏模式 (--strict，禁用 DIRECT 回退并阻断 IPv6)') }}</span>
            <Toggle
              v-model="form.strict"
              :label="tr('严格防泄漏模式 (--strict，禁用 DIRECT 回退并阻断 IPv6)')"
              data-testid="cli-shim-strict"
            />
          </div>
        </div>

        <details
          class="shim-advanced-fold"
          :open="advancedOpen || undefined"
          data-testid="cli-shim-advanced"
          @toggle="advancedOpen = ($event.target as HTMLDetailsElement).open"
        >
          <summary class="shim-advanced-summary">
            <span class="shim-advanced-title">
              {{ tr('高级选项') }}
              <span v-if="advancedCustomCount" class="small muted">
                · {{ tr('已自定义 {0} 项', { 0: advancedCustomCount }) }}
              </span>
            </span>
            <Icon :name="advancedOpen ? 'chevron-down' : 'chevron-right'" :size="14" class="muted" />
          </summary>

          <div class="shim-advanced-body">
            <div class="form-grid">
              <label class="field">
                <span>{{ tr('默认工作目录（可选）') }}</span>
                <input v-model="form.cwd" class="input mono" placeholder="" data-testid="cli-shim-cwd" />
              </label>
              <label class="field">
                <span>{{ tr('前置参数（空格分隔，可选）') }}</span>
                <input v-model="form.prependArgsText" class="input mono" placeholder="" data-testid="cli-shim-args" />
              </label>
            </div>

            <div class="form-grid">
              <label class="field">
                <span>{{ tr('指定目标二进制路径（可选）') }}</span>
                <input v-model="form.targetBinary" class="input mono" placeholder="" data-testid="cli-shim-binary" />
              </label>
              <label class="field">
                <span>{{ tr('备注（可选）') }}</span>
                <input v-model="form.notes" class="input" placeholder="" data-testid="cli-shim-notes" />
              </label>
            </div>

            <div class="shim-toggle-list">
              <div class="shim-toggle-row">
                <span class="shim-toggle-label">{{ tr('子进程自动继承会话代理') }}</span>
                <Toggle
                  v-model="form.inheritChildren"
                  :label="tr('子进程自动继承会话代理')"
                  data-testid="cli-shim-inherit-children"
                />
              </div>
              <div class="shim-toggle-row">
                <span class="shim-toggle-label">{{ tr('允许 UDP/443 QUIC 走代理') }}</span>
                <Toggle
                  v-model="form.allowQuic"
                  :label="tr('允许 UDP/443 QUIC 走代理')"
                  data-testid="cli-shim-allow-quic"
                />
              </div>
              <div class="shim-toggle-row">
                <span class="shim-toggle-label">{{ tr('放行 Tailscale 网段直连') }}</span>
                <Toggle
                  v-model="form.bypassTailscale"
                  :label="tr('放行 Tailscale 网段直连')"
                  data-testid="cli-shim-bypass-tailscale"
                />
              </div>
              <div class="shim-toggle-row">
                <span class="shim-toggle-label">{{ tr('放行局域网直连') }}</span>
                <Toggle
                  v-model="form.bypassLan"
                  :label="tr('放行局域网直连')"
                  data-testid="cli-shim-bypass-lan"
                />
              </div>
            </div>
          </div>
        </details>

        <p v-if="formError" class="field-error small" role="alert" data-testid="cli-shim-error">
          <Icon name="alert" :size="13" /><span>{{ formError }}</span>
        </p>
      </div>
    </EditorDialog>
  </div>
</template>

<style scoped>
.shim-head-actions,
.shim-item-actions,
.shim-toolbar-actions,
.shim-feedback-actions {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.shim-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.shim-discover-toggle {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}
.shim-discover {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.shim-preset-chips {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}
.shim-feedback {
  display: flex;
  flex-direction: column;
  align-items: stretch;
}
.shim-feedback-card {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px;
  border-radius: var(--radius-control);
  border: 1px solid var(--border);
  background: var(--sunken);
}
.shim-feedback-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.shim-feedback-title {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--text-md);
  font-weight: 580;
}
.shim-feedback-title.ok {
  color: var(--good-ink);
}
.shim-feedback-title.warn {
  color: var(--fair-ink);
}
.shim-feedback-title.poor {
  color: var(--poor-ink);
}
.shim-feedback-line {
  margin: 0;
  overflow-wrap: anywhere;
}
.shim-feedback-error {
  color: var(--poor-ink);
}
.shim-doctor-meta {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}
.shim-issue-list {
  list-style: none;
  margin: 4px 0 0;
  padding: 6px 0 0;
  border-top: 1px solid var(--separator);
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.shim-issue-item {
  display: flex;
  align-items: baseline;
  gap: 8px;
  flex-wrap: wrap;
}
.shim-issue-sev {
  font-weight: 600;
  flex: none;
}
.shim-issue-sev.poor {
  color: var(--poor-ink);
}
.shim-issue-sev.warn {
  color: var(--fair-ink);
}
.shim-issue-sev.muted {
  color: var(--text-2);
}
.shim-issue-msg {
  color: var(--text);
  overflow-wrap: anywhere;
}
.shim-item {
  gap: 10px;
}
.shim-item:has(.menu) {
  z-index: var(--z-menu);
}
.shim-item-head {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.shim-status {
  font-size: var(--text-sm);
  font-weight: 540;
}
.shim-status.ok {
  color: var(--good-ink);
}
.shim-status.warn {
  color: var(--fair-ink);
}
.shim-status.muted {
  color: var(--text-2);
}
.shim-toggle-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.shim-toggle-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.shim-toggle-label {
  font-size: var(--text-md);
  color: var(--text);
  line-height: 1.4;
}
.shim-advanced-fold {
  border-top: 1px solid var(--separator);
  padding-top: 10px;
}
.shim-advanced-summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  cursor: pointer;
  user-select: none;
  list-style: none;
  padding: 4px 0;
}
.shim-advanced-summary::-webkit-details-marker {
  display: none;
}
.shim-advanced-title {
  font-size: var(--text-md);
  font-weight: 560;
  color: var(--text);
}
.shim-advanced-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding-top: 12px;
}
</style>
