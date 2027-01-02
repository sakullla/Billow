<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import Icon from '../Icon.vue'
import Toggle from '../Toggle.vue'
import EditorDialog from './EditorDialog.vue'
import SettingsRow from './SettingsRow.vue'
import { tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'
import type { CliShimEntry, CliShimsConfig } from '../../lib/types'

defineProps<{ compact?: boolean }>()
const store = useStore()

const cfg = computed<CliShimsConfig>(() => store.cliShims.value)
const busy = computed(() => Boolean(store.busy.cliShims))
const activeCount = computed(() => cfg.value.shims.filter((item) => item.enabled).length)
const existingNames = computed(() => new Set(cfg.value.shims.map((item) => item.name.toLowerCase())))

const POPULAR_CLIS = ['claude', 'codex', 'cursor', 'gemini', 'gh', 'npm', 'pip', 'cargo', 'curl', 'git'] as const

const groupAndNodeNames = computed(() => {
  const seen = new Set<string>()
  for (const g of store.nodeCatalog.value) {
    if (!g.hidden && g.name && g.name !== 'GLOBAL') seen.add(g.name)
    for (const n of g.nodes) {
      if (n.name && !['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS'].includes(n.name)) seen.add(n.name)
    }
  }
  return Array.from(seen)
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

async function copyCliCommand(cmd: string) {
  await store.copyText(cmd, tr('已复制终端命令'))
}

// ── Editor dialog
const editorOpen = ref(false)
const editingName = ref<string | null>(null)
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
      <div class="srow srow-form shim-discover" data-testid="cli-shims-discover">
        <div class="shim-discover-head">
          <span class="muted small">{{ tr('快速添加常用 CLI') }}</span>
          <div class="shim-cmd-links">
            <button
              type="button"
              class="btn ghost sm"
              data-testid="cli-shim-copy-sync"
              @click="copyCliCommand('billow shim sync')"
            >
              <Icon name="copy" :size="13" />sync
            </button>
            <button
              type="button"
              class="btn ghost sm"
              data-testid="cli-shim-copy-doctor"
              @click="copyCliCommand('billow shim doctor --json')"
            >
              <Icon name="copy" :size="13" />doctor
            </button>
          </div>
        </div>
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
          <button
            type="button"
            class="icon-btn sm"
            :disabled="busy"
            :title="tr('编辑')"
            :aria-label="tr('编辑')"
            data-testid="cli-shim-edit"
            @click="openEdit(item)"
          >
            <Icon name="edit" :size="14" />
          </button>
          <button
            type="button"
            class="icon-btn sm danger-text"
            :disabled="busy"
            :title="tr('删除')"
            :aria-label="tr('删除')"
            data-testid="cli-shim-delete"
            @click="removeShim(item.name)"
          >
            <Icon name="trash" :size="14" />
          </button>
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
            <input
              v-model="form.target"
              class="input"
              list="cli-shim-targets"
              :placeholder="tr('留空跟随默认分流')"
              data-testid="cli-shim-target"
            />
            <datalist id="cli-shim-targets">
              <option v-for="tName in groupAndNodeNames" :key="tName" :value="tName" />
            </datalist>
          </label>
        </div>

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

        <div class="shim-checks">
          <label class="shim-check">
            <input v-model="form.enabled" type="checkbox" />
            <span>{{ tr('启用代理托管（取消则以直通模式运行）') }}</span>
          </label>
          <label class="shim-check">
            <input v-model="form.strict" type="checkbox" data-testid="cli-shim-strict" />
            <span>{{ tr('严格防泄漏模式 (--strict，禁用 DIRECT 回退并阻断 IPv6)') }}</span>
          </label>
          <label class="shim-check">
            <input v-model="form.inheritChildren" type="checkbox" />
            <span>{{ tr('子进程自动继承会话代理') }}</span>
          </label>
          <label class="shim-check">
            <input v-model="form.allowQuic" type="checkbox" />
            <span>{{ tr('允许 UDP/443 QUIC 走代理') }}</span>
          </label>
          <label class="shim-check">
            <input v-model="form.bypassTailscale" type="checkbox" />
            <span>{{ tr('放行 Tailscale 网段直连') }}</span>
          </label>
          <label class="shim-check">
            <input v-model="form.bypassLan" type="checkbox" />
            <span>{{ tr('放行局域网直连') }}</span>
          </label>
        </div>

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
.shim-cmd-links {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.shim-discover {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.shim-discover-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.shim-preset-chips {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}
.shim-item {
  gap: 10px;
}
.shim-item-head {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}
.shim-status {
  font-size: 12px;
  font-weight: 500;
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
.shim-badge {
  font-size: 11px;
  line-height: 1.4;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--surface-2);
  color: var(--text-2);
}
.shim-badge.ok {
  background: var(--good-soft);
  color: var(--good-ink);
}
.shim-badge.warn {
  background: var(--fair-soft);
  color: var(--fair-ink);
}
.shim-checks {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.shim-check {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--text-sm);
  color: var(--text);
  cursor: pointer;
}
</style>
