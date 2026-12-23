<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { formatBytes, formatClock, formatDate, formatRelative } from '../lib/format'
import { tr } from '../lib/i18n'
import { computeLineDiff } from '../lib/lineDiff'
import { useStore } from '../lib/store'
import type { SnapshotDiffView, SnapshotMeta, SnapshotTrigger } from '../lib/types'
import Icon from './Icon.vue'
import Menu, { type MenuItem } from './Menu.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import SelectField, { type SelectOption } from './SelectField.vue'

const props = defineProps<{
  open: boolean
  profileId?: string | null
  compact?: boolean
}>()

const emit = defineEmits<{
  close: []
  rolledBack: []
}>()

const store = useStore()
const snap = computed(() => store.snapshot.value)
const profiles = computed(() => snap.value.profiles)

const scopeFilter = ref<string>('all')
const snapshots = ref<SnapshotMeta[]>([])
const loading = ref(false)
const loadError = ref<string | null>(null)

const diffTarget = ref<SnapshotMeta | null>(null)
const diffView = ref<SnapshotDiffView | null>(null)
const diffLoading = ref(false)
const diffError = ref<string | null>(null)
const diffTab = ref<'diff' | 'snapshot'>('diff')

const rollbackTarget = ref<SnapshotMeta | null>(null)
const rollingBack = ref(false)
const deleteTarget = ref<SnapshotMeta | null>(null)
const deleting = ref(false)
const clearConfirmOpen = ref(false)
const clearing = ref(false)
const moreOpen = ref(false)

const checkpointOpen = ref(false)
const checkpointTarget = ref<string>('workspace')
const checkpointNote = ref('')
const checkpointBusy = ref(false)
const checkpointError = ref<string | null>(null)

const moreItems = computed<MenuItem[]>(() => {
  const items: MenuItem[] = [
    {
      id: 'refresh',
      label: loading.value ? tr('刷新中') : tr('刷新'),
      icon: 'refresh',
      disabled: loading.value,
      reason: tr('刷新中'),
      testId: 'snapshots-refresh',
    },
  ]
  if (snapshots.value.length > 0) {
    items.push({
      id: 'clear',
      label: tr('清理快照'),
      icon: 'trash',
      danger: true,
      testId: 'snapshots-clear',
    })
  }
  return items
})

function onMore(item: MenuItem) {
  moreOpen.value = false
  if (item.id === 'refresh') void loadList()
  else if (item.id === 'clear') clearConfirmOpen.value = true
}

const scopeOptions = computed<SelectOption[]>(() => {
  const options: SelectOption[] = [
    { value: 'all', label: tr('全部快照'), icon: 'clock' },
    { value: 'workspace', label: tr('工作区（覆写库与分流规则）'), icon: 'layers' },
  ]
  for (const p of profiles.value) {
    options.push({
      value: p.id,
      label: p.current ? `${p.name}（${tr('使用中')}）` : p.name,
      icon: p.kind === 'composite' ? 'layers' : p.kind === 'local' ? 'file' : 'link',
    })
  }
  return options
})

const checkpointTargetOptions = computed<SelectOption[]>(() => {
  const options: SelectOption[] = []
  for (const p of profiles.value) {
    options.push({
      value: p.id,
      label: p.current ? `${p.name}（${tr('使用中')}）` : p.name,
      icon: p.kind === 'composite' ? 'layers' : p.kind === 'local' ? 'file' : 'link',
    })
  }
  options.push({
    value: 'workspace',
    label: tr('工作区（覆写库与分流规则）'),
    icon: 'layers',
  })
  return options
})

function defaultCheckpointTarget(): string {
  if (scopeFilter.value === 'workspace') return 'workspace'
  if (scopeFilter.value !== 'all' && profiles.value.some((p) => p.id === scopeFilter.value)) {
    return scopeFilter.value
  }
  return store.current.value?.id ?? profiles.value[0]?.id ?? 'workspace'
}

function toggleCheckpointForm() {
  checkpointError.value = null
  if (!checkpointOpen.value) {
    checkpointTarget.value = defaultCheckpointTarget()
    checkpointOpen.value = true
  } else {
    checkpointOpen.value = false
  }
}

async function submitCheckpoint() {
  if (checkpointBusy.value) return
  checkpointBusy.value = true
  checkpointError.value = null
  try {
    const target = checkpointTarget.value
    const isWorkspace = target === 'workspace'
    await store.createManualSnapshot(
      isWorkspace ? 'workspace' : 'profile',
      isWorkspace ? null : target,
      checkpointNote.value.trim() || null,
    )
    checkpointNote.value = ''
    checkpointOpen.value = false
    if (scopeFilter.value !== 'all' && scopeFilter.value !== target) {
      scopeFilter.value = target
    }
    store.toast(tr('已创建手动检查点'), 'success')
    await loadList()
  } catch (error) {
    checkpointError.value = error instanceof Error ? error.message : String(error)
    store.toast(tr('创建检查点失败'), 'error')
  } finally {
    checkpointBusy.value = false
  }
}

const DIFF_TABS = computed((): readonly { id: 'diff' | 'snapshot'; label: string }[] => [
  { id: 'diff', label: tr('与当前状态差异') },
  { id: 'snapshot', label: tr('快照内容') },
])

function triggerLabel(trigger: SnapshotTrigger): string {
  switch (trigger) {
    case 'subscription_update':
      return tr('订阅更新前')
    case 'yaml_edit':
      return tr('编辑 YAML 前')
    case 'override_save':
      return tr('保存覆写前')
    case 'visual_rules_save':
      return tr('保存分流规则前')
    case 'auto_sync_pull':
      return tr('自动同步拉取前')
    case 'manual_rollback':
      return tr('回滚前备份')
    case 'manual_checkpoint':
      return tr('手动检查点')
  }
}

function triggerTone(trigger: SnapshotTrigger): string {
  if (trigger === 'manual_checkpoint') return 'ok'
  if (trigger === 'manual_rollback') return 'accent'
  if (trigger === 'auto_sync_pull') return 'warn'
  return ''
}

function scopeBadgeLabel(meta: SnapshotMeta): string {
  return meta.scope.kind === 'profile' ? meta.scope.profile_name : tr('工作区')
}

function formatFullTime(ms: number): string {
  if (!ms) return ''
  return `${formatDate(Math.floor(ms / 1000))} ${formatClock(ms)}`
}

const lineDiff = computed(() => {
  if (!diffView.value) return null
  return computeLineDiff(diffView.value.current_text, diffView.value.snapshot_text)
})

let listSeq = 0
let diffSeq = 0

async function loadList() {
  const seq = ++listSeq
  loading.value = true
  loadError.value = null
  try {
    const arg = scopeFilter.value === 'all' ? null : scopeFilter.value
    const result = await store.listSnapshots(arg)
    if (seq !== listSeq) return
    snapshots.value = result
  } catch (error) {
    if (seq !== listSeq) return
    loadError.value = error instanceof Error ? error.message : String(error)
    snapshots.value = []
  } finally {
    if (seq === listSeq) loading.value = false
  }
}

watch(
  () => [props.open, props.profileId] as const,
  ([open, pid]) => {
    if (!open) {
      ++listSeq
      ++diffSeq
      moreOpen.value = false
      checkpointOpen.value = false
      checkpointNote.value = ''
      checkpointError.value = null
      rollbackTarget.value = null
      deleteTarget.value = null
      clearConfirmOpen.value = false
      return
    }
    ++diffSeq
    moreOpen.value = false
    checkpointOpen.value = false
    checkpointNote.value = ''
    checkpointError.value = null
    scopeFilter.value = pid && profiles.value.some((p) => p.id === pid) ? pid : 'all'
    diffTarget.value = null
    diffView.value = null
    diffError.value = null
    diffLoading.value = false
    void loadList()
  },
  { immediate: true },
)

function onScopeFilterChange(value: string | number) {
  const next = String(value)
  if (next === scopeFilter.value) return
  scopeFilter.value = next
  if (!props.open) return
  ++diffSeq
  diffTarget.value = null
  diffView.value = null
  diffError.value = null
  diffLoading.value = false
  void loadList()
}

const diffRow = ref<HTMLElement[]>([])

/** Bring the panel into view: once when it opens, again when its content has its final height. */
async function revealDiff() {
  await nextTick()
  const reduceMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches === true
  diffRow.value[0]?.scrollIntoView?.({ block: 'nearest', behavior: reduceMotion ? 'auto' : 'smooth' })
}

function closeDiff() {
  ++diffSeq
  diffTarget.value = null
  diffView.value = null
  diffError.value = null
  diffLoading.value = false
}

function toggleDiff(meta: SnapshotMeta) {
  if (diffTarget.value?.id === meta.id) closeDiff()
  else void openDiff(meta)
}

async function openDiff(meta: SnapshotMeta) {
  const seq = ++diffSeq
  diffTarget.value = meta
  diffView.value = null
  diffError.value = null
  diffTab.value = 'diff'
  diffLoading.value = true
  void revealDiff()
  try {
    const view = await store.snapshotDiff(meta.id)
    if (seq !== diffSeq) return
    diffView.value = view
  } catch (error) {
    if (seq !== diffSeq) return
    diffError.value = error instanceof Error ? error.message : String(error)
  } finally {
    if (seq === diffSeq) {
      diffLoading.value = false
      void revealDiff()
    }
  }
}

async function copySnapshotText() {
  if (!diffView.value?.snapshot_text) return
  await store.copyText(diffView.value.snapshot_text, tr('已复制快照内容'))
}

async function confirmRollback() {
  const target = rollbackTarget.value
  if (!target || rollingBack.value) return
  rollingBack.value = true
  try {
    const result = await store.rollbackSnapshot(target.id)
    if (result) {
      rollbackTarget.value = null
      diffTarget.value = null
      diffView.value = null
      emit('rolledBack')
      await loadList()
    }
  } finally {
    rollingBack.value = false
  }
}

async function confirmDeleteSnapshot() {
  const target = deleteTarget.value
  if (!target || deleting.value) return
  deleting.value = true
  try {
    const removed = await store.deleteSnapshot(target.id)
    deleteTarget.value = null
    if (diffTarget.value?.id === target.id) {
      diffTarget.value = null
      diffView.value = null
    }
    await loadList()
    if (removed) {
      store.toast(tr('已删除快照'), 'success')
    }
  } catch (error) {
    store.toast(error instanceof Error ? error.message : String(error), 'error')
  } finally {
    deleting.value = false
  }
}

async function confirmClear() {
  if (clearing.value) return
  clearing.value = true
  try {
    const arg = scopeFilter.value === 'all' ? null : scopeFilter.value
    const count = await store.clearSnapshots(arg)
    clearConfirmOpen.value = false
    diffTarget.value = null
    diffView.value = null
    await loadList()
    store.toast(tr('已清理 {0} 条快照', { 0: count }), 'success')
  } catch (error) {
    store.toast(error instanceof Error ? error.message : String(error), 'error')
  } finally {
    clearing.value = false
  }
}
</script>

<template>
  <Modal
    :open="open"
    wide
    :title="tr('配置快照与回滚')"
    :subtitle="tr('配置变更前自动留存本地快照，支持差异对比与可逆回滚')"
    @close="emit('close')"
  >
    <div class="snap-modal stack" data-testid="snapshots-modal">
      <div class="snap-toolbar">
        <SelectField
          :model-value="scopeFilter"
          :options="scopeOptions"
          :sheet="compact"
          size="sm"
          :label="tr('筛选范围')"
          class="snap-scope-select"
          data-testid="snapshots-scope-filter"
          @update:model-value="onScopeFilterChange"
        />
        <span class="grow" />
        <button
          type="button"
          class="btn tonal sm"
          :aria-expanded="checkpointOpen"
          data-testid="snapshots-create-checkpoint-toggle"
          @click="toggleCheckpointForm"
        >
          <Icon name="plus" :size="14" />{{ tr('创建检查点') }}
        </button>
        <div class="menu-anchor">
          <button
            type="button"
            class="icon-btn sm menu-trigger"
            :aria-label="tr('更多操作')"
            :title="tr('更多操作')"
            aria-haspopup="menu"
            :aria-expanded="moreOpen"
            data-testid="snapshots-more-trigger"
            @click="moreOpen = !moreOpen"
          >
            <Icon name="more" :size="15" />
          </button>
          <Menu :open="moreOpen" :items="moreItems" :label="tr('更多操作')" @select="onMore" @close="moreOpen = false" />
        </div>
      </div>

      <form
        v-if="checkpointOpen"
        class="snap-checkpoint-form"
        data-testid="snapshot-checkpoint-form"
        @submit.prevent="submitCheckpoint"
      >
        <div class="snap-checkpoint-head">
          <strong class="small">{{ tr('手动检查点') }}</strong>
          <button
            type="button"
            class="icon-btn sm"
            :aria-label="tr('关闭')"
            @click="checkpointOpen = false"
          >
            <Icon name="x" :size="14" />
          </button>
        </div>
        <div class="snap-checkpoint-fields">
          <SelectField
            :model-value="checkpointTarget"
            :options="checkpointTargetOptions"
            :sheet="compact"
            size="sm"
            :label="tr('筛选范围')"
            class="snap-checkpoint-target"
            data-testid="snapshot-checkpoint-target"
            @update:model-value="(value) => { checkpointTarget = String(value); checkpointError = null }"
          />
          <input
            v-model="checkpointNote"
            type="text"
            class="snap-checkpoint-input"
            maxlength="120"
            :aria-label="tr('检查点备注（可选）')"
            :placeholder="tr('例如：修改分流规则前')"
            data-testid="snapshot-checkpoint-note"
            @input="checkpointError = null"
          />
        </div>
        <p v-if="checkpointError" class="field-error small" role="alert" data-testid="snapshot-checkpoint-error">
          <Icon name="alert" :size="13" /> {{ tr(checkpointError) }}
        </p>
        <div class="snap-checkpoint-actions">
          <button type="button" class="btn ghost sm" :disabled="checkpointBusy" @click="checkpointOpen = false">
            {{ tr('取消') }}
          </button>
          <button
            type="submit"
            class="btn primary sm"
            :disabled="checkpointBusy"
            data-testid="snapshot-checkpoint-submit"
          >
            <span v-if="checkpointBusy" class="spinner xs" aria-hidden="true" />
            {{ checkpointBusy ? tr('正在创建…') : tr('创建检查点') }}
          </button>
        </div>
      </form>

      <p v-if="loadError" class="field-error small" role="alert" data-testid="snapshots-error">
        <Icon name="alert" :size="13" /> {{ loadError }}
      </p>

      <div v-else-if="loading && !snapshots.length" class="snap-empty muted small">
        <span class="spinner xs" /> {{ tr('正在读取快照…') }}
      </div>

      <div v-else-if="!snapshots.length" class="snap-empty" data-testid="snapshots-empty">
        <Icon name="clock" :size="24" class="muted" />
        <strong>{{ tr('暂无本地快照') }}</strong>
        <p class="muted small">{{ tr('下次更新订阅、编辑 YAML、保存覆写或可视化分流规则前将自动创建快照。') }}</p>
      </div>

      <ul v-else class="snap-list" data-testid="snapshots-list">
        <template v-for="meta in snapshots" :key="meta.id">
        <li
          class="snap-card"
          :class="{ active: diffTarget?.id === meta.id }"
          :data-snapshot-id="meta.id"
          :data-testid="`snapshot-item-${meta.id}`"
        >
          <div class="snap-card-main grow min0">
            <div class="snap-card-head">
              <span class="tag sm" :class="triggerTone(meta.trigger)">
                {{ triggerLabel(meta.trigger) }}
              </span>
              <span class="tag sm">{{ scopeBadgeLabel(meta) }}</span>
              <span class="muted small" :title="formatFullTime(meta.created_ms)">
                {{ formatRelative(meta.created_ms) }}
              </span>
            </div>
            <div class="snap-card-meta small muted">
              <span v-if="meta.summary" class="ellipsis">{{ meta.summary }}</span>
              <span v-if="meta.proxy_count > 0">{{ tr('{0} 节点', { 0: meta.proxy_count }) }}</span>
              <span v-if="meta.rule_count > 0">{{ tr('{0} 规则', { 0: meta.rule_count }) }}</span>
              <span class="mono">{{ formatBytes(meta.byte_size) }}</span>
            </div>
          </div>

          <div class="snap-card-actions">
            <button
              type="button"
              class="btn ghost sm"
              :data-testid="`snapshot-diff-${meta.id}`"
              :aria-expanded="diffTarget?.id === meta.id"
              @click="toggleDiff(meta)"
            >
              <Icon name="code" :size="13" />{{ tr('对比差异') }}
            </button>
            <button
              type="button"
              class="btn tonal sm"
              :disabled="rollingBack"
              :data-testid="`snapshot-rollback-${meta.id}`"
              @click="rollbackTarget = meta"
            >
              <Icon name="undo" :size="13" />{{ tr('回滚') }}
            </button>
            <button
              type="button"
              class="icon-btn sm snap-delete-btn"
              :title="tr('删除快照')"
              :aria-label="tr('删除快照')"
              :data-testid="`snapshot-delete-${meta.id}`"
              @click="deleteTarget = meta"
            >
              <Icon name="trash" :size="14" />
            </button>
          </div>
        </li>
        <!-- The diff opens right under its own row; below the whole list it stayed out of view. -->
        <li v-if="diffTarget?.id === meta.id" ref="diffRow" class="snap-diff-row">
          <section
            class="override-preview snap-diff-panel"
            data-testid="snapshot-diff-panel"
            aria-live="polite"
          >
            <header>
              <strong class="small">
                {{ triggerLabel(diffTarget.trigger) }} · {{ scopeBadgeLabel(diffTarget) }}
              </strong>
              <span class="grow" />
              <Segmented
                v-if="diffView"
                v-model="diffTab"
                :options="DIFF_TABS"
                size="sm"
                :label="tr('查看方式')"
                data-testid="snapshot-diff-mode"
              />
              <button
                v-if="diffView?.snapshot_text"
                type="button"
                class="btn ghost xs"
                @click="copySnapshotText"
              >
                <Icon name="copy" :size="13" />{{ tr('复制') }}
              </button>
              <button
                type="button"
                class="btn primary xs"
                :disabled="rollingBack"
                data-testid="snapshot-diff-rollback"
                @click="rollbackTarget = diffTarget"
              >
                <Icon name="undo" :size="13" />{{ tr('回滚到此快照') }}
              </button>
              <button
                type="button"
                class="icon-btn sm"
                :aria-label="tr('关闭差异')"
                @click="closeDiff"
              >
                <Icon name="x" :size="14" />
              </button>
            </header>

            <div v-if="diffLoading" class="muted small snap-diff-loading">
              <span class="spinner xs" /> {{ tr('正在计算差异…') }}
            </div>
            <p v-else-if="diffError" class="field-error small" role="alert" data-testid="snapshot-diff-error">
              <Icon name="alert" :size="13" /> {{ diffError }}
            </p>
            <template v-else-if="diffView">
              <div v-if="diffTab === 'diff' && lineDiff" class="override-diff" data-testid="snapshot-diff-view">
                <div v-if="!lineDiff.lines.length" class="override-diff-empty muted small">
                  {{ tr('该快照内容与当前状态一致，没有差异。') }}
                </div>
                <template v-else>
                  <div class="override-diff-stats small mono">
                    <span class="muted">{{ tr('相对当前状态：') }}</span>
                    <span class="diff-stat-add">+{{ lineDiff.added }}</span>
                    <span class="diff-stat-del">-{{ lineDiff.removed }}</span>
                  </div>
                  <pre class="override-diff-lines mono small"><div
                    v-for="(line, idx) in lineDiff.lines"
                    :key="idx"
                    class="diff-line"
                    :class="line.kind"
                  ><span class="diff-sign" aria-hidden="true">{{ line.kind === 'add' ? '+' : line.kind === 'remove' ? '-' : line.kind === 'hunk' ? '⋮' : ' ' }}</span><span class="diff-text">{{ line.text }}</span></div></pre>
                  <p v-if="lineDiff.truncated" class="muted small override-diff-truncated">
                    {{ tr('差异较长，已截断显示；可切换至「快照内容」查看完整文本。') }}
                  </p>
                </template>
              </div>
              <pre v-else class="snap-raw-code mono small" data-testid="snapshot-raw-view">{{ diffView.snapshot_text }}</pre>
            </template>
          </section>
        </li>
        </template>
      </ul>
    </div>

    <template #footer>
      <span class="muted small grow">
        {{ tr('共 {0} 条本地快照 · 仅保存在本机，不随云同步上传', { 0: snapshots.length }) }}
      </span>
      <button type="button" class="btn primary" @click="emit('close')">{{ tr('关闭') }}</button>
    </template>
  </Modal>

  <!-- Rollback confirmation modal -->
  <Modal :open="Boolean(rollbackTarget)" :title="tr('确认回滚到历史快照？')" @close="rollbackTarget = null">
    <div v-if="rollbackTarget" class="stack-sm">
      <p>
        {{ tr('将恢复「{0}」在「{1}」保存的配置与关联规则状态。', {
          0: scopeBadgeLabel(rollbackTarget),
          1: triggerLabel(rollbackTarget.trigger),
        }) }}
      </p>
      <div class="banner small" role="status">
        <Icon name="info" :size="15" />
        <span>
          {{ tr('回滚前会自动将当前状态保存为一条「回滚前备份」快照，随时可撤销；若当前已连接，回滚后将安全重载生效。') }}
        </span>
      </div>
    </div>
    <template #footer>
      <button type="button" class="btn ghost" :disabled="rollingBack" @click="rollbackTarget = null">{{ tr('取消') }}</button>
      <button
        type="button"
        class="btn primary"
        :disabled="rollingBack"
        data-testid="confirm-rollback-snapshot"
        @click="confirmRollback"
      >
        <span v-if="rollingBack" class="spinner xs" aria-hidden="true" />
        {{ tr('确认回滚') }}
      </button>
    </template>
  </Modal>

  <!-- Delete single snapshot confirmation modal -->
  <Modal :open="Boolean(deleteTarget)" :title="tr('删除快照')" @close="deleteTarget = null">
    <p v-if="deleteTarget">
      {{ tr('确定删除「{0}」在「{1}」保存的快照？此操作无法撤销。', {
        0: scopeBadgeLabel(deleteTarget),
        1: triggerLabel(deleteTarget.trigger),
      }) }}
    </p>
    <template #footer>
      <button type="button" class="btn ghost" :disabled="deleting" @click="deleteTarget = null">{{ tr('取消') }}</button>
      <button
        type="button"
        class="btn danger"
        :disabled="deleting"
        data-testid="confirm-delete-snapshot"
        @click="confirmDeleteSnapshot"
      >
        <span v-if="deleting" class="spinner xs" aria-hidden="true" />
        {{ tr('确认删除') }}
      </button>
    </template>
  </Modal>

  <!-- Clear snapshots confirmation modal -->
  <Modal :open="clearConfirmOpen" :title="tr('清理本地快照')" @close="clearConfirmOpen = false">
    <p>
      {{ scopeFilter === 'all'
        ? tr('确定清空全部 {0} 条本地快照？此操作无法撤销，不影响当前正在使用的配置。', { 0: snapshots.length })
        : tr('确定清空当前筛选范围内的 {0} 条本地快照？此操作无法撤销。', { 0: snapshots.length }) }}
    </p>
    <template #footer>
      <button type="button" class="btn ghost" :disabled="clearing" @click="clearConfirmOpen = false">{{ tr('取消') }}</button>
      <button
        type="button"
        class="btn danger"
        :disabled="clearing"
        data-testid="confirm-clear-snapshots"
        @click="confirmClear"
      >
        <span v-if="clearing" class="spinner xs" aria-hidden="true" />
        {{ tr('确认清理') }}
      </button>
    </template>
  </Modal>
</template>

<style scoped>
.snap-modal {
  min-width: 0;
}

.snap-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.snap-scope-select {
  min-width: 180px;
  max-width: 300px;
}

.snap-checkpoint-form {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 14px;
  border-radius: var(--radius-card);
  border: 1px solid var(--accent-border);
  background: color-mix(in srgb, var(--accent-soft) 35%, var(--surface));
}

.snap-checkpoint-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.snap-checkpoint-fields {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.snap-checkpoint-target {
  flex: 1 1 180px;
  min-width: 160px;
}

.snap-checkpoint-input {
  flex: 2 1 220px;
  min-width: 180px;
  height: var(--input-h-sm);
  padding: 0 10px;
  border: 1px solid var(--border-input);
  border-radius: var(--radius-control);
  background: var(--surface);
  color: var(--text);
  font: inherit;
  font-size: var(--type-footnote, 13px);
}

.snap-checkpoint-input:focus {
  outline: none;
  border-color: var(--accent);
  box-shadow: 0 0 0 3px var(--accent-soft);
}

.snap-checkpoint-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

.snap-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  gap: 6px;
  padding: 28px 16px;
  border-radius: var(--radius-card);
  border: 1px dashed var(--border);
  background: var(--sunken);
}

.snap-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.snap-card {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 12px;
  border-radius: var(--radius-card);
  border: 1px solid var(--border);
  background: var(--surface);
}

.snap-card.active {
  border-color: var(--accent);
  background: color-mix(in srgb, var(--accent-soft) 35%, var(--surface));
}

.snap-card-main {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.snap-card-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.snap-card-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.snap-card-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  flex: none;
}

.snap-delete-btn {
  color: var(--text-3);
}

.snap-delete-btn:hover,
.snap-delete-btn:focus-visible {
  color: var(--poor-ink);
  background: var(--poor-soft);
}

.snap-diff-row {
  min-width: 0;
  scroll-margin: 8px;
}

.snap-diff-panel {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.snap-diff-loading {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 0;
}

.snap-raw-code {
  margin: 0;
  padding: 10px;
  border-radius: var(--radius-control);
  background: var(--sunken);
  border: 1px solid var(--border);
  max-height: 260px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}

.override-diff {
  border: 1px solid var(--border);
  border-radius: var(--radius-control);
  background: var(--sunken);
  overflow: hidden;
}

.override-diff-stats {
  display: flex;
  gap: 10px;
  padding: 6px 10px;
  border-bottom: 1px solid var(--border);
}

.diff-stat-add {
  color: var(--good-ink);
  font-weight: 600;
}

.diff-stat-del {
  color: var(--poor-ink);
  font-weight: 600;
}

.override-diff-lines {
  margin: 0;
  padding: 6px 0;
  max-height: 240px;
  overflow: auto;
  line-height: 1.55;
}

.diff-line {
  display: flex;
  gap: 6px;
  padding: 0 10px;
  white-space: pre-wrap;
  word-break: break-all;
}

.diff-line.add {
  background: color-mix(in srgb, var(--good) 14%, transparent);
  color: var(--good-ink);
}

.diff-line.remove {
  background: color-mix(in srgb, var(--poor) 14%, transparent);
  color: var(--poor-ink);
}

.diff-line.hunk {
  color: var(--text-3);
  justify-content: center;
  padding: 2px 10px;
}

.diff-sign {
  flex: none;
  width: 12px;
  user-select: none;
  opacity: 0.78;
}

.override-diff-empty,
.override-diff-truncated {
  padding: 10px 12px;
  margin: 0;
  text-align: center;
}
</style>
