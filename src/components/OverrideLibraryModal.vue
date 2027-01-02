<script setup lang="ts">
import { computed, defineComponent, h, ref, watch } from 'vue'
import { parseHttpUrl } from '../lib/httpUrl'
import { formatRelative, hostOf } from '../lib/format'
import { tr } from '../lib/i18n'
import { computeLineDiff } from '../lib/lineDiff'
import { useStore } from '../lib/store'
import type {
  FullOverridePreview,
  OverrideItemView,
  OverridePreview,
  OverrideSourceKind,
  PipelineStageSummary,
  SaveOverrideItemInput,
} from '../lib/types'
import { overrideLanguage, scriptTemplate, yamlTemplate, type OverrideLanguage } from '../lib/yaml/script'
import GroupedList from './GroupedList.vue'
import Icon from './Icon.vue'
import ListRow from './ListRow.vue'
import Menu, { type MenuItem } from './Menu.vue'
import Modal from './Modal.vue'
import RuleTargetWarnings from './RuleTargetWarnings.vue'
import TabActions from './resources/TabActions.vue'
import { useUnsavedGuard } from './resources/unsaved'
import UnsavedDialog from './resources/UnsavedDialog.vue'
import Segmented from './Segmented.vue'
import SelectField, { type SelectOption } from './SelectField.vue'
import Toggle from './Toggle.vue'
import YamlEditor from './YamlEditor.vue'

const REORDER_MIME = 'application/x-billow-reorder'

const props = withDefaults(
  defineProps<{
    open?: boolean
    profileId?: string | null
    compact?: boolean
    embedded?: boolean
  }>(),
  { open: true, embedded: false },
)

const emit = defineEmits<{
  close: []
}>()

const store = useStore()
const isBusy = (key: string): boolean => Boolean(store.busy[key])
const customProfileActive = computed(() => store.customProfileActive.value)
const snap = computed(() => store.snapshot.value)
const items = computed(() => store.overrideLibrary.value)
const profiles = computed(() => snap.value.profiles)

const selectedProfileId = ref<string>('')
const targetProfile = computed(
  () => profiles.value.find((p) => p.id === selectedProfileId.value) ?? null,
)
const profileOptions = computed<SelectOption[]>(() =>
  profiles.value.map((p) => {
    const source = p.kind === 'local' ? tr('本地') : hostOf(p.source)
    return {
      value: p.id,
      label: p.current ? `${p.name}（${tr('使用中')}）` : p.name,
      hint: source.toLowerCase() === p.name.trim().toLowerCase() ? undefined : source,
    }
  }),
)

const boundIds = computed<string[]>(() => {
  const raw = targetProfile.value?.override_ids ?? []
  const byId = new Map(items.value.map((item) => [item.id, item]))
  return raw.filter((id) => {
    const item = byId.get(id)
    return Boolean(item && !item.global)
  })
})

const boundItems = computed<OverrideItemView[]>(() => {
  const byId = new Map(items.value.map((item) => [item.id, item]))
  return boundIds.value.map((id) => byId.get(id)).filter((item): item is OverrideItemView => Boolean(item))
})

const INTERVALS = [
  { value: 0, get label() { return tr('不自动更新') } },
  { value: 6, get label() { return tr('每 6 小时') } },
  { value: 12, get label() { return tr('每 12 小时') } },
  { value: 24, get label() { return tr('每天') } },
  { value: 72, get label() { return tr('每 3 天') } },
  { value: 168, get label() { return tr('每周') } },
]

const SOURCE_OPTIONS = computed((): readonly { id: OverrideSourceKind; label: string }[] => [
  { id: 'local', label: tr('本地内容') },
  { id: 'remote', label: tr('远程 URL') },
])

const LANGUAGE_OPTIONS: readonly { id: OverrideLanguage; label: string }[] = [
  { id: 'yaml', label: 'YAML' },
  { id: 'javascript', label: 'JavaScript' },
]

const PREVIEW_MODE_OPTIONS = computed((): readonly { id: 'diff' | 'full'; label: string }[] => [
  { id: 'diff', label: tr('差异') },
  { id: 'full', label: tr('完整 YAML') },
])

interface ItemDraft {
  id: string | null
  name: string
  source_kind: OverrideSourceKind
  global: boolean
  enabled: boolean
  content: string
  url: string
  user_agent: string
  interval_hours: number
  language: OverrideLanguage
}

const editing = ref<ItemDraft | null>(null)
const initialDraftSnapshot = ref('')
const editorError = ref<string | null>(null)
/** Unfolded from the start only when it already holds a value of its own. */
const advancedOpen = ref(false)
const deleting = ref<OverrideItemView | null>(null)
const openMenuId = ref<string | null>(null)

const previewItem = ref<OverrideItemView | null>(null)
const previewResult = ref<(OverridePreview & { error: string | null }) | null>(null)
const previewBaseYaml = ref<string | null>(null)
const previewMode = ref<'diff' | 'full'>('diff')
const previewLoading = ref(false)
const confirmingScript = ref(false)
let previewSeq = 0

const fullPreviewOpen = ref(false)
const fullPreviewLoading = ref(false)
const fullPreview = ref<FullOverridePreview | null>(null)
const fullPreviewError = ref<string | null>(null)
const fullPreviewStage = ref<string>('')
const fullPreviewMode = ref<'diff' | 'full'>('diff')
let fullPreviewSeq = 0

const activePipelineStageIndex = computed(() => {
  const stages = fullPreview.value?.stages ?? []
  if (!stages.length) return -1
  const found = stages.findIndex((stage) => stage.stage === fullPreviewStage.value)
  return found >= 0 ? found : stages.length - 1
})

const activePipelineStage = computed<PipelineStageSummary | null>(() => {
  const stages = fullPreview.value?.stages ?? []
  const idx = activePipelineStageIndex.value
  return idx >= 0 ? (stages[idx] ?? null) : null
})

const previousPipelineStage = computed<PipelineStageSummary | null>(() => {
  const stages = fullPreview.value?.stages ?? []
  const idx = activePipelineStageIndex.value
  return idx > 0 ? (stages[idx - 1] ?? null) : null
})

const activePipelineDiff = computed(() => {
  const current = activePipelineStage.value
  const prev = previousPipelineStage.value
  if (!current || !prev || current.error) return null
  return computeLineDiff(prev.yaml_preview, current.yaml_preview)
})

const fullPreviewTruncatedLines = computed<number | null>(() => {
  if (activePipelineStage.value?.truncated) return activePipelineStage.value.total_lines
  if (fullPreview.value?.final_truncated) return fullPreview.value.final_total_lines
  return null
})

const draggingId = ref<string | null>(null)
const dragOverId = ref<string | null>(null)
const draggingBoundId = ref<string | null>(null)
const dragOverBoundId = ref<string | null>(null)

const previewDiff = computed(() => {
  if (!previewResult.value || previewResult.value.error || previewBaseYaml.value == null) return null
  return computeLineDiff(previewBaseYaml.value, previewResult.value.yaml)
})

const livePreviewItem = computed(() => {
  if (!previewItem.value) return null
  return items.value.find((item) => item.id === previewItem.value!.id) ?? previewItem.value
})

const knownNames = store.catalogNames

function draftSnapshot(draft: ItemDraft | null): string {
  if (!draft) return ''
  return JSON.stringify({
    id: draft.id,
    name: draft.name,
    source_kind: draft.source_kind,
    global: draft.global,
    enabled: draft.enabled,
    content: draft.content,
    url: draft.url,
    user_agent: draft.user_agent,
    interval_hours: draft.interval_hours,
  })
}

const isEditorDirty = computed(
  () => Boolean(editing.value) && draftSnapshot(editing.value) !== initialDraftSnapshot.value,
)

const { asking: askingDiscard, request: requestClose, keep: keepEditing, discard: discardDraft } = useUnsavedGuard(store, {
  dirty: () => isEditorDirty.value,
  busy: () => Boolean(store.busy['overrideLibrary:save']),
  discard: closeEditor,
})

function shortHash(hex: string): string {
  const clean = hex.trim()
  if (clean.length <= 16) return clean
  return `${clean.slice(0, 10)}…${clean.slice(-6)}`
}

function resetTargetProfile() {
  const preferred = props.profileId && profiles.value.some((p) => p.id === props.profileId)
    ? props.profileId
    : store.current.value?.id ?? profiles.value[0]?.id ?? ''
  selectedProfileId.value = preferred
}

watch(
  () => props.open,
  (open) => {
    if (!open) {
      ++previewSeq
      ++fullPreviewSeq
      keepEditing()
      deleting.value = null
      openMenuId.value = null
      draggingId.value = null
      dragOverId.value = null
      draggingBoundId.value = null
      dragOverBoundId.value = null
      return
    }
    ++previewSeq
    ++fullPreviewSeq
    openMenuId.value = null
    editing.value = null
    editorError.value = null
    previewItem.value = null
    previewResult.value = null
    previewBaseYaml.value = null
    fullPreviewOpen.value = false
    fullPreviewLoading.value = false
    fullPreview.value = null
    fullPreviewError.value = null
    fullPreviewStage.value = ''
    resetTargetProfile()
  },
  { immediate: true },
)

watch(
  () => props.profileId,
  (nextId) => {
    if (!props.open) return
    if (nextId && profiles.value.some((p) => p.id === nextId)) {
      selectedProfileId.value = nextId
    } else if (!selectedProfileId.value) {
      resetTargetProfile()
    }
  },
)

watch(profiles, (list) => {
  if (selectedProfileId.value && !list.some((p) => p.id === selectedProfileId.value)) {
    resetTargetProfile()
  }
})

watch(selectedProfileId, (next, prev) => {
  if (!props.open || next === prev) return
  if (previewItem.value) {
    const item = livePreviewItem.value ?? previewItem.value
    void openPreview(item, item.needs_script_confirmation)
  }
  if (fullPreviewOpen.value) {
    void openFullPipelinePreview()
  }
})

function startCreate() {
  openMenuId.value = null
  editorError.value = null
  previewItem.value = null
  previewResult.value = null
  closeFullPipelinePreview()
  const draft: ItemDraft = {
    id: null,
    name: '',
    source_kind: 'local',
    global: true,
    enabled: true,
    content: '',
    url: '',
    user_agent: '',
    interval_hours: 0,
    language: 'yaml',
  }
  advancedOpen.value = false
  editing.value = draft
  initialDraftSnapshot.value = draftSnapshot(draft)
}

function startEdit(item: OverrideItemView) {
  openMenuId.value = null
  editorError.value = null
  previewItem.value = null
  previewResult.value = null
  closeFullPipelinePreview()
  const draft: ItemDraft = {
    id: item.id,
    name: item.name,
    source_kind: item.source_kind,
    global: item.global,
    enabled: item.enabled,
    content: item.content,
    url: item.url,
    user_agent: item.user_agent,
    interval_hours: item.interval_hours,
    language: overrideLanguage(item.content),
  }
  advancedOpen.value = Boolean(item.user_agent)
  editing.value = draft
  initialDraftSnapshot.value = draftSnapshot(draft)
}

/** A new remote item refreshes daily unless told otherwise. */
function chooseSource(next: OverrideSourceKind) {
  const draft = editing.value
  if (!draft || draft.source_kind === next) return
  draft.source_kind = next
  if (!draft.id) draft.interval_hours = next === 'remote' ? 24 : 0
  editorError.value = null
}

function closeEditor() {
  editing.value = null
  editorError.value = null
}

function cancelEdit() {
  if (requestClose()) closeEditor()
}

const PanelShell = defineComponent({
  setup(_, { slots }) {
    return () => {
      if (props.embedded) {
        if (!props.open) return null
        return h('section', { class: ['ov-workspace', { card: editing.value }], 'data-testid': 'override-library-workspace' }, [
          editing.value
            ? h('div', { class: 'ov-embed-head' }, [
                h('h2', { class: 'ov-embed-title' }, editing.value.id ? tr('编辑覆写条目') : tr('新建覆写条目')),
              ])
            : null,
          slots.default?.(),
          slots.footer ? h('footer', { class: 'ov-embed-footer' }, slots.footer()) : null,
        ])
      }
      return h(
        Modal,
        {
          open: props.open,
          wide: true,
          title: editing.value ? (editing.value.id ? tr('编辑覆写条目') : tr('新建覆写条目')) : tr('覆写库'),
          beforeClose: () => requestClose(),
          onClose: () => emit('close'),
        },
        slots,
      )
    }
  },
})

function chooseDraftLanguage(next: OverrideLanguage) {
  const draft = editing.value
  if (!draft || draft.language === next) return
  draft.language = next
  if (!draft.content.trim()) {
    draft.content = next === 'javascript' ? scriptTemplate() : yamlTemplate()
  }
}

function insertDraftTemplate() {
  const draft = editing.value
  if (!draft) return
  draft.content = draft.language === 'javascript' ? scriptTemplate() : yamlTemplate()
}

function onDraftContentInput(value: string) {
  if (!editing.value) return
  editing.value.content = value
  if (overrideLanguage(value) === 'javascript') {
    editing.value.language = 'javascript'
  }
  editorError.value = null
}

async function saveDraft() {
  const draft = editing.value
  if (!draft || store.busy['overrideLibrary:save']) return
  editorError.value = null

  const name = draft.name.trim()
  if (!name) {
    editorError.value = tr('请填写覆写名称')
    return
  }
  if (draft.source_kind === 'remote') {
    const url = draft.url.trim()
    if (!parseHttpUrl(url)) {
      editorError.value = tr('远程覆写地址需要以 http:// 或 https:// 开头')
      return
    }
  }

  const input: SaveOverrideItemInput = {
    id: draft.id,
    name,
    source_kind: draft.source_kind,
    global: draft.global,
    enabled: draft.enabled,
    content: draft.content,
    url: draft.source_kind === 'remote' ? draft.url.trim() : '',
    user_agent: draft.source_kind === 'remote' ? draft.user_agent.trim() : '',
    interval_hours: draft.source_kind === 'remote' ? draft.interval_hours : 0,
  }

  const result = await store.saveOverrideItem(input)
  if (!result) {
    editorError.value = store.lastRunError.value ?? tr('保存覆写失败')
    return
  }

  const savedItem = draft.id
    ? result.override_library.find((item) => item.id === draft.id)
    : result.override_library[result.override_library.length - 1]
  editing.value = null
  editorError.value = null

  // For newly created remote overrides with empty cache, fetch immediately so user sees status.
  if (savedItem && savedItem.source_kind === 'remote' && !savedItem.content.trim()) {
    await store.refreshOverrideItem(savedItem.id)
  }
}

async function toggleItemEnabled(item: OverrideItemView, enabled: boolean) {
  if (enabled && item.needs_script_confirmation) {
    await openPreview(item, true)
    return
  }
  await store.setOverrideItemEnabled(item.id, enabled)
}

function isBoundToTarget(itemId: string): boolean {
  return boundIds.value.includes(itemId)
}

async function toggleBindItem(item: OverrideItemView) {
  const profile = targetProfile.value
  if (!profile || item.global) return
  const current = boundIds.value
  const next = current.includes(item.id)
    ? current.filter((id) => id !== item.id)
    : [...current, item.id]
  await store.setProfileOverrides(profile.id, next)
}

async function moveLibraryItem(index: number, delta: -1 | 1) {
  const list = items.value
  const nextIndex = index + delta
  if (nextIndex < 0 || nextIndex >= list.length) return
  const ids = list.map((item) => item.id)
  const [moved] = ids.splice(index, 1)
  ids.splice(nextIndex, 0, moved!)
  await store.reorderOverrideItems(ids)
}

async function moveBoundItem(index: number, delta: -1 | 1) {
  const profile = targetProfile.value
  if (!profile) return
  const ids = [...boundIds.value]
  const nextIndex = index + delta
  if (nextIndex < 0 || nextIndex >= ids.length) return
  const [moved] = ids.splice(index, 1)
  ids.splice(nextIndex, 0, moved!)
  await store.setProfileOverrides(profile.id, ids)
}

function onLibraryDragStart(event: DragEvent, id: string) {
  draggingId.value = id
  event.dataTransfer?.setData(REORDER_MIME, `override-item:${id}`)
  if (event.dataTransfer) event.dataTransfer.effectAllowed = 'move'
}

function onLibraryDragOver(event: DragEvent, targetId: string) {
  if (!draggingId.value && !event.dataTransfer?.types.includes(REORDER_MIME)) return
  event.preventDefault()
  if (event.dataTransfer) event.dataTransfer.dropEffect = 'move'
  dragOverId.value = targetId
}

async function onLibraryDrop(event: DragEvent, targetId: string) {
  event.preventDefault()
  const payload = event.dataTransfer?.getData(REORDER_MIME) || ''
  const sourceId = draggingId.value || (payload.startsWith('override-item:') ? payload.slice('override-item:'.length) : '')
  draggingId.value = null
  dragOverId.value = null
  if (!sourceId || sourceId === targetId) return
  const ids = items.value.map((item) => item.id)
  const from = ids.indexOf(sourceId)
  const to = ids.indexOf(targetId)
  if (from < 0 || to < 0) return
  const [moved] = ids.splice(from, 1)
  ids.splice(to, 0, moved!)
  await store.reorderOverrideItems(ids)
}

function onLibraryDragEnd() {
  draggingId.value = null
  dragOverId.value = null
}

function onBoundDragStart(event: DragEvent, id: string) {
  draggingBoundId.value = id
  event.dataTransfer?.setData(REORDER_MIME, `profile-override:${id}`)
  if (event.dataTransfer) event.dataTransfer.effectAllowed = 'move'
}

function onBoundDragOver(event: DragEvent, targetId: string) {
  if (!draggingBoundId.value && !event.dataTransfer?.types.includes(REORDER_MIME)) return
  event.preventDefault()
  if (event.dataTransfer) event.dataTransfer.dropEffect = 'move'
  dragOverBoundId.value = targetId
}

async function onBoundDrop(event: DragEvent, targetId: string) {
  event.preventDefault()
  const payload = event.dataTransfer?.getData(REORDER_MIME) || ''
  const sourceId =
    draggingBoundId.value || (payload.startsWith('profile-override:') ? payload.slice('profile-override:'.length) : '')
  draggingBoundId.value = null
  dragOverBoundId.value = null
  const profile = targetProfile.value
  if (!profile || !sourceId || sourceId === targetId) return
  const ids = [...boundIds.value]
  const from = ids.indexOf(sourceId)
  const to = ids.indexOf(targetId)
  if (from < 0 || to < 0) return
  const [moved] = ids.splice(from, 1)
  ids.splice(to, 0, moved!)
  await store.setProfileOverrides(profile.id, ids)
}

function onBoundDragEnd() {
  draggingBoundId.value = null
  dragOverBoundId.value = null
}

async function refreshRemote(item: OverrideItemView) {
  await store.refreshOverrideItem(item.id)
  if (previewItem.value?.id === item.id) {
    const refreshed = items.value.find((entry) => entry.id === item.id)
    if (refreshed) {
      await openPreview(refreshed, refreshed.needs_script_confirmation)
    }
  }
}

function closeFullPipelinePreview() {
  ++fullPreviewSeq
  fullPreviewOpen.value = false
  fullPreviewLoading.value = false
  fullPreview.value = null
  fullPreviewError.value = null
  fullPreviewStage.value = ''
}

async function openFullPipelinePreview() {
  const profile = targetProfile.value
  if (!profile) return
  closePreview()
  const seq = ++fullPreviewSeq
  fullPreviewOpen.value = true
  fullPreviewLoading.value = true
  fullPreviewError.value = null
  fullPreviewMode.value = 'diff'
  try {
    const result = await store.previewFullOverridePipeline(profile.id, null)
    if (seq !== fullPreviewSeq) return
    fullPreview.value = result
    const preferred =
      result.error_stage ||
      result.stages[result.stages.length - 1]?.stage ||
      ''
    fullPreviewStage.value = preferred
  } catch (error) {
    if (seq !== fullPreviewSeq) return
    fullPreview.value = null
    fullPreviewError.value = error instanceof Error ? error.message : String(error)
  } finally {
    if (seq === fullPreviewSeq) fullPreviewLoading.value = false
  }
}

async function copyFullPipelineYaml() {
  const yaml = activePipelineStage.value?.yaml_preview || fullPreview.value?.final_yaml
  if (!yaml) return
  await store.copyText(yaml, tr('已复制预览结果'))
}

function closePreview() {
  ++previewSeq
  previewLoading.value = false
  previewItem.value = null
  previewResult.value = null
  previewBaseYaml.value = null
}

async function openPreview(item: OverrideItemView, allowUnconfirmed = false) {
  closeFullPipelinePreview()
  const seq = ++previewSeq
  previewItem.value = item
  previewResult.value = null
  previewBaseYaml.value = null
  previewMode.value = 'diff'
  const profile = targetProfile.value
  if (!profile) {
    previewLoading.value = false
    previewResult.value = {
      yaml: item.content,
      logs: [],
      steps: [],
      error: null,
    }
    previewMode.value = 'full'
    return
  }
  previewLoading.value = true
  try {
    const [result, base] = await Promise.all([
      store.previewOverrideItem(profile.id, item.id, allowUnconfirmed || item.needs_script_confirmation),
      store.backend.content(profile.id).catch(() => null),
    ])
    if (seq !== previewSeq) return
    previewBaseYaml.value = base
    previewResult.value = { ...result, error: null }
    if (base == null) previewMode.value = 'full'
  } catch (error) {
    if (seq !== previewSeq) return
    previewResult.value = {
      yaml: '',
      logs: [],
      steps: [],
      error: error instanceof Error ? error.message : String(error),
    }
  } finally {
    if (seq === previewSeq) previewLoading.value = false
  }
}

async function confirmRemoteScript() {
  const item = livePreviewItem.value
  if (!item || !item.needs_script_confirmation || confirmingScript.value) return
  confirmingScript.value = true
  try {
    const res = await store.confirmOverrideScript(item.id, item.content_sha256)
    if (res) {
      const updated = res.override_library.find((entry) => entry.id === item.id)
      if (updated) {
        if (!updated.enabled) {
          await store.setOverrideItemEnabled(updated.id, true)
        }
        await openPreview(updated, false)
      }
    }
  } finally {
    confirmingScript.value = false
  }
}

async function confirmDelete() {
  const target = deleting.value
  if (!target) return
  const res = await store.deleteOverrideItem(target.id)
  if (res) {
    if (previewItem.value?.id === target.id) {
      previewItem.value = null
      previewResult.value = null
    }
    deleting.value = null
  }
}

async function copyPreviewYaml() {
  if (!previewResult.value?.yaml) return
  await store.copyText(previewResult.value.yaml, tr('已复制预览结果'))
}

function remoteIntervalLabel(hours: number): string {
  return INTERVALS.find((opt) => opt.value === hours)?.label ?? tr('不自动更新')
}

function itemMenuItems(item: OverrideItemView, index: number): MenuItem[] {
  const menu: MenuItem[] = [
    {
      id: 'preview',
      label: item.needs_script_confirmation ? tr('预览并确认脚本') : tr('预览'),
      icon: item.needs_script_confirmation ? 'shield' : 'play',
      warn: item.needs_script_confirmation,
      testId: `override-preview-${item.id}`,
    },
  ]
  if (item.source_kind === 'remote') {
    const refreshing = isBusy(`overrideLibrary:refresh:${item.id}`)
    menu.push({
      id: 'refresh',
      label: refreshing ? tr('刷新中') : tr('刷新'),
      icon: 'refresh',
      disabled: refreshing,
      reason: tr('刷新中'),
      testId: `override-refresh-${item.id}`,
    })
  }
  if (items.value.length > 1) {
    const reordering = isBusy('overrideLibrary:reorder')
    menu.push(
      {
        id: 'up',
        label: tr('上移'),
        icon: 'up',
        divider: true,
        disabled: index === 0 || reordering,
        testId: `override-up-${item.id}`,
      },
      {
        id: 'down',
        label: tr('下移'),
        icon: 'down',
        disabled: index === items.value.length - 1 || reordering,
        testId: `override-down-${item.id}`,
      },
    )
  }
  menu.push({
    id: 'delete',
    label: tr('删除'),
    icon: 'trash',
    danger: true,
    testId: `override-delete-${item.id}`,
  })
  return menu
}

function onItemMenuSelect(item: OverrideItemView, index: number, menuItem: MenuItem) {
  openMenuId.value = null
  if (menuItem.id === 'preview') {
    void openPreview(item, item.needs_script_confirmation)
  } else if (menuItem.id === 'refresh') {
    void refreshRemote(item)
  } else if (menuItem.id === 'up') {
    void moveLibraryItem(index, -1)
  } else if (menuItem.id === 'down') {
    void moveLibraryItem(index, 1)
  } else if (menuItem.id === 'delete') {
    deleting.value = item
  }
}
</script>

<template>
  <PanelShell>
    <div class="ov-lib" data-testid="override-library-modal">
      <!-- Editor Sub-view -->
      <form
        v-if="editing"
        id="override-item-form"
        class="stack"
        novalidate
        data-testid="override-item-editor"
        @submit.prevent="saveDraft"
      >
        <div class="ov-edit-top">
          <label class="field grow">
            <span>{{ tr('名称') }}</span>
            <input
              v-model="editing.name"
              type="text"
              maxlength="80"
              :placeholder="tr('例如：全局 DNS 优化 / 公司分流脚本')"
              data-testid="override-item-name"
              @input="editorError = null"
            />
          </label>
          <div class="field">
            <span>{{ tr('来源') }}</span>
            <Segmented
              :model-value="editing.source_kind"
              :options="SOURCE_OPTIONS"
              size="sm"
              :label="tr('覆写来源')"
              data-testid="override-item-source"
              @update:model-value="chooseSource"
            />
          </div>
        </div>

        <div class="ov-edit-switches">
          <div class="ov-switch-item">
            <Toggle
              v-model="editing.global"
              :label="tr('全局生效')"
              data-testid="override-item-global"
            />
            <div>
              <strong class="small">{{ tr('全局生效') }}</strong>
              <p v-if="!editing.global" class="muted small">{{ tr('只用于在覆写库中关联了它的配置') }}</p>
            </div>
          </div>
          <div class="ov-switch-item">
            <Toggle
              v-model="editing.enabled"
              :label="tr('启用')"
              data-testid="override-item-enabled"
            />
            <strong class="small">{{ tr('启用') }}</strong>
          </div>
        </div>

        <template v-if="editing.source_kind === 'remote'">
          <label class="field">
            <span>{{ tr('远程覆写 URL') }}</span>
            <input
              v-model="editing.url"
              type="url"
              spellcheck="false"
              placeholder="https://example.com/override.yaml"
              data-testid="override-item-url"
              @input="editorError = null"
            />
            <span class="muted small">{{ tr('支持远程 YAML 或 JavaScript 文件；远程 JS 脚本首次启用或变更后需预览确认才会执行。') }}</span>
          </label>
          <details class="ov-remote-advanced" :open="advancedOpen" data-testid="override-remote-advanced">
            <summary class="ov-advanced-summary">
              <Icon name="chevron-right" :size="14" class="ov-advanced-chevron" />
              <span class="grow small">{{ tr('高级选项') }}</span>
              <span class="muted small">
                {{ remoteIntervalLabel(editing.interval_hours) }}<template v-if="editing.user_agent.trim()"> · UA</template>
              </span>
            </summary>
            <div class="ov-remote-grid">
              <div class="field">
                <span>{{ tr('定时刷新') }}</span>
                <SelectField
                  :model-value="editing.interval_hours"
                  :options="INTERVALS"
                  :sheet="compact"
                  :label="tr('定时刷新')"
                  class="field-select"
                  data-testid="override-item-interval"
                  @update:model-value="(val) => { editing!.interval_hours = Number(val) }"
                />
              </div>
              <label class="field">
                <span>{{ tr('自定义 User-Agent（可选）') }}</span>
                <input
                  v-model="editing.user_agent"
                  type="text"
                  maxlength="256"
                  spellcheck="false"
                  :placeholder="tr('留空使用默认 User-Agent')"
                  data-testid="override-item-ua"
                />
              </label>
            </div>
          </details>
          <div v-if="editing.content.trim()" class="field">
            <span>{{ tr('当前已缓存内容（只读）') }}</span>
            <YamlEditor
              class="editor ov-editor-box readonly"
              :model-value="editing.content"
              :language="editing.language"
              readonly
              :label="tr('远程覆写缓存内容')"
            />
          </div>
        </template>

        <template v-else>
          <div class="override-bar">
            <Segmented
              :model-value="editing.language"
              :options="LANGUAGE_OPTIONS"
              size="sm"
              :label="tr('覆写类型')"
              data-testid="override-item-language"
              @update:model-value="chooseDraftLanguage"
            />
            <button
              v-if="!editing.content.trim()"
              type="button"
              class="btn ghost sm"
              data-testid="override-item-template"
              @click="insertDraftTemplate"
            >
              <Icon name="plus" :size="14" />{{ tr('插入示例') }}
            </button>
          </div>
          <div data-testid="override-item-content-wrap">
            <YamlEditor
              class="editor ov-editor-box"
              :model-value="editing.content"
              :names="knownNames"
              override
              :language="editing.language"
              :label="tr('覆写内容')"
              :placeholder="editing.language === 'yaml'
                ? tr('# 示例：\n+rules:\n  - DOMAIN-SUFFIX,corp.example,DIRECT')
                : '// function main(config, profileName) { return config }'"
              @update:model-value="onDraftContentInput"
              @save="saveDraft"
            />
          </div>
        </template>

        <p v-if="editorError" class="field-error small" role="alert" data-testid="override-item-error">
          <Icon name="alert" :size="13" /> {{ editorError }}
        </p>
      </form>

      <!-- Main Library View -->
      <div v-else class="stack">
        <TabActions :inline="!embedded">
          <button
            v-if="targetProfile"
            type="button"
            class="btn ghost sm"
            :class="{ active: fullPreviewOpen }"
            :aria-label="tr('全链路预览')"
            :title="tr('全链路预览')"
            :aria-expanded="fullPreviewOpen"
            data-testid="open-full-pipeline-preview"
            @click="fullPreviewOpen ? closeFullPipelinePreview() : openFullPipelinePreview()"
          >
            <Icon v-if="compact" name="eye" :size="18" />
            <template v-else>{{ tr('预览') }}</template>
          </button>
          <button type="button" class="btn ghost sm" :aria-label="tr('添加覆写')" data-testid="add-local-override" @click="startCreate">
            <Icon v-if="compact" name="plus" :size="18" />
            <template v-else>{{ tr('添加') }}</template>
          </button>
        </TabActions>
        <GroupedList v-if="profiles.length > 0">
          <ListRow :title="tr('目标配置')">
            <template #actions>
              <SelectField
                :model-value="selectedProfileId"
                :options="profileOptions"
                :sheet="compact"
                size="sm"
                :label="tr('目标配置')"
                :title="targetProfile?.name"
                class="ov-profile-select"
                data-testid="override-target-profile"
                @update:model-value="(val) => { selectedProfileId = String(val) }"
              />
            </template>
          </ListRow>
        </GroupedList>
        <p v-else class="muted small">
          {{ tr('纯自建节点模式暂不应用订阅覆写库条目（仅应用全局可视化分流规则）') }}
        </p>

        <div
          v-if="customProfileActive"
          class="banner small"
          role="status"
          data-testid="override-custom-scope-note"
        >
          <Icon name="info" :size="14" />
          <span>{{ tr('当前正在使用纯自建节点模式，订阅覆写库仅对订阅/本地 YAML 配置生效。') }}</span>
        </div>

        <!-- Per-profile bound override execution order -->
        <section
          v-if="targetProfile && boundItems.length > 1"
          class="ov-bound-card stack-xs"
          data-testid="override-bound-order"
        >
          <header class="ov-bound-head">
            <strong class="small">{{ tr('「{0}」关联覆写执行顺序', { 0: targetProfile.name }) }}</strong>
            <span class="muted small">{{ tr('在全局覆写之后按序叠加') }}</span>
          </header>
          <ul class="ov-bound-list">
            <li
              v-for="(item, idx) in boundItems"
              :key="item.id"
              class="ov-bound-row"
              :class="{ 'drag-over': dragOverBoundId === item.id, disabled: !item.enabled }"
              draggable="true"
              :data-testid="`bound-override-${item.id}`"
              @dragstart="onBoundDragStart($event, item.id)"
              @dragover="onBoundDragOver($event, item.id)"
              @drop="onBoundDrop($event, item.id)"
              @dragend="onBoundDragEnd"
            >
              <span class="ov-order-num mono muted">{{ idx + 1 }}</span>
              <span class="ellipsis grow small">{{ item.name }}</span>
              <span class="plain-tag">{{ item.kind === 'script' ? 'JS' : 'YAML' }}</span>
              <button
                type="button"
                class="icon-btn xs"
                :disabled="idx === 0 || isBusy(`overrideLibrary:bind:${targetProfile.id}`)"
                :aria-label="tr('上移 {0}', { 0: item.name })"
                :title="tr('上移')"
                :data-testid="`bound-override-up-${item.id}`"
                @click="moveBoundItem(idx, -1)"
              >
                <Icon name="up" :size="12" />
              </button>
              <button
                type="button"
                class="icon-btn xs"
                :disabled="idx === boundItems.length - 1 || isBusy(`overrideLibrary:bind:${targetProfile.id}`)"
                :aria-label="tr('下移 {0}', { 0: item.name })"
                :title="tr('下移')"
                :data-testid="`bound-override-down-${item.id}`"
                @click="moveBoundItem(idx, 1)"
              >
                <Icon name="down" :size="12" />
              </button>
              <button
                type="button"
                class="icon-btn xs"
                :aria-label="tr('取消关联 {0}', { 0: item.name })"
                :title="tr('取消关联')"
                :data-testid="`bound-override-remove-${item.id}`"
                @click="toggleBindItem(item)"
              >
                <Icon name="x" :size="12" />
              </button>
            </li>
          </ul>
        </section>

        <!-- Library Items List -->
        <div v-if="!items.length" class="ov-empty" data-testid="override-library-empty">
          <strong>{{ tr('覆写库为空') }}</strong>
          <p class="muted small">{{ tr('创建可复用的 YAML 或 JavaScript 覆写，设为全局或按配置按序叠加。') }}</p>
        </div>

        <ul v-else class="ov-list" data-testid="override-library-list">
          <li
            v-for="(item, index) in items"
            :key="item.id"
            class="ov-card"
            :class="{
              disabled: !item.enabled,
              'needs-confirm': item.needs_script_confirmation,
              'has-error': Boolean(item.failure),
              'drag-over': dragOverId === item.id,
            }"
            draggable="true"
            :data-override-id="item.id"
            :data-testid="`override-item-${item.id}`"
            @dragstart="onLibraryDragStart($event, item.id)"
            @dragover="onLibraryDragOver($event, item.id)"
            @drop="onLibraryDrop($event, item.id)"
            @dragend="onLibraryDragEnd"
          >
            <div class="ov-card-top">
              <div class="ov-card-main grow min0">
                <div class="ov-card-title-row">
                  <button
                    type="button"
                    class="ov-card-name ellipsis"
                    :title="tr('编辑 {0}', { 0: item.name })"
                    :aria-label="tr('编辑 {0}', { 0: item.name })"
                    :data-testid="`override-edit-${item.id}`"
                    @click="startEdit(item)"
                  >{{ item.name }}</button>
                  <span
                    v-if="item.needs_script_confirmation"
                    class="tag warn sm"
                    :data-testid="`override-unconfirmed-${item.id}`"
                  >
                    {{ tr('待确认脚本') }}
                  </span>
                </div>
                <div class="ov-card-meta small muted">
                  <span v-if="item.global">{{ tr('全局') }}</span>
                  <span v-else-if="!targetProfile">{{ tr('按配置') }}</span>
                  <span>{{ item.kind === 'script' ? 'JS' : 'YAML' }}</span>
                  <span v-if="item.source_kind === 'remote' && item.url" class="ellipsis">{{ hostOf(item.url) || tr('远程') }}</span>
                  <span v-else>{{ tr('本地') }}</span>
                  <span v-if="item.source_kind === 'remote' && item.updated_ms">
                    {{ tr('更新于 {0}', { 0: formatRelative(item.updated_ms) }) }}
                  </span>
                </div>
              </div>

              <div class="ov-card-actions">
                <button
                  v-if="!item.global && targetProfile"
                  type="button"
                  class="btn ghost sm ov-link"
                  :aria-pressed="isBoundToTarget(item.id)"
                  :title="isBoundToTarget(item.id) ? tr('取消关联') : tr('关联当前配置')"
                  :aria-label="isBoundToTarget(item.id) ? tr('已关联当前配置') : tr('关联当前配置')"
                  :disabled="isBusy(`overrideLibrary:bind:${targetProfile.id}`)"
                  :data-testid="`override-bind-${item.id}`"
                  @click="toggleBindItem(item)"
                >
                  <Icon :name="isBoundToTarget(item.id) ? 'check' : 'plus'" :size="12" />
                  {{ isBoundToTarget(item.id) ? tr('已关联') : tr('关联') }}
                </button>
                <button
                  v-if="item.needs_script_confirmation"
                  type="button"
                  class="btn sm"
                  :data-testid="`override-review-script-${item.id}`"
                  @click="openPreview(item, true)"
                >
                  {{ tr('预览并确认脚本') }}
                </button>
                <Toggle
                  :model-value="item.enabled"
                  :busy="isBusy(`overrideLibrary:toggle:${item.id}`)"
                  :label="item.name"
                  :data-testid="`override-toggle-${item.id}`"
                  @update:model-value="(val) => toggleItemEnabled(item, val)"
                />
                <div class="menu-anchor">
                  <button
                    type="button"
                    class="icon-btn sm menu-trigger"
                    :aria-label="tr('更多操作')"
                    :title="tr('更多操作')"
                    aria-haspopup="menu"
                    :aria-expanded="openMenuId === item.id"
                    :data-testid="`override-more-${item.id}`"
                    @click="openMenuId = openMenuId === item.id ? null : item.id"
                  >
                    <Icon name="more" :size="14" />
                  </button>
                  <Menu
                    :open="openMenuId === item.id"
                    :items="itemMenuItems(item, index)"
                    :label="tr('更多操作')"
                    @select="(menuItem) => onItemMenuSelect(item, index, menuItem)"
                    @close="openMenuId = null"
                  />
                </div>
              </div>
            </div>

            <p v-if="item.failure" class="field-error small ov-card-alert" role="alert" :data-testid="`override-failure-${item.id}`">
              <Icon name="alert" :size="13" />
              <span>{{ item.failure }}</span>
            </p>
          </li>
        </ul>

        <!-- Full Pipeline Stage-by-Stage Preview Panel (R4) -->
        <section
          v-if="fullPreviewOpen"
          class="override-preview ov-preview-panel"
          data-testid="full-pipeline-preview-panel"
          aria-live="polite"
        >
          <header>
            <strong class="small">{{ tr('完整生效链路预览') }}</strong>
            <span v-if="fullPreview" class="plain-tag">{{ fullPreview.profile_name }}</span>
            <span class="grow" />
            <Segmented
              v-if="activePipelineStage && activePipelineStageIndex > 0 && !activePipelineStage.error"
              v-model="fullPreviewMode"
              :options="PREVIEW_MODE_OPTIONS"
              size="sm"
              :label="tr('预览视图')"
              data-testid="full-pipeline-preview-mode"
            />
            <button
              v-if="activePipelineStage?.yaml_preview || fullPreview?.final_yaml"
              type="button"
              class="btn ghost xs"
              data-testid="full-pipeline-copy-yaml"
              @click="copyFullPipelineYaml"
            >
              <Icon name="copy" :size="13" />{{ tr('复制') }}
            </button>
            <button
              type="button"
              class="icon-btn sm"
              :aria-label="tr('关闭预览')"
              data-testid="full-pipeline-close"
              @click="closeFullPipelinePreview"
            >
              <Icon name="x" :size="14" />
            </button>
          </header>

          <div v-if="fullPreviewLoading" class="ov-preview-loading muted small">
            <span class="spinner xs" /> {{ tr('正在生成预览…') }}
          </div>
          <p v-else-if="fullPreviewError" class="field-error small" role="alert" data-testid="full-pipeline-error">
            <Icon name="alert" :size="13" /> {{ fullPreviewError }}
          </p>
          <template v-else-if="fullPreview">
            <div v-if="fullPreview.error" class="banner danger small" role="alert" data-testid="full-pipeline-stage-error">
              <Icon name="alert" :size="15" />
              <div class="grow stack-xs">
                <strong>{{ tr('阶段出错') }}<template v-if="fullPreview.error_stage"> · {{ fullPreview.error_stage }}</template></strong>
                <span>{{ fullPreview.error }}</span>
              </div>
            </div>

            <div
              v-if="fullPreviewTruncatedLines != null"
              class="banner info small"
              role="status"
              data-testid="full-pipeline-truncated"
            >
              <Icon name="info" :size="15" />
              <span>{{ tr('当前预览已按上限截断（共 {0} 行）', { 0: fullPreviewTruncatedLines }) }}</span>
            </div>

            <RuleTargetWarnings :warnings="fullPreview.rule_warnings" />
            <div
              v-if="fullPreview.visual_rule_warnings.length"
              class="banner warn small"
              role="status"
              data-testid="full-pipeline-vr-warnings"
            >
              <Icon name="alert" :size="14" />
              <span>{{ fullPreview.visual_rule_warnings.map((w) => w.reason).join(' · ') }}</span>
            </div>

            <div class="ov-pipeline-stages" role="tablist" :aria-label="tr('完整生效链路预览')">
              <button
                v-for="stage in fullPreview.stages"
                :key="stage.stage"
                type="button"
                role="tab"
                class="chip-btn ov-stage-tab"
                :class="{ active: activePipelineStage?.stage === stage.stage, warn: Boolean(stage.error) }"
                :aria-selected="activePipelineStage?.stage === stage.stage"
                :data-testid="`pipeline-stage-${stage.stage}`"
                @click="fullPreviewStage = stage.stage"
              >
                <span>{{ tr(stage.label) }}</span>
                <span v-if="stage.error" class="tag danger sm">{{ tr('阶段出错') }}</span>
                <span v-else-if="stage.added_lines || stage.removed_lines" class="mono small muted">
                  +{{ stage.added_lines }}/-{{ stage.removed_lines }}
                </span>
              </button>
            </div>

            <template v-if="activePipelineStage">
              <div class="ov-stage-meta small">
                <span class="mono muted">
                  {{ activePipelineStage.counts.proxies }} proxies · {{ activePipelineStage.counts.proxy_groups }} groups · {{ activePipelineStage.counts.rules }} rules · {{ activePipelineStage.total_lines }} lines
                </span>
                <span class="grow" />
                <span class="muted">{{ tr('变更键') }}:</span>
                <template v-if="activePipelineStage.changed_keys.length">
                  <span v-for="key in activePipelineStage.changed_keys" :key="key" class="plain-tag mono">{{ key }}</span>
                </template>
                <span v-else class="muted">{{ tr('无变更') }}</span>
              </div>

              <p v-if="activePipelineStage.error" class="field-error small" role="alert">
                <Icon name="alert" :size="13" /> {{ activePipelineStage.error }}
              </p>

              <ul v-if="activePipelineStage.steps.length" class="ov-steps-list" data-testid="full-pipeline-steps">
                <li v-for="(step, idx) in activePipelineStage.steps" :key="`${step.source_id}-${idx}`" class="ov-step-item small">
                  <div class="ov-step-head">
                    <strong>{{ step.name }}</strong>
                    <span class="plain-tag mono">{{ step.kind }}</span>
                    <span v-if="step.skipped_reason" class="tag warn sm">{{ step.skipped_reason }}</span>
                    <span v-if="step.error" class="tag danger sm">{{ step.error }}</span>
                  </div>
                  <ol v-if="step.logs.length" class="override-logs mono small">
                    <li v-for="(line, lIdx) in step.logs" :key="lIdx">{{ line }}</li>
                  </ol>
                </li>
              </ul>

              <div v-if="fullPreview.logs.length && !activePipelineStage.steps.some((s) => s.logs.length)" class="stack-xs">
                <span class="small muted">{{ tr('脚本日志') }}</span>
                <ol class="override-logs mono small" data-testid="full-pipeline-logs">
                  <li v-for="(line, idx) in fullPreview.logs" :key="idx">{{ line }}</li>
                </ol>
              </div>

              <template v-if="!activePipelineStage.error">
                <div
                  v-if="fullPreviewMode === 'diff' && activePipelineDiff"
                  class="override-diff"
                  data-testid="full-pipeline-diff"
                >
                  <div v-if="!activePipelineDiff.lines.length" class="override-diff-empty muted small">
                    {{ tr('无变更') }}
                  </div>
                  <template v-else>
                    <div class="override-diff-stats small mono">
                      <span class="diff-stat-add">+{{ activePipelineDiff.added }}</span>
                      <span class="diff-stat-del">-{{ activePipelineDiff.removed }}</span>
                    </div>
                    <pre class="override-diff-lines mono small"><div
                      v-for="(line, idx) in activePipelineDiff.lines"
                      :key="idx"
                      class="diff-line"
                      :class="line.kind"
                    ><span class="diff-sign" aria-hidden="true">{{ line.kind === 'add' ? '+' : line.kind === 'remove' ? '-' : line.kind === 'hunk' ? '⋮' : ' ' }}</span><span class="diff-text">{{ line.text }}</span></div></pre>
                  </template>
                </div>
                <YamlEditor
                  v-else
                  class="editor preview-editor readonly"
                  :model-value="activePipelineStage.yaml_preview"
                  readonly
                  :label="tr('完整生效链路预览')"
                />
              </template>
            </template>
          </template>
        </section>

        <!-- Preview & Remote JS Confirmation Panel -->
        <section
          v-if="livePreviewItem"
          class="override-preview ov-preview-panel"
          data-testid="override-item-preview-panel"
          aria-live="polite"
        >
          <header>
            <strong class="small">{{ tr('预览 · {0}', { 0: livePreviewItem.name }) }}</strong>
            <span class="plain-tag mono">{{ livePreviewItem.kind === 'script' ? 'JavaScript' : 'YAML' }}</span>
            <span
              v-if="livePreviewItem.content_sha256"
              class="muted small mono"
              :title="`SHA-256: ${livePreviewItem.content_sha256}`"
              data-testid="override-preview-sha"
            >
              SHA-256: {{ shortHash(livePreviewItem.content_sha256) }}
            </span>
            <span class="grow" />
            <Segmented
              v-if="previewResult && !previewResult.error && previewBaseYaml != null"
              v-model="previewMode"
              :options="PREVIEW_MODE_OPTIONS"
              size="sm"
              :label="tr('预览视图')"
              data-testid="override-item-preview-mode"
            />
            <button
              v-if="previewResult?.yaml"
              type="button"
              class="btn ghost xs"
              @click="copyPreviewYaml"
            >
              <Icon name="copy" :size="13" />{{ tr('复制') }}
            </button>
            <button
              type="button"
              class="icon-btn sm"
              :aria-label="tr('关闭预览')"
              @click="closePreview"
            >
              <Icon name="x" :size="14" />
            </button>
          </header>

          <div
            v-if="livePreviewItem.needs_script_confirmation"
            class="banner warn small ov-script-confirm-banner"
            role="status"
            data-testid="override-script-confirm-banner"
          >
            <Icon name="shield" :size="15" />
            <div class="grow stack-xs">
              <strong>{{ tr('远程 JavaScript 脚本需手动确认后才会执行') }}</strong>
              <span v-if="livePreviewItem.url" class="mono ellipsis">{{ tr('来源地址：') }}{{ livePreviewItem.url }}</span>
              <span class="muted">{{ tr('确认将绑定当前内容 SHA-256 摘要；若远程脚本后续变更，将再次要求确认。') }}</span>
            </div>
            <button
              type="button"
              class="btn sm"
              :disabled="confirmingScript"
              data-testid="override-confirm-script-btn"
              @click="confirmRemoteScript"
            >
              <span v-if="confirmingScript" class="spinner xs" aria-hidden="true" />
              {{ tr('确认执行此脚本') }}
            </button>
          </div>

          <div v-if="previewLoading" class="ov-preview-loading muted small">
            <span class="spinner xs" /> {{ tr('正在生成预览…') }}
          </div>
          <template v-else-if="previewResult">
            <p v-if="previewResult.error" class="field-error small" role="alert" data-testid="override-item-preview-error">
              <Icon name="alert" :size="13" /> {{ previewResult.error }}
            </p>

            <RuleTargetWarnings :warnings="previewResult.rule_warnings" />
            <!-- Per-step trace -->
            <ul v-if="previewResult.steps?.length" class="ov-steps-list" data-testid="override-step-traces">
              <li v-for="(step, idx) in previewResult.steps" :key="`${step.source_id}-${idx}`" class="ov-step-item small">
                <div class="ov-step-head">
                  <strong>{{ step.name }}</strong>
                  <span class="plain-tag mono">{{ step.kind }}</span>
                  <span v-if="step.skipped_reason" class="tag warn sm">{{ step.skipped_reason }}</span>
                  <span v-if="step.error" class="tag danger sm">{{ step.error }}</span>
                </div>
                <ol v-if="step.logs.length" class="override-logs mono small">
                  <li v-for="(line, lIdx) in step.logs" :key="lIdx">{{ line }}</li>
                </ol>
              </li>
            </ul>

            <ol v-else-if="previewResult.logs.length" class="override-logs mono small" :aria-label="tr('脚本输出')">
              <li v-for="(line, idx) in previewResult.logs" :key="idx">{{ line }}</li>
            </ol>

            <template v-if="!previewResult.error">
              <div v-if="previewMode === 'diff' && previewDiff" class="override-diff" data-testid="override-item-preview-diff">
                <div v-if="!previewDiff.lines.length" class="override-diff-empty muted small">
                  {{ tr('合并结果与原配置一致，没有行级变更。') }}
                </div>
                <template v-else>
                  <div class="override-diff-stats small mono">
                    <span class="diff-stat-add">+{{ previewDiff.added }}</span>
                    <span class="diff-stat-del">-{{ previewDiff.removed }}</span>
                  </div>
                  <pre class="override-diff-lines mono small"><div
                    v-for="(line, idx) in previewDiff.lines"
                    :key="idx"
                    class="diff-line"
                    :class="line.kind"
                  ><span class="diff-sign" aria-hidden="true">{{ line.kind === 'add' ? '+' : line.kind === 'remove' ? '-' : line.kind === 'hunk' ? '⋮' : ' ' }}</span><span class="diff-text">{{ line.text }}</span></div></pre>
                  <p v-if="previewDiff.truncated" class="muted small override-diff-truncated">
                    {{ tr('差异较长，已截断显示；可切换至「完整 YAML」查看全部内容。') }}
                  </p>
                </template>
              </div>
              <YamlEditor
                v-else
                class="editor preview-editor readonly"
                :model-value="previewResult.yaml"
                readonly
                :label="tr('合并结果')"
              />
            </template>
          </template>
        </section>
      </div>
    </div>

    <template v-if="editing" #footer>
      <button type="button" class="btn ghost ov-back" @click="cancelEdit">{{ tr('返回列表') }}</button>
      <button
        type="submit"
        form="override-item-form"
        class="btn primary"
        :disabled="isBusy('overrideLibrary:save')"
        data-testid="override-item-save"
        @click.prevent="saveDraft"
      >
        <span v-if="isBusy('overrideLibrary:save')" class="spinner xs" aria-hidden="true" />
        {{ tr('保存') }}
      </button>
    </template>
  </PanelShell>

  <UnsavedDialog
    :open="askingDiscard"
    :message="tr('关闭后，这次对覆写条目的编辑不会保存。')"
    discard-test-id="discard-override-item"
    @keep="keepEditing"
    @discard="discardDraft"
  />

  <Modal :open="Boolean(deleting)" :title="tr('删除覆写条目')" @close="deleting = null">
    <p v-if="deleting">
      {{ tr('确定删除覆写「{0}」？同时会从所有关联配置中移除。', { 0: deleting.name }) }}
    </p>
    <template #footer>
      <button type="button" class="btn ghost" @click="deleting = null">{{ tr('取消') }}</button>
      <button
        type="button"
        class="btn danger"
        data-testid="confirm-delete-override-item"
        @click="confirmDelete"
      >
        {{ tr('删除') }}
      </button>
    </template>
  </Modal>
</template>

<style scoped>
.ov-workspace {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
}

:deep(.ov-embed-head) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

:deep(.ov-embed-title) {
  margin: 0;
  font-size: var(--type-title-3);
  font-weight: 640;
}

:deep(.ov-embed-footer) {
  position: sticky;
  bottom: var(--safe-bottom, 0px);
  z-index: 4;
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  padding: 12px 0 4px;
  border-top: 1px solid var(--separator);
  background: var(--card-bg);
}

:global(.compact .ov-workspace .ov-embed-footer) {
  bottom: var(--dock-clearance);
  padding-bottom: 10px;
}

:global(html[data-keyboard] .ov-workspace .ov-embed-footer),
:global(html[data-keyboard] .compact .ov-workspace .ov-embed-footer) {
  bottom: var(--ime-lift, 0px);
  padding-bottom: 10px;
}

.ov-workspace .ov-editor-box {
  height: min(52vh, 460px);
  min-height: 240px;
}

.ov-workspace .override-diff-lines {
  max-height: min(46vh, 420px);
}

/* On the page the lists are white groups; in the dialog they lie flat on it. */
.ov-workspace :is(.ov-list, .ov-bound-list, .ov-empty, .ov-preview-panel) {
  border: 1px solid var(--card-border-subtle);
  border-radius: var(--radius-card);
  background: var(--card-bg);
}

.ov-workspace :is(.ov-card, .ov-bound-row) {
  padding-inline: var(--row-pad-x);
}

.ov-workspace .ov-preview-panel {
  padding: 12px var(--row-pad-x) 14px;
}

.ov-lib {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.ov-lib :deep(.ov-profile-select) {
  width: min(280px, 56vw);
  border-color: transparent;
  background: transparent;
  box-shadow: none;
  text-align: right;
}

:global(.compact .ov-lib .ov-profile-select) {
  width: auto;
  max-width: 56vw;
}

.ov-lib :deep(.ov-profile-select .select-trigger-hint) {
  display: none;
}

.ov-link[aria-pressed="true"] {
  color: var(--accent-ink);
}

.ov-back {
  margin-right: auto;
}

.ov-bound-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}

.ov-bound-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 0;
}

.ov-bound-row {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 6px 0;
}

.ov-bound-row + .ov-bound-row {
  border-top: 1px solid var(--table-row);
}

.ov-bound-row.disabled {
  opacity: 0.65;
}

.ov-bound-row.drag-over {
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 20%, transparent);
  border-radius: var(--radius-control);
}

.ov-order-num {
  width: 20px;
  text-align: center;
  font-size: 12px;
  flex: none;
}

.ov-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  gap: 6px;
  padding: 28px 16px;
}

.ov-list {
  list-style: none;
  margin: 0;
  padding: 0;
  border: 0;
  display: flex;
  flex-direction: column;
  gap: 0;
}

.ov-card {
  position: relative;
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px 0;
}
.ov-card + .ov-card {
  border-top: 1px solid var(--table-row);
}

.ov-card:has(.menu) {
  z-index: 20;
}

.ov-card.disabled {
  opacity: 0.72;
}



.ov-card.drag-over {
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 22%, transparent);
  border-radius: var(--radius-control);
}

.ov-card-top {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.ov-card-main {
  flex-basis: 140px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.ov-card-title-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.ov-card-name {
  max-width: 100%;
  padding: 0;
  font-weight: 600;
  text-align: left;
  cursor: pointer;
}

/* It clips what hangs over it, so the taller tap area is padding. */
@media (hover: none) {
  .shell:not(.compact) .ov-card-name {
    margin-block: -19px -5px;
    padding-block: 19px 5px;
  }
}

.ov-card-name:hover {
  color: var(--accent-ink);
}

.ov-card-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 3px 8px;
}

.ov-card-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  flex: none;
  max-width: 100%;
}

.ov-card-alert {
  margin: 0;
}


.ov-advanced-summary {
  display: flex;
  align-items: center;
  gap: 6px;
  cursor: pointer;
  list-style: none;
  font-weight: 500;
}

.ov-advanced-summary::-webkit-details-marker {
  display: none;
}

.ov-advanced-chevron {
  transition: transform var(--dur-fast) var(--ease);
}

.ov-remote-advanced[open] .ov-advanced-chevron {
  transform: rotate(90deg);
}

.ov-remote-advanced[open] .ov-remote-grid {
  margin-top: 10px;
}

.ov-edit-top {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 10px;
}

.ov-edit-switches {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 10px;
}

.ov-switch-item {
  display: flex;
  align-items: center;
  gap: 10px;
}

:global(.compact .ov-switch-item) {
  min-height: var(--touch-min);
}

.ov-switch-item p {
  margin: 2px 0 0;
}

.ov-remote-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 10px;
}

.ov-editor-box {
  height: min(36vh, 260px);
  min-height: 170px;
}

.ov-preview-panel {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.ov-preview-loading {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 0;
}

.ov-script-confirm-banner {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}

.ov-steps-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.ov-pipeline-stages {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.ov-stage-tab {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.ov-stage-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.ov-step-item {
  padding: 6px 0;
}

.ov-step-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.override-diff {
  border-radius: var(--radius-control);
  background: var(--surface-2);
  overflow: hidden;
}

.override-diff-stats {
  display: flex;
  gap: 10px;
  padding: 7px 10px;
  font-variant-numeric: tabular-nums;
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

/* Aligned with shared base.css .diff-line grid layout and semantic tokens */
.diff-line {
  display: grid;
  grid-template-columns: 18px minmax(0, 1fr);
  align-items: baseline;
  gap: 6px;
  padding: 1px 10px;
  color: var(--text-2);
}

.diff-line.add {
  background: var(--good-soft);
  color: var(--good-ink);
}

.diff-line.remove,
.diff-line.del {
  background: var(--poor-soft);
  color: var(--poor-ink);
}

.diff-line.hunk {
  grid-template-columns: minmax(0, 1fr);
  color: var(--text-3);
  text-align: center;
  padding: 3px 10px;
}

.diff-sign {
  text-align: center;
  user-select: none;
  opacity: 0.78;
}

.diff-text {
  min-width: 0;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}

.override-diff-empty,
.override-diff-truncated {
  padding: 10px 12px;
  margin: 0;
  text-align: center;
}
</style>
