<script setup lang="ts">
import { computed, nextTick, onMounted, reactive, ref, watch } from 'vue'
import { formatBytes, formatRelative } from '../../lib/format'
import { geoFailure, geoKeys, geoOrigin, geoUrlError, originLabel, type GeoKey } from '../../lib/geo'
import { tr } from '../../lib/i18n'
import { useResources } from '../../lib/resources'
import { matchesTokens, splitQueryTokens } from '../../lib/search'
import { useStore } from '../../lib/store'
import { defaultGeoUrls, type GeoFile, type GeoSource, type GeoUrls, type KernelSettings } from '../../lib/types'
import GeoUpdateReport from '../GeoUpdateReport.vue'
import GroupedList from '../GroupedList.vue'
import HighlightText from '../HighlightText.vue'
import Icon from '../Icon.vue'
import ListRow from '../ListRow.vue'
import Modal from '../Modal.vue'
import Segmented from '../Segmented.vue'
import Toggle from '../Toggle.vue'
import SettingsRow from '../settings/SettingsRow.vue'
import SettingsSection from '../settings/SettingsSection.vue'
import { useUnsavedGuard } from './unsaved'
import UnsavedDialog from './UnsavedDialog.vue'

/** The GEO databases as one row: state, update, and a sheet with files, schedule, source and addresses. */
const props = defineProps<{
  compact?: boolean
  query?: string
  /** The row is filtered out. The sheet and its questions stay, in case one is open. */
  hidden?: boolean
  /** Only the sheet, open from the start. */
  dialog?: boolean
}>()
const emit = defineEmits<{ close: [] }>()
const store = useStore()
const resources = useResources(store)
const { geoFiles, geoStatus, geoBusy, activationFailed, failedGeo } = resources
const snap = computed(() => store.snapshot.value)
const open = ref(Boolean(props.dialog))
watch(open, (now) => {
  if (!now) emit('close')
})

const GEO_INTERVALS = [
  { id: '24', get label() { return tr('每天') } },
  { id: '72', get label() { return tr('每 3 天') } },
  { id: '168', get label() { return tr('每周') } },
] as const
const GEO_SOURCES: { id: GeoSource; label: string }[] = [
  { id: '', get label() { return tr('默认') } },
  { id: 'github', label: 'GitHub' },
  { id: 'jsdelivr', label: 'jsDelivr' },
  { id: 'testingcf', label: 'CF' },
]
const GEODATA_MODES = [
  { id: '', get label() { return tr('默认') } },
  { id: 'db', label: 'MMDB' },
  { id: 'dat', label: 'DAT' },
] as const
/** mihomo defaults to the low-memory loader; 标准 reads each file whole. */
const GEODATA_LOADERS = [
  { id: '', get label() { return tr('默认') } },
  { id: 'memconservative', get label() { return tr('低内存') } },
  { id: 'standard', get label() { return tr('标准') } },
] as const
const GEO_URL_FIELDS: { key: keyof GeoUrls; label: string }[] = [
  { key: 'geoip', label: 'GeoIP' },
  { key: 'mmdb', label: 'MMDB' },
  { key: 'geosite', label: 'GeoSite' },
  { key: 'asn', label: 'ASN' },
]
const geoSheet = ref<HTMLElement | null>(null)

function revealGeoRow() {
  const row = document.activeElement?.closest('.geo-url-row')
  if (row && geoSheet.value?.contains(row)) row.scrollIntoView?.({ block: 'nearest' })
}

watch(geoSheet, (sheet, _, onCleanup) => {
  const body = sheet?.closest('.modal-body')
  if (!body || typeof ResizeObserver === 'undefined') return
  // Native IME insets can shrink the sheet after the browser focused the field.
  const observer = new ResizeObserver(revealGeoRow)
  observer.observe(body)
  sheet?.querySelectorAll('.geo-url-row').forEach((row) => observer.observe(row))
  onCleanup(() => observer.disconnect())
})

const geoSettings = computed(() => snap.value.settings)
const files = computed(() => geoFiles.value.filter(
  (file): file is GeoFile & { key: GeoKey } => geoKeys.some((key) => key === file.key),
))
const missingFiles = computed(() => geoFiles.value.filter((file) => !file.exists))
const geoError = computed(() => failedGeo.value.length > 0 && !geoBusy.value)
const summary = computed(() => {
  if (geoBusy.value) return tr('更新中')
  if (!geoFiles.value.length) return tr('分流规则依赖的地域与域名数据')
  if (missingFiles.value.length) return tr('{0} 未下载', { 0: missingFiles.value.map((file) => file.label).join('、') })
  const latest = Math.max(0, ...geoFiles.value.map((file) => file.modified_ms ?? 0))
  return latest ? `${tr('全部就绪')} · ${tr('{0}更新', { 0: formatRelative(latest, Date.now(), 'narrow') })}` : tr('全部就绪')
})
/** File details live in the sheet. A search hit or a running update brings single files up here. */
const shownFiles = computed(() => {
  const tokens = splitQueryTokens(props.query ?? '')
  return files.value.filter((file) => geoStatus[file.key] || (tokens.length > 0 && matchesTokens(`${file.label} ${file.file}`, tokens)))
})
const geoInterval = computed(() => String(geoSettings.value.geo_update_interval ?? 24))
const geodataModeId = computed(() => {
  const mode = geoSettings.value.geodata_mode
  return mode == null ? '' : mode ? 'dat' : 'db'
})
const rustGeoLoader = computed(() => store.displayedKernel.value.id === 'rust')
const geodataLoaderId = computed(() => geoSettings.value.geodata_loader ?? '')
const geodataLoaderHint = computed(() => {
  if (rustGeoLoader.value) return tr('按规则加载所需的 GEO 数据')
  if (geodataLoaderId.value === 'standard') return tr('一次读入整个 GEO 文件，内存占用更高')
  if (geodataLoaderId.value === 'memconservative') return tr('按需读取 GEO 文件，适合手机与路由器')
  return tr('沿用配置；未设置时内核默认低内存模式')
})

const geoUrlsDraft = reactive<GeoUrls>({ ...geoSettings.value.geo_urls })
const geoExpanded = ref(false)
const geoSaving = ref(false)
const geoSaveError = ref(false)
const resetGeoConfirmOpen = ref(false)
const geoUrlsDirty = computed(() => geoKeys.some((key) => geoUrlsDraft[key] !== geoSettings.value.geo_urls[key]))
const geoErrors = computed(() => Object.fromEntries(geoKeys.map((key) => [key, geoUrlError(geoUrlsDraft[key])])))
const hasCustomGeoUrls = computed(() => geoKeys.some((key) => geoUrlsDraft[key]))
const geoLocked = computed(() => geoBusy.value || geoSaving.value || Boolean(store.busy.settings))
const downloadBlocked = computed(() => geoLocked.value || geoUrlsDirty.value || geoSaveError.value)

watch(() => geoSettings.value.geo_urls, (urls, previous) => {
  if (!geoSaveError.value && geoKeys.every((key) => geoUrlsDraft[key] === previous[key])) {
    Object.assign(geoUrlsDraft, urls)
  }
})

function cancelGeoUrls() {
  Object.assign(geoUrlsDraft, geoSettings.value.geo_urls)
  geoSaveError.value = false
}

async function commitGeoUrls() {
  if (geoLocked.value || Object.values(geoErrors.value).some(Boolean)) return
  if (!geoUrlsDirty.value && !geoSaveError.value) return
  geoSaving.value = true
  const urls = { ...geoUrlsDraft }
  try {
    const saved = await store.saveSettings({ geo_urls: urls }, { quiet: true })
    geoSaveError.value = !saved || geoKeys.some((key) => saved.settings.geo_urls[key] !== urls[key])
    if (!geoSaveError.value) store.toast(tr('GEO 下载地址已保存'), 'success')
  } catch {
    geoSaveError.value = true
  } finally {
    geoSaving.value = false
  }
}

function confirmResetGeoUrls() {
  resetGeoConfirmOpen.value = false
  Object.assign(geoUrlsDraft, defaultGeoUrls())
  void commitGeoUrls()
}

const guard = useUnsavedGuard(store, {
  dirty: () => open.value && (geoUrlsDirty.value || geoSaveError.value),
  busy: () => geoSaving.value,
  discard: () => {
    cancelGeoUrls()
    open.value = false
  },
})
const beforeClose = () => guard.request()

function saveGeo(patch: Partial<KernelSettings>) {
  if (!geoLocked.value) void store.saveSettings(patch)
}

function update(keys: readonly GeoKey[] = geoKeys, jsdelivrOnce = false) {
  if (!downloadBlocked.value) void resources.updateGeo(keys, jsdelivrOnce)
}

const geoReport = computed(() => {
  const statuses = Object.values(geoStatus)
  if (!statuses.length) return ''
  const done = statuses.filter((row) => row.state === 'success').length
  const failed = failedGeo.value.length
  if (geoBusy.value) return tr('更新中 · 已完成 {0}/{1}', { 0: done + failed, 1: statuses.length })
  if (statuses.some((row) => row.sync) && !statuses.some((row) => row.error === 'rollback')) {
    return tr('已下载 {0} 项 · 下载失败 {1} 项', { 0: done, 1: failed })
  }
  return tr('成功 {0} 项 · 失败 {1} 项', { 0: done, 1: failed })
})
const retrySource = computed(() => failedGeo.value.map((key) => {
  const origin = geoOrigin(geoSettings.value, key)
  return `${geoFiles.value.find((file) => file.key === key)?.label ?? key} · ${originLabel(origin)}`
}).join(' / '))

function geoStatusText(key: string) {
  const row = geoStatus[key]
  if (!row) return ''
  let status = row.state === 'pending' ? tr('更新中') : row.state === 'success' ? tr('更新成功') : geoFailure(row.error ?? '')
  if (row.sync === 'pending') status = tr('已下载，等待同步')
  if (row.sync === 'synced') status = tr('已同步')
  if (row.sync === 'reconnect') status = tr('已同步，重新连接后生效')
  if (row.sync === 'failed') status = tr('已下载，同步或重载失败')
  return `${status} · ${originLabel(row.origin)}`
}

const geoFocusKey = ref<GeoKey | null>(null)

function geoInitialFocus() {
  return geoFocusKey.value && geoExpanded.value ? document.getElementById(`geo-url-${geoFocusKey.value}`) : null
}

function openSettings() {
  geoFocusKey.value = null
  geoExpanded.value = hasCustomGeoUrls.value
  open.value = true
}

async function editFailedGeo() {
  open.value = true
  geoExpanded.value = true
  geoFocusKey.value = failedGeo.value.find((key) => geoSettings.value.geo_urls[key]) ?? failedGeo.value[0] ?? null
  await nextTick()
  const input = geoInitialFocus()
  input?.focus()
  input?.scrollIntoView?.({ block: 'center' })
}

onMounted(() => void resources.loadGeo())
</script>

<template>
  <GroupedList v-if="!dialog" v-show="!hidden" class="geo-card" data-testid="geo-card">
    <ListRow :title="tr('GEO 数据库')" :nav="!missingFiles.length && !geoBusy" clickable data-testid="open-geo-settings" @click="openSettings">
      <template #subtitle>
        <span :class="{ 'geo-missing': missingFiles.length }" data-testid="geo-summary">{{ summary }}</span>
      </template>
      <template v-if="missingFiles.length || geoBusy" #actions>
        <button
          type="button"
          class="btn ghost sm"
          :disabled="downloadBlocked"
          :aria-busy="geoBusy || undefined"
          :aria-label="geoBusy ? tr('更新中') : tr('下载并更新全部 GEO 数据库')"
          data-testid="upgrade-geo"
          @click="update()"
        >
          <span v-if="geoBusy" class="spinner sm" aria-hidden="true" />
          {{ geoBusy ? tr('更新中') : tr('下载') }}
        </button>
      </template>
    </ListRow>
    <div v-if="shownFiles.length || geoReport" class="geo-progress">
      <ul v-if="shownFiles.length" class="geo-chips" data-testid="geo-files">
        <li v-for="file in shownFiles" :key="file.key" :class="{ missing: !file.exists }" :title="file.file">
          <strong><HighlightText :text="file.label" :query="query ?? ''" /></strong>
          <span v-if="geoStatus[file.key]" :class="{ 'is-failed': geoStatus[file.key].state === 'failed' || geoStatus[file.key].sync === 'failed' }">{{ geoStatusText(file.key) }}</span>
          <span v-else class="muted">{{ file.exists ? formatBytes(file.size) : tr('未下载') }}</span>
        </li>
      </ul>
      <GeoUpdateReport
        v-if="geoReport"
        prefix="geo"
        :report="geoReport"
        :activation-failed="activationFailed"
        :retry-source="geoError ? retrySource : ''"
        :disabled="downloadBlocked"
        @edit="editFailedGeo"
        @retry="update(failedGeo, $event)"
      />
    </div>
  </GroupedList>

  <Modal
    :open="open"
    :title="tr('GEO 数据库')"
    wide
    detent="medium"
    :before-close="beforeClose"
    :initial-focus="geoInitialFocus"
    @close="open = false"
  >
    <div ref="geoSheet" class="geo-sheet" data-testid="geo-settings">
      <GeoUpdateReport
        v-if="geoReport"
        prefix="geo-modal"
        :report="geoReport"
        :activation-failed="activationFailed"
        :retry-source="geoError ? retrySource : ''"
        :disabled="downloadBlocked"
        @edit="editFailedGeo"
        @retry="update(failedGeo, $event)"
      />
      <SettingsSection :title="tr('本地文件')">
        <template v-if="dialog" #action>
          <button
            type="button"
            class="btn ghost sm"
            :disabled="downloadBlocked"
            :aria-busy="geoBusy || undefined"
            data-testid="upgrade-geo"
            @click="update()"
          >{{ geoBusy ? tr('更新中') : tr('全部更新') }}</button>
        </template>
        <ul class="geo-file-list" data-testid="geo-file-list">
          <li v-for="file in files" :key="file.key" :class="{ missing: !file.exists }">
            <div class="grow min0">
              <div class="geo-file-name">
                <strong>{{ file.label }}</strong>
                <span class="muted small mono">{{ file.file }}</span>
              </div>
              <p class="small" :class="{ 'is-failed': geoStatus[file.key]?.state === 'failed' || geoStatus[file.key]?.sync === 'failed' }">
                {{ geoStatusText(file.key) || originLabel(geoOrigin(geoSettings, file.key)) }}
              </p>
            </div>
            <span class="muted small geo-file-meta">
              {{ file.exists ? `${formatBytes(file.size)} · ${formatRelative(file.modified_ms, Date.now(), compact ? 'narrow' : 'long')}` : tr('尚未下载') }}
            </span>
            <button
              type="button"
              class="icon-btn sm"
              :disabled="downloadBlocked"
              :title="tr('更新 {0} · {1}', { 0: file.label, 1: originLabel(geoOrigin(geoSettings, file.key)) })"
              :aria-label="tr('更新 {0} · {1}', { 0: file.label, 1: originLabel(geoOrigin(geoSettings, file.key)) })"
              :data-testid="`upgrade-geo-${file.key}`"
              @click="update([file.key])"
            >
              <span v-if="geoStatus[file.key]?.state === 'pending'" class="spinner xs" aria-hidden="true" />
              <Icon v-else name="download" :size="14" />
            </button>
          </li>
        </ul>
      </SettingsSection>

      <SettingsSection :title="tr('更新与加载')" class="geo-options">
        <SettingsRow :title="tr('自动更新')" :description="tr('内核运行时在后台定期同步')">
          <Toggle
            :disabled="geoLocked"
            :model-value="geoSettings.geo_auto_update === true"
            :label="tr('GEO 自动更新')"
            data-testid="geo-auto-update"
            @update:model-value="(on) => saveGeo({ geo_auto_update: on, geo_update_interval: on ? Number(geoInterval) : geoSettings.geo_update_interval })"
          />
        </SettingsRow>
        <SettingsRow v-if="geoSettings.geo_auto_update" :title="tr('更新频率')" :stacked="compact">
          <Segmented
            :disabled="geoLocked"
            :model-value="geoInterval"
            :options="GEO_INTERVALS"
            size="sm"
            :label="tr('更新频率')"
            @update:model-value="(id) => saveGeo({ geo_update_interval: Number(id) })"
          />
        </SettingsRow>
        <SettingsRow
          :title="tr('下载源')"
          :description="geoSettings.geo_source ? tr('下载慢或失败时可换用加速镜像') : tr('沿用配置中的 geox-url')"
          :stacked="compact"
        >
          <Segmented
            :disabled="geoLocked"
            :model-value="geoSettings.geo_source"
            :options="GEO_SOURCES"
            size="sm"
            :label="tr('下载源')"
            data-testid="geo-source"
            @update:model-value="(id) => saveGeo({ geo_source: id })"
          />
        </SettingsRow>
        <SettingsRow
          :title="tr('GeoIP 格式')"
          :description="geodataModeId === 'dat' ? tr('使用 GeoIP.dat') : geodataModeId === 'db' ? tr('使用 Country.mmdb') : tr('沿用配置中的 geodata-mode')"
          :stacked="compact"
        >
          <Segmented
            :disabled="geoLocked"
            :model-value="geodataModeId"
            :options="GEODATA_MODES"
            size="sm"
            :label="tr('GeoIP 格式')"
            data-testid="geodata-mode"
            @update:model-value="(id) => saveGeo({ geodata_mode: id === '' ? null : id === 'dat' })"
          />
        </SettingsRow>
        <SettingsRow :title="tr('加载方式')" :description="geodataLoaderHint" :stacked="compact">
          <Segmented
            v-if="!rustGeoLoader"
            :disabled="geoLocked"
            :model-value="geodataLoaderId"
            :options="GEODATA_LOADERS"
            size="sm"
            :label="tr('GEO 加载方式')"
            data-testid="geodata-loader"
            @update:model-value="(id) => saveGeo({ geodata_loader: id === '' ? null : id })"
          />
        </SettingsRow>
      </SettingsSection>

      <SettingsSection class="geo-advanced" data-testid="geo-urls-section">
        <button type="button" class="geo-disclosure srow srow-nav" :aria-expanded="geoExpanded" aria-controls="geo-url-editor" @click="geoExpanded = !geoExpanded">
          <Icon name="chevron-right" :size="16" />
          <strong class="grow">{{ tr('自定义下载地址') }}</strong>
          <span v-if="geoUrlsDirty" class="small geo-dirty">{{ tr('未保存') }}</span>
          <span v-else-if="hasCustomGeoUrls" class="small muted">{{ tr('已自定义') }}</span>
        </button>
        <div v-show="geoExpanded" id="geo-url-editor" class="geo-url-list">
          <p class="muted small">{{ tr('留空则使用上方下载源。') }} {{ tr('四项地址一起保存。') }}</p>
          <div v-for="item in GEO_URL_FIELDS" :key="item.key" class="geo-url-row">
            <label :for="`geo-url-${item.key}`">
              <strong>{{ item.label }}</strong>
              <span class="muted small">{{ originLabel(geoUrlsDraft[item.key] ? 'custom' : geoSettings.geo_source) }}</span>
            </label>
            <div class="min0">
              <textarea
                :id="`geo-url-${item.key}`"
                v-model="geoUrlsDraft[item.key]"
                rows="1"
                wrap="off"
                inputmode="url"
                class="input mono"
                spellcheck="false"
                autocapitalize="off"
                autocomplete="off"
                :disabled="geoLocked"
                :placeholder="tr('留空使用 {0}', { 0: originLabel(geoSettings.geo_source) })"
                :aria-label="tr('{0} 下载地址', { 0: item.label })"
                :aria-invalid="Boolean(geoErrors[item.key])"
                :aria-describedby="geoErrors[item.key] ? `geo-error-${item.key}` : undefined"
                :data-testid="`geo-url-${item.key}`"
                @focus="revealGeoRow"
                @keydown.enter.prevent="($event.target as HTMLTextAreaElement).blur()"
              />
              <p v-if="geoErrors[item.key]" :id="`geo-error-${item.key}`" class="small is-failed" role="alert">{{ geoErrors[item.key] }}</p>
            </div>
          </div>
          <p v-if="geoSaveError" data-testid="geo-save-error" class="small is-failed" role="alert">{{ tr('GEO 下载地址保存失败，请检查后重试。') }}</p>
          <button type="button" class="btn ghost sm" :disabled="geoLocked || (!hasCustomGeoUrls && !geoUrlsDirty)" data-testid="reset-geo-urls" @click="resetGeoConfirmOpen = true">
            {{ tr('恢复默认') }}
          </button>
        </div>
      </SettingsSection>
    </div>
    <template v-if="geoExpanded || geoUrlsDirty || geoSaveError" #footer>
      <div class="geo-url-actions">
        <span v-if="geoUrlsDirty || geoSaveError" class="muted small">{{ tr('保存或取消编辑后可更新') }}</span>
        <button type="button" class="btn ghost sm" :disabled="geoSaving || (!geoUrlsDirty && !geoSaveError)" data-testid="cancel-geo-urls" @click="cancelGeoUrls">{{ tr('取消') }}</button>
        <button type="button" class="btn primary sm" data-testid="save-geo-urls" :disabled="geoLocked || (!geoUrlsDirty && !geoSaveError) || Object.values(geoErrors).some(Boolean)" @click="commitGeoUrls">
          {{ tr('保存地址') }}
        </button>
      </div>
    </template>
  </Modal>

  <UnsavedDialog
    :open="guard.asking.value"
    :title="tr('放弃未保存的 GEO 地址？')"
    :message="tr('放弃后将继续使用原来的下载地址。')"
    keep-test-id="continue-geo-edit"
    discard-test-id="discard-geo-urls"
    @keep="guard.keep"
    @discard="guard.discard"
  />

  <Modal :open="resetGeoConfirmOpen" :title="tr('恢复默认 GEO 下载地址？')" @close="resetGeoConfirmOpen = false">
    <p>{{ tr('这会清空全部自定义 GeoIP、MMDB、GeoSite 与 ASN 下载地址，并改用上方所选的下载源。') }}</p>
    <template #footer>
      <button type="button" class="btn ghost" @click="resetGeoConfirmOpen = false">{{ tr('取消') }}</button>
      <button type="button" class="btn danger" data-testid="confirm-reset-geo-urls" @click="confirmResetGeoUrls">{{ tr('恢复默认') }}</button>
    </template>
  </Modal>
</template>
