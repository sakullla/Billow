<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import EmptyState from '../components/EmptyState.vue'
import GroupedList from '../components/GroupedList.vue'
import Icon from '../components/Icon.vue'
import ListRow from '../components/ListRow.vue'
import Menu, { type MenuItem } from '../components/Menu.vue'
import Modal from '../components/Modal.vue'
import Skeleton from '../components/Skeleton.vue'
import Toggle from '../components/Toggle.vue'
import GeoPanel from '../components/resources/GeoPanel.vue'
import ProxySetForm from '../components/resources/ProxySetForm.vue'
import RulePacks from '../components/resources/RulePacks.vue'
import RuleSetForm from '../components/resources/RuleSetForm.vue'
import SetDetail from '../components/resources/SetDetail.vue'
import TabActions from '../components/resources/TabActions.vue'
import { useTabSearch } from '../components/resources/tabHeader'
import { daysLeft, formatBytes, formatRelative, hostOf, usagePercent } from '../lib/format'
import { tr } from '../lib/i18n'
import { useTabMemory } from '../lib/navigation'
import { isInlineSet, setUpdatedMs, useResources } from '../lib/resources'
import { matchesTokens, splitQueryTokens } from '../lib/search'
import { useStore } from '../lib/store'
import type { ProviderRow, VisualProxyProvider, VisualRuleProvider } from '../lib/types'

/** 配置 · 代理集 (`proxy`), or 规则 · 规则集 (`rule`) with the GEO databases. */
const props = defineProps<{ scope: 'proxy' | 'rule'; compact?: boolean }>()
const store = useStore()
const resources = useResources(store)
const { batch, loading, loaded, error, progressOf, isPending, rowBusy, needsAttention } = resources
const snap = computed(() => store.snapshot.value)
const running = computed(() => snap.value.kernel_running)
const isRule = props.scope === 'rule'

const query = ref('')
const onlyIssues = ref(false)
useTabMemory(`sets:${props.scope}`, { query, onlyIssues })
const tokens = computed(() => splitQueryTokens(query.value))
const filtering = computed(() => tokens.value.length > 0 || onlyIssues.value)
function resetFilters() {
  query.value = ''
  onlyIssues.value = false
}

// ── Sets in use ──
const rows = computed(() => resources.rowsOf(props.scope))
const rowMatches = (row: ProviderRow) =>
  (!onlyIssues.value || needsAttention(row)) && matchesTokens(`${row.name} ${row.behavior} ${row.format}`, tokens.value)
const shownRows = computed(() => rows.value.filter(rowMatches))

// ── The user's own sets ──
const custom = computed<(VisualRuleProvider | VisualProxyProvider)[]>(() =>
  isRule ? snap.value.visual_providers.rule_providers : snap.value.visual_providers.proxy_providers,
)
const warnings = computed(() =>
  new Map(snap.value.visual_provider_warnings.filter((item) => item.kind === props.scope).map((item) => [item.provider_id, item.reason])),
)
const asRule = (item: VisualRuleProvider | VisualProxyProvider) => item as VisualRuleProvider
const asProxy = (item: VisualRuleProvider | VisualProxyProvider) => item as VisualProxyProvider
function customText(item: VisualRuleProvider | VisualProxyProvider): string {
  if (!isRule) return [hostOf(item.url), asProxy(item).filter && tr('筛选：{0}', { 0: asProxy(item).filter })].filter(Boolean).join(' · ')
  const { behavior, format, pack_id } = asRule(item)
  return [pack_id ? tr('精选规则包') : hostOf(item.url), behavior, format.toUpperCase()].filter(Boolean).join(' · ')
}
const shownCustom = computed(() =>
  custom.value.filter(
    (item) =>
      (!onlyIssues.value || warnings.value.has(item.id)) &&
      matchesTokens(`${item.name} ${customText(item)} ${isRule ? asRule(item).policy : ''} ${item.url} ${item.note}`, tokens.value),
  ),
)

// ── GEO ──
const geoNeedsAttention = computed(() =>
  isRule &&
  (resources.geoFiles.value.some((file) => !file.exists) ||
    resources.failedGeo.value.length > 0 ||
    resources.activationFailed.value),
)
const showGeo = computed(() => {
  if (!isRule) return false
  if (onlyIssues.value && !geoNeedsAttention.value && !resources.geoBusy.value) return false
  return matchesTokens(
    ['geo', tr('GEO 数据库'), ...resources.geoFiles.value.flatMap((file) => [file.label, file.file])].join(' '),
    tokens.value,
  )
})

const issues = computed(() => rows.value.filter(needsAttention).length + warnings.value.size + Number(geoNeedsAttention.value))
const total = computed(() => rows.value.length + custom.value.length + Number(isRule))
const shown = computed(() => shownRows.value.length + shownCustom.value.length + Number(showGeo.value))
const canFilter = computed(() => rows.value.length + custom.value.length > 0)
watch([issues, canFilter], ([count, available]) => {
  if (!count) onlyIssues.value = false
  if (!available && loaded.value) resetFilters()
})

useTabSearch({
  query,
  placeholder: () => (isRule ? tr('搜索规则集') : tr('搜索代理集')),
  testId: 'provider-search',
  count: () => (filtering.value ? `${shown.value} / ${total.value}` : undefined),
  hidden: () => !canFilter.value,
})

function rowText(row: ProviderRow): string {
  const size = isRule
    ? row.count === 1 ? tr('1 条规则') : tr('{0} 条规则', { 0: row.count.toLocaleString() })
    : tr('{0} 个节点', { 0: row.count })
  const state = progressOf(row)
  if (isPending(row)) return `${size} · ${state!.action === 'healthcheck' ? tr('检查中') : tr('更新中')}`
  if (state?.state === 'success') return `${size} · ${state.action === 'healthcheck' ? tr('检查通过') : tr('已更新')}`
  if (isInlineSet(row)) return `${size} · ${tr('内联 · 无需更新')}`
  return `${size} · ${tr('{0}更新', { 0: formatRelative(setUpdatedMs(row), Date.now(), props.compact ? 'narrow' : 'long') })}`
}

function rowError(row: ProviderRow): string | null {
  const state = progressOf(row)
  if (state?.state !== 'error') return null
  return `${state.action === 'healthcheck' ? tr('健康检查失败') : tr('更新失败')}：${state.reason}`
}

/** What is running out comes before the plain figures. */
function quota(row: ProviderRow): { text: string; tone?: 'warn' | 'error' } | null {
  const days = row.expire ? daysLeft(row.expire) : null
  const percent = usagePercent(row.used, row.total)
  if (days != null && days < 0) return { text: tr('已过期'), tone: 'error' }
  if (percent != null && percent >= 85) return { text: tr('已用 {0}%', { 0: Math.floor(percent) }), tone: percent >= 98 ? 'error' : 'warn' }
  if (days != null && days <= 7) return { text: tr('剩 {0} 天', { 0: days }), tone: 'warn' }
  return percent != null ? { text: `${formatBytes(row.used)} / ${formatBytes(row.total)}` } : null
}

// ── Detail ──
const detail = shallowRef<ProviderRow | null>(null)

function openRequested() {
  const request = store.focusProvider.value
  if (!request || request.kind !== props.scope || !rows.value.length) return
  store.focusProvider.value = null
  const name = request.name.toLowerCase()
  const row = rows.value.find((item) => item.name === request.name) ?? rows.value.find((item) => item.name.toLowerCase() === name)
  if (!row) {
    store.toast(tr('未找到资源「{0}」', { 0: request.name }), 'info')
    return
  }
  if (!rowMatches(row)) resetFilters()
  detail.value = row
}
watch([() => store.focusProvider.value, rows], openRequested)

// A stopped kernel or another profile takes the sets away.
watch([running, () => snap.value.active_id], () => {
  detail.value = null
  resetFilters()
})

// ── Update, add and the ··· menu ──
const run = computed(() => resources.runs[props.scope])
const progress = computed(() => resources.updateProgress(props.scope))
const setsBusy = computed(() => resources.kindBusy(props.scope))
const updating = computed(() => run.value.active || batch[props.scope].running || (isRule && resources.geoBusy.value))
const updatable = computed(() => running.value && rows.value.some((row) => !isInlineSet(row)))
const geoReady = computed(() => isRule && resources.geoFiles.value.length > 0)
const failed = computed(() => resources.failedCount(props.scope))
const updateAll = (onlyFailed = false) => void resources.updateAll(props.scope, { geo: geoReady.value, onlyFailed })
const updateLabel = computed(() => {
  if (!run.value.active) return tr('全部更新')
  return progress.value ? tr('更新中 {0}/{1}', { 0: progress.value.done, 1: progress.value.total }) : tr('更新中')
})

const formOpen = ref(false)
const editing = shallowRef<VisualRuleProvider | VisualProxyProvider | null>(null)
const packsOpen = ref(false)
function openForm(item: VisualRuleProvider | VisualProxyProvider | null) {
  editing.value = item
  formOpen.value = true
}

const addOpen = ref(false)
const addAnchor = ref<HTMLElement | null>(null)
const addItems = computed<MenuItem[]>(() => [
  { id: 'set', label: tr('添加规则集'), icon: 'plus', testId: 'add-visual-rule-provider' },
  { id: 'packs', label: tr('精选规则包'), icon: 'layers', testId: 'open-curated-packs' },
])
function onAdd(item: MenuItem) {
  addOpen.value = false
  if (item.id === 'set') openForm(null)
  else packsOpen.value = true
}

const moreOpen = ref(false)
const moreAnchor = ref<HTMLElement | null>(null)
const moreItems = computed<MenuItem[]>(() => {
  const items: MenuItem[] = []
  const reason = batch[props.scope].action === 'healthcheck' ? tr('检查中') : tr('更新中')
  if (props.compact && issues.value) {
    items.push({ id: 'issues', label: tr('仅看异常'), badge: issues.value, warn: true, checked: onlyIssues.value, testId: 'provider-filter-failed' })
  }
  if (running.value) {
    items.push({ id: 'refresh', label: tr('重新读取列表'), icon: 'refresh', disabled: loading.value, reason: tr('刷新中'), testId: 'refresh-providers' })
  }
  if (!isRule && running.value && rows.value.length) {
    items.push({ id: 'healthcheck', label: tr('检查全部代理集'), icon: 'zap', disabled: setsBusy.value, reason, testId: 'healthcheck-all-proxy' })
  }
  if (isRule && updatable.value) {
    items.push({ id: 'sets', label: tr('仅更新规则集'), icon: 'download', disabled: setsBusy.value, reason, divider: true, testId: 'update-all-rule' })
  }
  if (geoReady.value) {
    items.push({ id: 'geo', label: tr('仅更新 GEO 数据库'), icon: 'download', disabled: resources.geoBusy.value, reason: tr('更新中'), testId: 'update-all-geo' })
  }
  return items
})
function onMore(item: MenuItem) {
  moreOpen.value = false
  if (item.id === 'issues') onlyIssues.value = !onlyIssues.value
  else if (item.id === 'refresh') void resources.load()
  else if (item.id === 'healthcheck') void resources.runBatch('proxy', 'healthcheck')
  else if (item.id === 'sets') void resources.runBatch('rule', 'update')
  else void resources.updateGeo()
}

// ── Removing one of the user's own sets ──
const removing = shallowRef<VisualRuleProvider | VisualProxyProvider | null>(null)
const removeBusy = ref(false)
async function confirmRemove() {
  const item = removing.value
  if (!item || removeBusy.value) return
  removeBusy.value = true
  const failure = await resources.removeCustom(props.scope, item.id)
  removeBusy.value = false
  if (failure) return
  removing.value = null
  formOpen.value = false
}

let leave: (() => void) | undefined
onMounted(() => {
  leave = resources.view()
  if (isRule) void resources.loadGeo()
  openRequested()
})
onBeforeUnmount(() => {
  leave?.()
  if (store.focusProvider.value?.kind === props.scope) store.focusProvider.value = null
})
</script>

<template>
  <div class="page resources" :data-section="scope">
    <TabActions>
      <button
        v-if="issues && !compact"
        type="button"
        class="btn ghost sm set-issues"
        :class="{ active: onlyIssues }"
        :aria-pressed="onlyIssues"
        data-testid="provider-filter-failed"
        @click="onlyIssues = !onlyIssues"
      >{{ tr('异常') }} {{ issues }}</button>
      <button
        v-if="updatable || geoReady || updating"
        type="button"
        class="btn ghost sm"
        :disabled="updating"
        :aria-busy="run.active || undefined"
        :aria-label="updateLabel"
        data-testid="update-all-resources"
        @click="updateAll()"
      >
        <span v-if="run.active" class="spinner sm" aria-hidden="true" />
        <Icon v-else-if="compact" name="download" :size="18" />
        <template v-if="!compact">{{ updateLabel }}</template>
        <template v-else-if="progress">{{ progress.done }}/{{ progress.total }}</template>
      </button>
      <button
        v-if="!isRule"
        type="button"
        class="btn ghost sm"
        :aria-label="tr('添加代理集')"
        data-testid="add-visual-proxy-provider"
        @click="openForm(null)"
      >
        <Icon v-if="compact" name="plus" :size="18" />
        <template v-else>{{ tr('添加') }}</template>
      </button>
      <div v-else ref="addAnchor" class="menu-anchor">
        <button
          type="button"
          class="btn ghost sm"
          aria-haspopup="menu"
          :aria-expanded="addOpen"
          :aria-label="tr('添加')"
          data-testid="add-resource"
          @click="addOpen = !addOpen"
        >
          <Icon v-if="compact" name="plus" :size="18" />
          <template v-else>{{ tr('添加') }}</template>
        </button>
        <Menu :open="addOpen" :items="addItems" :label="tr('添加')" :anchor="addAnchor" @select="onAdd" @close="addOpen = false" />
      </div>
      <div v-if="moreItems.length" ref="moreAnchor" class="menu-anchor">
        <button
          type="button"
          class="icon-btn menu-trigger"
          aria-haspopup="menu"
          :aria-expanded="moreOpen"
          :aria-label="tr('更多操作')"
          :title="tr('更多操作')"
          data-testid="page-toolbar-more"
          @click="moreOpen = !moreOpen"
        >
          <Icon name="more" :size="16" />
        </button>
        <Menu :open="moreOpen" :items="moreItems" :label="tr('更多操作')" :anchor="moreAnchor" @select="onMore" @close="moreOpen = false" />
      </div>
    </TabActions>

    <div v-if="run.reported && failed && !run.active" class="banner error small" role="alert" data-testid="update-all-report">
      <Icon name="alert" :size="15" />
      <span class="grow">{{ failed === 1 ? tr('1 项更新失败') : tr('{0} 项更新失败', { 0: failed }) }}</span>
      <button type="button" class="btn ghost sm" :disabled="updating" data-testid="retry-all-failed" @click="updateAll(true)">{{ tr('重试') }}</button>
    </div>

    <GeoPanel v-if="isRule" :hidden="!showGeo" :compact="compact" :query="query" />

    <GroupedList v-if="shownCustom.length" :title="tr('自定义')" data-testid="visual-providers-card">
      <ListRow
        v-for="item in shownCustom"
        :key="item.id"
        :class="{ 'set-off': !item.enabled }"
        :title="item.name"
        :value="isRule && !compact ? asRule(item).policy : undefined"
        clickable
        :data-testid="`visual-${scope}-provider-row`"
        @click="openForm(item)"
      >
        <template #subtitle>
          <span v-if="warnings.has(item.id)" class="text-warn" data-testid="visual-provider-warnings">{{ tr(warnings.get(item.id)!) }}</span>
          <template v-else-if="isRule && compact">{{ asRule(item).policy }} · {{ customText(item) }}</template>
          <template v-else>{{ customText(item) }}</template>
        </template>
        <template v-if="!compact" #reveal>
          <button
            type="button"
            class="icon-btn sm"
            :title="tr('删除')"
            :aria-label="isRule ? tr('删除规则集 {0}', { 0: item.name }) : tr('删除代理集 {0}', { 0: item.name })"
            :data-testid="`delete-visual-${scope}-provider`"
            @click="removing = item"
          >
            <Icon name="trash" :size="14" />
          </button>
        </template>
        <template #actions>
          <Toggle
            :model-value="item.enabled"
            :label="isRule ? tr('启用规则集 {0}', { 0: item.name }) : tr('启用代理集 {0}', { 0: item.name })"
            :data-testid="`toggle-visual-${scope}-provider`"
            @update:model-value="(on) => void resources.setCustomEnabled(scope, item.id, on)"
          />
        </template>
      </ListRow>
    </GroupedList>

    <Skeleton v-if="loading && !rows.length && running" variant="list" :rows="5" />
    <EmptyState
      v-else-if="!running"
      compact
      variant="unavailable"
      icon="database"
      :title="tr('内核未运行')"
      :description="isRule ? tr('连接后可查看和更新规则集。') : tr('连接后可查看和更新代理集。')"
    >
      <template #action>
        <button
          type="button"
          class="btn primary sm"
          :disabled="store.connecting.value"
          :aria-busy="store.connecting.value || undefined"
          data-testid="empty-connect"
          @click="store.connect()"
        >
          <span v-if="store.connecting.value" class="spinner xs" aria-hidden="true" />
          {{ store.hasProfiles.value ? (store.connecting.value ? tr('连接中') : tr('立即连接')) : tr('添加配置') }}
        </button>
      </template>
    </EmptyState>
    <EmptyState v-else-if="error" compact variant="error" :title="tr('读取失败')" :description="error">
      <template #action>
        <button type="button" class="btn ghost sm" data-testid="retry-providers" @click="resources.load()">{{ tr('重试') }}</button>
      </template>
    </EmptyState>
    <EmptyState
      v-else-if="loaded && !rows.length && !filtering"
      compact
      variant="no-data"
      icon="database"
      :title="isRule ? tr('这份配置没有使用规则集') : tr('这份配置没有使用代理集')"
    />
    <GroupedList v-else-if="shownRows.length" :title="custom.length || isRule ? tr('使用中') : undefined" data-testid="loaded-sets">
      <template v-if="batch[scope].running" #action>
        <span class="muted small" role="status" :data-testid="`batch-progress-${scope}`">
          {{ tr(batch[scope].action === 'healthcheck' ? '检查中 {0}/{1}' : '更新中 {0}/{1}', { 0: batch[scope].done, 1: batch[scope].total }) }}
        </span>
      </template>
      <ListRow
        v-for="row in shownRows"
        :key="row.name"
        :title="row.name"
        :nav="compact"
        clickable
        :data-provider="row.name"
        :data-testid="`open-provider-${row.name}`"
        @click="detail = row"
      >
        <template #subtitle>
          <span v-if="rowError(row)" class="text-error" role="alert" data-provider-state="error" :title="rowError(row)!">{{ rowError(row) }}</span>
          <span v-else :data-provider-state="progressOf(row)?.state">{{ rowText(row) }}</span>
        </template>
        <template v-if="quota(row)" #value>
          <span :class="quota(row)!.tone && `text-${quota(row)!.tone}`" data-testid="provider-quota">{{ quota(row)!.text }}</span>
        </template>
        <!-- Phones do both from the details. -->
        <template v-if="!compact && (!isRule || !isInlineSet(row)) && !rowError(row)" #reveal>
          <button
            v-if="!isRule"
            type="button"
            class="icon-btn sm"
            :aria-label="tr('{0} 健康检查', { 0: row.name })"
            :title="tr('健康检查')"
            :disabled="rowBusy(row)"
            :aria-busy="(isPending(row) && progressOf(row)?.action === 'healthcheck') || undefined"
            data-testid="check-provider"
            @click="resources.runOne(row, 'healthcheck')"
          >
            <span v-if="isPending(row) && progressOf(row)?.action === 'healthcheck'" class="spinner sm" aria-hidden="true" />
            <Icon v-else name="zap" :size="15" />
          </button>
          <button
            v-if="!isInlineSet(row)"
            type="button"
            class="icon-btn sm"
            :aria-label="tr('更新 {0}', { 0: row.name })"
            :title="tr('更新')"
            :disabled="rowBusy(row)"
            :aria-busy="(isPending(row) && progressOf(row)?.action === 'update') || undefined"
            data-testid="update-provider"
            @click="resources.runOne(row, 'update')"
          >
            <span v-if="isPending(row) && progressOf(row)?.action === 'update'" class="spinner sm" aria-hidden="true" />
            <Icon v-else name="refresh" :size="15" />
          </button>
        </template>
        <template v-if="rowError(row)" #actions>
          <button type="button" class="btn ghost sm" :disabled="rowBusy(row)" data-testid="retry-provider" @click="resources.retryOne(row)">{{ tr('重试') }}</button>
        </template>
      </ListRow>
    </GroupedList>

    <EmptyState
      v-if="filtering && canFilter && !shown"
      compact
      variant="no-match"
      :title="isRule ? tr('没有匹配的规则集') : tr('没有匹配的代理集')"
      data-testid="provider-no-match"
    >
      <template #action>
        <button type="button" class="btn ghost sm" data-testid="reset-provider-filters" @click="resetFilters">{{ tr('清空筛选') }}</button>
      </template>
    </EmptyState>

    <SetDetail :row="detail" :compact="compact" @close="detail = null" />
    <RuleSetForm
      v-if="isRule"
      :open="formOpen"
      :item="editing as VisualRuleProvider | null"
      :compact="compact"
      @close="formOpen = false"
      @remove="removing = $event"
    />
    <ProxySetForm
      v-else
      :open="formOpen"
      :item="editing as VisualProxyProvider | null"
      :compact="compact"
      @close="formOpen = false"
      @remove="removing = $event"
    />
    <RulePacks v-if="isRule" :open="packsOpen" :compact="compact" @close="packsOpen = false" />
    <Modal
      :open="Boolean(removing)"
      :title="removing ? (isRule ? tr('删除规则集「{0}」？', { 0: removing.name }) : tr('删除代理集「{0}」？', { 0: removing.name })) : ''"
      @close="removing = null"
    >
      <p>{{ isRule ? tr('使用它的分流规则会一起移除。') : tr('其中的节点会从代理组中移除。') }}</p>
      <template #footer>
        <button type="button" class="btn ghost" @click="removing = null">{{ tr('取消') }}</button>
        <button
          type="button"
          class="btn danger"
          :disabled="removeBusy"
          :aria-busy="removeBusy || undefined"
          data-testid="confirm-remove-provider"
          @click="confirmRemove"
        >{{ tr('删除') }}</button>
      </template>
    </Modal>
  </div>
</template>
