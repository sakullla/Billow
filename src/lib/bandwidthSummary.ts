import { formatBytes, formatNumber } from './format'
import { locale, tr } from './i18n'
import type { BandwidthHistoryEntry, BandwidthUnit } from './toolResults'
import {
  BANDWIDTH_TEST_SOURCES,
  bandwidthCapability,
  type BandwidthMeasurements,
  type BandwidthPhase,
  type BandwidthStopReason,
  type BandwidthTestProgress,
  type BandwidthTestResult,
} from './types'

/**
 * What a speed test measured, in words (R4-R6). Everything here reads measured
 * figures only: a figure that is missing stays missing and never counts as 0 or
 * as "no change".
 */

const MB = 1024 * 1024
export const BANDWIDTH_BYTE_CAPS = [10 * MB, 25 * MB, 50 * MB] as const
export const BANDWIDTH_DURATION_CAPS = [5_000, 10_000, 20_000] as const
const MAX_BYTE_CAP = BANDWIDTH_BYTE_CAPS[2]
const MAX_DURATION_CAP = BANDWIDTH_DURATION_CAPS[2]

export type BandwidthRun = Omit<BandwidthHistoryEntry, 'id'>
export type Transfer = 'download' | 'upload'
/** Shared by results and progress events. */
export type BandwidthFigures = BandwidthMeasurements &
  Pick<BandwidthTestResult, 'bytes_received' | 'elapsed_ms' | 'avg_bps' | 'peak_bps'>

// ── Units ──

/** Both units are decimal, so 8 Mbps is exactly 1 MB/s. */
export function rateValue(bytesPerSecond: number, unit: BandwidthUnit): number {
  return (unit === 'mbps' ? bytesPerSecond * 8 : bytesPerSecond) / 1_000_000
}

export const rateUnitLabel = (unit: BandwidthUnit) => (unit === 'mbps' ? 'Mbps' : 'MB/s')

export function rateNumber(bytesPerSecond: number, unit: BandwidthUnit): string {
  const value = rateValue(bytesPerSecond, unit)
  return formatNumber(value, value >= 100 ? 0 : value >= 10 ? 1 : 2)
}

export const rateText = (bytesPerSecond: number, unit: BandwidthUnit) =>
  `${rateNumber(bytesPerSecond, unit)} ${rateUnitLabel(unit)}`

export function latencyNumber(ms: number): string {
  return formatNumber(ms, ms < 10 ? 1 : 0)
}

export const latencyText = (ms: number) => `${latencyNumber(ms)} ms`

// ── Names ──

export function sourceName(id: string): string {
  return BANDWIDTH_TEST_SOURCES.find((source) => source.id === id)?.name ?? (id === 'custom' ? tr('自定义地址') : id)
}

export const targetName = (run: Pick<BandwidthRun, 'node' | 'label'>) =>
  run.node ? run.label ?? run.node : tr('当前出口')

/** `12/24 15:04`, with the year when it is not this one. */
export function runTime(at: number, now = Date.now()): string {
  const date = new Date(at)
  const year = date.getFullYear() === new Date(now).getFullYear() ? {} : { year: 'numeric' as const }
  return new Intl.DateTimeFormat(locale.value === 'en' ? 'en-US' : 'zh-CN', {
    ...year, month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
  }).format(date)
}

/** Error codes of a phase, or the message of a run that failed as a whole. */
export function failureText(reason: string): string {
  const http = /^http_(\d{3})$/.exec(reason)
  if (http) return tr('测速服务器返回 HTTP {0}', { 0: http[1] })
  switch (reason) {
    case 'timeout': return tr('请求超时')
    case 'tls_cert_invalid': return tr('证书校验失败，连接可能被劫持')
    case 'connection_closed': return tr('连接被提前关闭')
    case 'insufficient_samples': return tr('有效样本不足')
    case 'cancelled': return tr('已取消')
  }
  // The rest are our own sentences, or the network stack's English message.
  return /[\u3400-\u9fff]/.test(reason) || locale.value === 'en' ? tr(reason) : tr('连接出错：{0}', { 0: reason })
}

export function stopText(reason: BandwidthStopReason): string {
  switch (reason) {
    case 'max_bytes': return tr('达到流量上限')
    case 'max_duration': return tr('达到时长上限')
    case 'cancelled': return tr('已取消')
    default: return tr('数据传输完毕')
  }
}

// ── State ──

export type TransferState =
  | 'waiting' | 'running' | 'done'
  /** Cut short: the figure covers only a part. */
  | 'stopped'
  | 'failed'
  /** Left out by choice or by the source. */
  | 'skipped'
  /** The run ended before it got here. */
  | 'none'

export interface TransferView {
  state: TransferState
  /** Null when there is no figure to show. */
  bps: number | null
  peak: number | null
  reason: string | null
}

type RunPlan = Pick<BandwidthRun, 'source_id' | 'download_only'>

export const plansUpload = (run: RunPlan) => !run.download_only && bandwidthCapability(run.source_id).upload

const nothing = (state: TransferState, reason: string | null = null): TransferView => ({ state, bps: null, peak: null, reason })

export function liveTransfer(kind: Transfer, run: RunPlan, progress: BandwidthTestProgress | null): TransferView {
  if (kind === 'upload' && !plansUpload(run)) return nothing('skipped')
  const phase: BandwidthPhase = progress?.phase ?? 'latency'
  if (!progress || phase === 'latency') return nothing('waiting')
  if (kind === 'upload') {
    if (phase !== 'upload') return nothing('waiting')
    return { state: 'running', bps: progress.upload_current_bps, peak: progress.upload?.peak_bps || null, reason: null }
  }
  if (progress.download_error) return nothing('failed', progress.download_error)
  return phase === 'download'
    ? { state: 'running', bps: progress.current_bps, peak: progress.peak_bps || null, reason: null }
    : { state: 'done', bps: progress.avg_bps, peak: progress.peak_bps, reason: null }
}

export function finalTransfer(kind: Transfer, run: RunPlan, result: BandwidthTestResult): TransferView {
  if (kind === 'upload' && !plansUpload(run) && !result.upload) return nothing('skipped')
  const error = kind === 'download' ? result.download_error : result.upload_error
  if (error) return nothing('failed', error)
  const part = kind === 'download'
    ? { bytes: result.bytes_received, bps: result.avg_bps, peak: result.peak_bps, stop: result.download_stop_reason }
    : result.upload && { bytes: result.upload.bytes_sent, bps: result.upload.avg_bps, peak: result.upload.peak_bps, stop: result.upload.stop_reason }
  if (!part?.bytes) return nothing('none')
  const cut = part.stop === 'cancelled' || (!part.stop && result.stop_reason === 'cancelled')
  return { state: cut ? 'stopped' : 'done', bps: part.bps, peak: part.peak, reason: null }
}

export type RunState = 'complete' | 'partial' | 'failed' | 'cancelled'

export function runState(run: RunPlan & { result: BandwidthTestResult }): RunState {
  if (run.result.stop_reason === 'cancelled') return 'cancelled'
  const parts = (['download', 'upload'] as const)
    .map((kind) => finalTransfer(kind, run, run.result).state)
    .filter((state) => state !== 'skipped')
  if (!parts.includes('done')) return 'failed'
  return parts.every((state) => state === 'done') && !run.result.latency_error ? 'complete' : 'partial'
}

// ── Findings ──

/** A rise counts when it is noticeable both in itself and against the idle latency. */
const LOAD_RISE_MS = 50
const LOAD_RISE_SHARE = 0.5

export interface Finding {
  tone: 'good' | 'warn' | 'unknown'
  text: string
  /** The measured figures and the rule behind the sentence. */
  basis: string[]
}

/** How the latency holds up under load. Null when the run has nothing to say about it. */
export function loadFinding(run: BandwidthRun): Finding | null {
  const { result } = run
  if (runState(run) === 'cancelled' || !bandwidthCapability(run.source_id).latency) return null
  const measured = ([
    ['download', result.download_latency_ms, result.download_stop_reason],
    ['upload', result.upload_latency_ms, result.upload?.stop_reason],
  ] as const).filter(([kind]) => finalTransfer(kind, run, result).state === 'done')
  if (!measured.length) return null

  const idle = result.idle_latency_ms
  const basis = [
    idle === null ? tr('空闲延迟：没有测到') : tr('空闲延迟：{0}', { 0: latencyText(idle) }),
    ...measured.map(([kind, ms]) => {
      const value = ms === null ? tr('有效样本不足') : latencyText(ms)
      return kind === 'download' ? tr('下载时延迟：{0}', { 0: value }) : tr('上传时延迟：{0}', { 0: value })
    }),
  ]
  if (idle === null) {
    return { tone: 'unknown', text: tr('没有测到空闲延迟，无法判断传输时延迟是否升高'), basis }
  }
  const rule = tr('比空闲时高 {0} ms 以上，且达到空闲延迟的一半，才算明显升高', { 0: LOAD_RISE_MS })
  const worst = Math.max(...measured.map(([, ms]) => ms ?? 0))
  if (worst - idle >= LOAD_RISE_MS && worst - idle >= idle * LOAD_RISE_SHARE) {
    return { tone: 'warn', text: tr('传输时延迟明显升高，同时通话或玩游戏可能卡顿'), basis: [...basis, rule] }
  }
  const missing = measured.filter(([, ms]) => ms === null)
  if (missing.length) {
    const timedOut = missing.some(([, , stop]) => stop === 'max_duration')
    const text = timedOut && run.max_duration_ms < MAX_DURATION_CAP
      ? tr('数据不足，无法判断传输时延迟是否升高；可提高时长上限后重测')
      : !timedOut && run.max_bytes < MAX_BYTE_CAP
        ? tr('数据不足，无法判断传输时延迟是否升高；可提高流量上限后重测')
        : tr('数据不足，无法判断传输时延迟是否升高')
    return { tone: 'unknown', text, basis }
  }
  // With one side measured, say which one.
  const text = measured.length > 1
    ? tr('传输时延迟没有明显升高')
    : measured[0]![0] === 'download' ? tr('下载时延迟没有明显升高') : tr('上传时延迟没有明显升高')
  return { tone: 'good', text, basis: [...basis, rule] }
}

/** From this idle latency on, a capped upload ends before it is up to speed. */
const SLOW_UPLOAD_IDLE_MS = 200

export function uploadCaveat(run: BandwidthRun): string | null {
  const { result } = run
  const upload = finalTransfer('upload', run, result)
  if (upload.bps === null || result.idle_latency_ms === null || result.idle_latency_ms < SLOW_UPLOAD_IDLE_MS) return null
  return run.max_bytes < MAX_BYTE_CAP
    ? tr('延迟较高，上传结果可能偏低；提高流量上限会更准确')
    : tr('延迟较高，上传结果可能偏低')
}

// ── Comparison ──

export interface ComparisonRow {
  id: string
  label: string
  unit: string
  before: string | null
  after: string | null
  /** Signed difference, null when one side is missing. */
  delta: string | null
  verdict: 'better' | 'worse' | 'same' | null
}

/** Differences this small are within what two runs in a row show. */
const SAME_SHARE = 0.05
const SAME_LATENCY_MS = 5

export function compareRuns(before: BandwidthRun, after: BandwidthRun, unit: BandwidthUnit): ComparisonRow[] {
  const rate = (kind: Transfer, run: BandwidthRun) => finalTransfer(kind, run, run.result).bps
  const row = (id: string, label: string, a: number | null, b: number | null, isRate: boolean): ComparisonRow => {
    const show = (value: number) => (isRate ? rateNumber(value, unit) : latencyNumber(value))
    const base = { id, label, unit: isRate ? rateUnitLabel(unit) : 'ms', before: a === null ? null : show(a), after: b === null ? null : show(b) }
    if (a === null || b === null) return { ...base, delta: null, verdict: null }
    const difference = b - a
    const same = Math.abs(difference) <= a * SAME_SHARE || (!isRate && Math.abs(difference) < SAME_LATENCY_MS)
    return {
      ...base,
      delta: `${difference < 0 ? '−' : '+'}${show(Math.abs(difference))}`,
      verdict: same ? 'same' : difference > 0 === isRate ? 'better' : 'worse',
    }
  }
  const { result: a } = before
  const { result: b } = after
  return [
    row('download', tr('下载'), rate('download', before), rate('download', after), true),
    row('upload', tr('上传'), rate('upload', before), rate('upload', after), true),
    row('idle', tr('空闲延迟'), a.idle_latency_ms, b.idle_latency_ms, false),
    row('jitter', tr('抖动'), a.jitter_ms, b.jitter_ms, false),
    row('download-latency', tr('下载时延迟'), a.download_latency_ms, b.download_latency_ms, false),
    row('upload-latency', tr('上传时延迟'), a.upload_latency_ms, b.upload_latency_ms, false),
  ]
}

export const sameConditions = (a: BandwidthRun, b: BandwidthRun) =>
  a.source_id === b.source_id && a.download_only === b.download_only &&
  a.max_bytes === b.max_bytes && a.max_duration_ms === b.max_duration_ms

// ── Copy ──

/** Plain text of one run. A custom address is not part of it. */
export function runReport(run: BandwidthRun, unit: BandwidthUnit): string {
  const { result } = run
  const transfer = (kind: Transfer) => {
    const view = finalTransfer(kind, run, result)
    if (view.state === 'failed') return tr('失败（{0}）', { 0: failureText(view.reason!) })
    if (view.bps === null) return tr('未测')
    const text = tr('{0}（峰值 {1}）', { 0: rateText(view.bps, unit), 1: rateText(view.peak ?? view.bps, unit) })
    return view.state === 'stopped' ? `${text} · ${tr('未完成')}` : text
  }
  const latency: [string, number | null][] = [
    [tr('空闲延迟'), result.idle_latency_ms],
    [tr('抖动'), result.jitter_ms],
    [tr('下载时延迟'), result.download_latency_ms],
    [tr('上传时延迟'), result.upload_latency_ms],
  ]
  return [
    `${tr('带宽测速')} · ${targetName(run)}`,
    `${runTime(run.at)} · ${sourceName(run.source_id)}`,
    `${tr('下载')}: ${transfer('download')}`,
    `${tr('上传')}: ${transfer('upload')}`,
    ...latency.flatMap(([label, ms]) => (ms === null ? [] : `${label}: ${latencyText(ms)}`)),
    `${tr('消耗流量')}: ${formatBytes(result.total_bytes)}`,
  ].join('\n')
}

// ── Custom address ──

/** Only public HTTPS; the backend checks again, including where a name resolves to. */
export function customUrlError(raw: string): string | null {
  const trimmed = raw.trim()
  if (!trimmed) return tr('请输入公开 HTTPS 测速地址')
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    return tr('测速地址格式无效，请输入有效的公开 HTTPS 地址')
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '')
  if (
    parsed.protocol !== 'https:' ||
    !host ||
    host === 'localhost' ||
    host === '::1' ||
    host === '::' ||
    host.startsWith('::ffff:') ||
    /^fe[89ab][0-9a-f]:/.test(host) ||
    /^f[cd][0-9a-f]{2}:/.test(host) ||
    /^(0\.|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(host)
  ) return tr('仅允许使用公开 HTTPS 测速地址')
  return null
}
