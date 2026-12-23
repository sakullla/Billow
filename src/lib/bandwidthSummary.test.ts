import { afterEach, describe, expect, it } from 'vitest'
import {
  compareRuns,
  customUrlError,
  failureText,
  finalTransfer,
  loadFinding,
  rateText,
  runReport,
  runState,
  uploadCaveat,
  type BandwidthRun,
} from './bandwidthSummary'
import { locale } from './i18n'
import { normalizeBandwidthTestResult, type BandwidthTestResult } from './types'

const MB = 1024 * 1024

function run(result: Partial<BandwidthTestResult> = {}, plan: Partial<BandwidthRun> = {}): BandwidthRun {
  return {
    at: Date.now(),
    node: null,
    label: null,
    source_id: 'cloudflare',
    download_only: false,
    max_bytes: 25 * MB,
    max_duration_ms: 10_000,
    ...plan,
    result: {
      ...normalizeBandwidthTestResult({
        url: 'https://speed.cloudflare.com/__down',
        bytes_received: 17 * MB,
        elapsed_ms: 2000,
        avg_bps: 12_500_000,
        peak_bps: 15_000_000,
        stop_reason: 'max_bytes',
        download_stop_reason: 'max_bytes',
        upload: { bytes_sent: 7 * MB, elapsed_ms: 1500, avg_bps: 5_000_000, peak_bps: 6_000_000, stop_reason: 'max_bytes' },
        idle_latency_ms: 40,
        jitter_ms: 3,
        download_latency_ms: 50,
        upload_latency_ms: 60,
        total_bytes: 24 * MB,
      }),
      ...result,
    },
  }
}
const cut = (stop: 'max_bytes' | 'max_duration') => ({ bytes_sent: MB, elapsed_ms: 900, avg_bps: 1_000_000, peak_bps: 1_000_000, stop_reason: stop })

afterEach(() => { locale.value = 'zh-CN' })

describe('bandwidth summary', () => {
  it('converts the same rate to both units', () => {
    expect(rateText(12_500_000, 'mbps')).toBe('100 Mbps')
    expect(rateText(12_500_000, 'mbytes')).toBe('12.5 MB/s')
    expect(rateText(125_000, 'mbps')).toBe('1.00 Mbps')
  })

  it('tells complete, partial, failed and cancelled runs apart', () => {
    expect(runState(run())).toBe('complete')
    expect(runState(run({ upload: null, upload_error: 'http_503' }))).toBe('partial')
    expect(runState(run({ latency_error: 'timeout', idle_latency_ms: null }))).toBe('partial')
    // The backend can return normally with both transfers failed.
    expect(runState(run({ bytes_received: 0, download_stop_reason: null, download_error: 'timeout', upload: null, upload_error: 'timeout' }))).toBe('failed')
    expect(runState(run({ upload: null }, { source_id: 'hetzner', download_only: true }))).toBe('complete')
    expect(runState(run({ stop_reason: 'cancelled' }))).toBe('cancelled')
  })

  it('marks what a cancelled run had measured as unfinished', () => {
    const cancelled = run({ stop_reason: 'cancelled', download_stop_reason: 'cancelled', upload: null })
    expect(finalTransfer('download', cancelled, cancelled.result)).toMatchObject({ state: 'stopped', bps: 12_500_000 })
    expect(finalTransfer('upload', cancelled, cancelled.result)).toMatchObject({ state: 'none', bps: null })
    expect(loadFinding(cancelled)).toBeNull()
  })

  it('judges the latency under load from measured figures only', () => {
    expect(loadFinding(run())).toMatchObject({ tone: 'good' })
    const risen = loadFinding(run({ upload_latency_ms: 140 }))!
    expect(risen.tone).toBe('warn')
    expect(risen.basis.join()).toContain('上传时延迟：140 ms')
    // +60 ms on an idle latency of 300 ms is not a clear rise.
    expect(loadFinding(run({ idle_latency_ms: 300, download_latency_ms: 360, upload_latency_ms: 350 }))!.tone).toBe('good')
    // One clear rise is enough, even with the other side missing.
    expect(loadFinding(run({ download_latency_ms: 200, upload_latency_ms: null }))!.tone).toBe('warn')
  })

  it('never reads a missing load latency as steady, and names the limit that helps', () => {
    const missing = loadFinding(run({ upload_latency_ms: null }))!
    expect(missing.tone).toBe('unknown')
    expect(missing.text).toContain('数据不足，无法判断')
    expect(missing.text).toContain('提高流量上限')
    expect(loadFinding(run({ upload_latency_ms: null }, { max_bytes: 50 * MB }))!.text).not.toContain('提高')
    expect(loadFinding(run({ upload_latency_ms: null, upload: cut('max_duration') }))!.text).toContain('提高时长上限')
    expect(loadFinding(run({ idle_latency_ms: null, latency_error: 'timeout' }))!.tone).toBe('unknown')
    expect(loadFinding(run({ idle_latency_ms: null }, { source_id: 'hetzner' }))).toBeNull()
  })

  it('warns about a low upload result from 200 ms idle latency on', () => {
    expect(uploadCaveat(run({ idle_latency_ms: 199.9 }))).toBeNull()
    expect(uploadCaveat(run({ idle_latency_ms: 200 }))).toBe('延迟较高，上传结果可能偏低；提高流量上限会更准确')
    expect(uploadCaveat(run({ idle_latency_ms: 300 }, { max_bytes: 50 * MB }))).toBe('延迟较高，上传结果可能偏低')
    expect(uploadCaveat(run({ idle_latency_ms: 300, upload: null, upload_error: 'timeout' }))).toBeNull()
    expect(uploadCaveat(run({ idle_latency_ms: null }))).toBeNull()
    locale.value = 'en'
    expect(uploadCaveat(run({ idle_latency_ms: 200 }))).toBe('High latency: the upload result may read low. A higher data limit is more accurate')
  })

  it('compares two runs, where more speed and less latency are better', () => {
    const rows = Object.fromEntries(compareRuns(
      run(),
      run({ avg_bps: 25_000_000, idle_latency_ms: 90, jitter_ms: 5, upload: null, upload_error: 'timeout' }),
      'mbps',
    ).map((row) => [row.id, row]))
    expect(rows.download).toMatchObject({ before: '100', after: '200', delta: '+100', verdict: 'better' })
    expect(rows.idle).toMatchObject({ delta: '+50', verdict: 'worse' })
    expect(rows.jitter).toMatchObject({ verdict: 'same' })
    expect(rows.upload).toMatchObject({ after: null, delta: null, verdict: null })
  })

  it('localizes error codes and wraps other messages', () => {
    expect(failureText('http_403')).toBe('测速服务器返回 HTTP 403')
    for (const code of ['timeout', 'tls_cert_invalid', 'connection_closed', 'insufficient_samples']) {
      expect(failureText(code)).toMatch(/[\u3400-\u9fff]/)
      locale.value = 'en'
      expect(failureText(code)).not.toMatch(/[\u3400-\u9fff]|_/)
      locale.value = 'zh-CN'
    }
    expect(failureText('connection reset by peer')).toBe('连接出错：connection reset by peer')
  })

  it('copies figures without the custom address', () => {
    const text = runReport(run({ url: 'https://files.example.com/secret.bin', upload: null }, { source_id: 'custom', download_only: true }), 'mbytes')
    expect(text).toContain('下载: 12.5 MB/s')
    expect(text).toContain('上传: 未测')
    expect(text).not.toContain('example.com')
  })

  it('accepts public HTTPS addresses only', () => {
    expect(customUrlError('https://speed.example.com/a.bin')).toBeNull()
    for (const url of ['', 'nope', 'http://example.com/a', 'https://127.0.0.1/a', 'https://192.168.1.2/a', 'https://[::1]/a', 'https://localhost/a']) {
      expect(customUrlError(url), url).toContain('HTTPS')
    }
  })
})
