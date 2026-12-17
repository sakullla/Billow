import { tr } from './i18n'
import type { GeoFile, GeoSource, GeoUrls, KernelSettings } from './types'

export type GeoKey = keyof GeoUrls
export type GeoOrigin = GeoSource | 'custom'

export interface GeoUpdate {
  file: GeoFile
  mirror: Exclude<GeoSource, ''> | null
  error: string | null
  sync?: 'pending' | 'synced' | 'reconnect' | 'failed' | null
}

export interface GeoBatch {
  files: GeoFile[]
  results: GeoUpdate[]
  activation_failed: boolean
}

export const geoKeys: GeoKey[] = ['geoip', 'geosite', 'mmdb', 'asn']

export function geoOrigin(settings: KernelSettings, key: GeoKey): GeoOrigin {
  return settings.geo_urls[key] ? 'custom' : settings.geo_source
}

export function originLabel(origin: GeoOrigin) {
  switch (origin) {
    case 'custom': return tr('自定义地址')
    case 'github': return 'GitHub'
    case 'jsdelivr': return 'jsDelivr'
    case 'testingcf': return 'CF'
    default: return tr('配置默认值')
  }
}

// Match profile::clean_http_url before submitting so the host never silently
// removes characters or truncates a signed URL (Rust counts Unicode scalars).
export function geoUrlError(value: string): string {
  if (!value) return ''
  if ([...value].length > 1000) return tr('地址不能超过 1000 个字符')
  if (/[\s\p{Cc}]/u.test(value)) return tr('请移除空格、换行或控制字符')
  if (/^https?:\/\/[^/\\?#]/.test(value) && !value.includes('\\')) {
    try {
      if (new URL(value).hostname) return ''
    } catch { /* Show the same safe validation message below. */ }
  }
  return tr('请输入以 http:// 或 https:// 开头的完整地址')
}

export function geoFailure(error: string): string {
  if (/^HTTP [1-5]\d\d$/.test(error)) return error
  switch (error) {
    case 'network': return tr('连接失败或超时')
    case 'interrupted': return tr('下载中断')
    case 'write': return tr('文件写入失败')
    case 'oversize': return tr('GEO 数据库体积超过 128 MiB 上限')
    case 'invalid': return tr('下载内容无效')
    case 'missing': return tr('没有可用的下载地址')
    default: return tr('下载失败')
  }
}
