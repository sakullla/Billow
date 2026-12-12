import { tr } from './index'

/**
 * Labels for the machine codes the diagnostics, protection and insight
 * commands return (R1–R7). The backend never sends display text for these, so
 * every code is translated here; an unknown code falls back to the text the
 * backend sent (e.g. a transport error) instead of a blank.
 */

type Labels = Record<string, () => string>

function pick(labels: Labels, code: string | null | undefined, fallback: () => string): string {
  if (!code) return fallback()
  const label = labels[code]
  return label ? label() : tr(code)
}

// ── Service availability (R1) ──

export const PROBE_STATUS_LABELS: Labels = {
  available: () => tr('可用'),
  restricted: () => tr('受限'),
  unavailable: () => tr('不可用'),
  failed: () => tr('检测失败'),
}

export const PROBE_REASON_LABELS: Labels = {
  unsupported_region: () => tr('该地区不提供服务'),
  vpn_blocked: () => tr('服务识别出代理或 VPN'),
  originals_only: () => tr('仅能观看自制内容'),
  blocked: () => tr('访问被拒绝'),
  timeout: () => tr('请求超时'),
  cancelled: () => tr('已取消'),
  no_response: () => tr('没有响应'),
  rate_limited: () => tr('请求过于频繁，稍后再试'),
  no_region: () => tr('无法识别地区'),
  unrecognized: () => tr('无法识别服务响应'),
  unknown_service: () => tr('未知服务'),
  request_failed: () => tr('检测请求失败'),
}

export function probeStatusLabel(status: string): string {
  return pick(PROBE_STATUS_LABELS, status, () => tr('检测失败'))
}

/** `http_503` style codes carry the status; anything else unknown is the transport message. */
export function probeReasonLabel(reason: string | null | undefined): string {
  if (!reason) return ''
  const http = /^http_(\d{3})$/.exec(reason)
  if (http) return tr('服务端错误（HTTP {0}）', { 0: http[1] })
  return pick(PROBE_REASON_LABELS, reason, () => '')
}

// ── Leak test (R2) ──

export const LEAK_CHECK_LABELS: Labels = {
  dns: () => tr('DNS 泄漏'),
  ipv6: () => tr('IPv6 泄漏'),
  webrtc: () => tr('WebRTC 泄漏'),
}

export const LEAK_LEVEL_LABELS: Labels = {
  safe: () => tr('安全'),
  risk: () => tr('有风险'),
  unknown: () => tr('无法判断'),
}

export const LEAK_REASON_LABELS: Labels = {
  dns_hijacked: () => tr('DNS 查询由内核接管，没有发往外部解析器'),
  dns_no_resolvers: () => tr('没有观测到解析器，无法判断'),
  dns_exit_side: () => tr('解析器与出口位于同一地区或网络'),
  dns_resolver_outside_exit: () => tr('有解析器位于出口之外，DNS 可能泄漏'),
  exit_unknown: () => tr('无法确定出口位置'),
  ipv6_no_egress: () => tr('本机没有可直连的 IPv6 出口'),
  ipv6_bad_response: () => tr('IPv6 检测响应异常'),
  ipv6_via_exit: () => tr('IPv6 流量经过代理出口'),
  ipv6_bypasses_proxy: () => tr('IPv6 流量绕过了代理'),
  webrtc_unsupported: () => tr('当前环境不支持 WebRTC 检测'),
  webrtc_no_public_candidate: () => tr('WebRTC 没有暴露公网地址'),
  webrtc_matches_exit: () => tr('WebRTC 地址与代理出口一致'),
  webrtc_exposes_address: () => tr('WebRTC 暴露了出口以外的地址'),
  request_failed: () => tr('检测请求失败'),
  cancelled: () => tr('已取消'),
  timeout: () => tr('请求超时'),
  app_excluded_from_vpn: () => tr('Billow 自身不经过 VPN，无法实测，已按配置判断'),
  platform_app_excluded: () => tr('Billow 自身不经过 VPN，无法实测，已按配置判断'),
  platform_config_only: () => tr('此平台无法实测，已按配置判断'),
}

export const LEAK_DETAIL_LABELS: Labels = {
  config_dns_hijack_on: () => tr('配置已开启 DNS 劫持'),
  config_dns_hijack_off: () => tr('配置没有开启 DNS 劫持'),
  config_ipv6_routed: () => tr('配置已接管 IPv6 流量'),
  config_ipv6_not_routed: () => tr('配置没有接管 IPv6，IPv6 流量可能直连'),
}

export function leakCheckLabel(id: string): string {
  return pick(LEAK_CHECK_LABELS, id, () => id)
}

export function leakLevelLabel(level: string): string {
  return pick(LEAK_LEVEL_LABELS, level, () => tr('无法判断'))
}

export function leakReasonLabel(reason: string): string {
  return pick(LEAK_REASON_LABELS, reason, () => '')
}

/** Config hints are codes; resolver / candidate lists are shown as sent. */
export function leakDetailLabel(detail: string | null | undefined): string {
  if (!detail) return ''
  const label = LEAK_DETAIL_LABELS[detail]
  return label ? label() : detail
}

// ── Insecure nodes (R4) ──

export const INSECURE_REASON_LABELS: Labels = {
  cert_unverified: () => tr('跳过证书验证'),
  plaintext: () => tr('明文传输'),
  weak_cipher: () => tr('弱加密或无加密'),
}

export function insecureReasonLabel(reason: string): string {
  return pick(INSECURE_REASON_LABELS, reason, () => reason)
}

// ── Exit IP details (R3) ──

export const IP_TYPE_LABELS: Labels = {
  datacenter: () => tr('数据中心'),
  residential: () => tr('家庭宽带'),
  mobile: () => tr('移动网络'),
  vpn: () => 'VPN',
}

export const IP_RISK_LABELS: Labels = {
  low: () => tr('低风险'),
  medium: () => tr('中风险'),
  high: () => tr('高风险'),
}

export function ipTypeLabel(type: string): string {
  return pick(IP_TYPE_LABELS, type, () => type)
}

export function ipRiskLabel(risk: string): string {
  return pick(IP_RISK_LABELS, risk, () => risk)
}

// ── Traffic insights (R7) ──

export const INSIGHT_NAME_LABELS: Labels = {
  '*other*': () => tr('其他'),
  '*unknown*': () => tr('未知应用'),
}

export function insightNameLabel(name: string): string {
  const label = INSIGHT_NAME_LABELS[name]
  return label ? label() : name
}

// ── Kill Switch (R5) ──

export const KILL_SWITCH_REASON_LABELS: Labels = {
  service_required: () => tr('需要先安装并启动后台服务'),
  mihomo_linux: () => tr('Linux 上需使用 Billow Rust 内核'),
  macos_setuid: () => tr('需要使用 macOS 系统 VPN（Packet Tunnel）方式接管'),
  platform: () => tr('当前平台不支持'),
}

export function killSwitchReasonLabel(reason: string | null | undefined): string {
  return pick(KILL_SWITCH_REASON_LABELS, reason, () => tr('当前平台不支持'))
}
