import { locale, tr } from './index'

const bilingual = (zh: string, en: string) => () => (locale.value === 'en' ? en : zh)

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
  web_only: bilingual('仅网页版可用', 'Web only'),
  originals_only: () => tr('仅能观看自制内容'),
  blocked: () => tr('访问被拒绝'),
  challenge_required: bilingual('需要人机验证', 'Verification required'),
  tls_cert_invalid: bilingual('证书校验失败（连接可能被劫持或代理异常）', 'Invalid TLS certificate (connection may be intercepted)'),
  timeout: () => tr('请求超时'),
  cancelled: () => tr('已取消'),
  no_response: () => tr('没有响应'),
  rate_limited: () => tr('请求过于频繁，稍后再试'),
  no_region: () => tr('无法识别地区'),
  unrecognized: () => tr('无法识别服务响应'),
  unknown_service: () => tr('未知服务'),
  request_failed: () => tr('检测请求失败'),
}

export const PROBE_CATEGORY_LABELS: Labels = {
  ai: bilingual('AI 服务', 'AI Services'),
  streaming: bilingual('流媒体与内容', 'Streaming & Media'),
  gaming: bilingual('游戏平台', 'Gaming'),
}

export function probeCategoryLabel(category: string): string {
  return pick(PROBE_CATEGORY_LABELS, category, () => category)
}

/** Compact tabular latency label for service probe & leak checks (`186 ms`). */
export function probeElapsedLabel(elapsedMs: number | null | undefined): string {
  if (typeof elapsedMs !== 'number' || !Number.isFinite(elapsedMs) || elapsedMs < 0) return ''
  return `${Math.round(elapsedMs)} ms`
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

// ── Leak test (R2, R7.5) ──

export const LEAK_CHECK_LABELS: Labels = {
  dns: () => tr('DNS 泄漏'),
  ipv6: () => tr('IPv6 泄漏'),
  webrtc: () => tr('WebRTC 泄漏'),
}

export const LEAK_STATUS_LABELS: Labels = {
  safe: () => tr('安全'),
  risk: () => tr('有风险'),
  incomplete: () => tr('未完成'),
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
  ipv6_captured: () => tr('设备有原生 IPv6，但 VPN 已接管 IPv6 流量'),
  ipv6_not_captured: () => tr('设备有原生 IPv6，VPN 没有接管，其他应用的 IPv6 流量会直连'),
  webrtc_no_public_candidate: () => tr('WebRTC 没有暴露公网地址'),
  webrtc_matches_exit: () => tr('WebRTC 地址与代理出口一致'),
  webrtc_exposes_address: () => tr('WebRTC 暴露了出口以外的地址'),
  webrtc_udp_rejected: () => tr('代理拒绝了 UDP 转发，无法检测 WebRTC 暴露情况'),
  webrtc_no_response: () => tr('STUN 服务器无响应，无法确认 WebRTC 暴露情况'),
  request_failed: () => tr('检测请求失败'),
  cancelled: () => tr('已取消'),
  timeout: () => tr('请求超时'),
}

/** What each evidence row is. */
export const LEAK_EVIDENCE_LABELS: Labels = {
  exit: () => tr('代理出口'),
  resolver: () => tr('DNS 解析器'),
  ipv6_exit: () => tr('代理 IPv6 出口'),
  ipv6_device: () => tr('本机 IPv6'),
  stun_mapped: () => tr('STUN 映射地址'),
  webrtc_candidate: () => tr('WebRTC 候选地址'),
  fact: () => tr('依据'),
}

/** Fact codes carried by `fact` evidence rows. */
export const LEAK_FACT_LABELS: Labels = {
  vpn_routes_ipv6: () => tr('VPN 已接管 IPv6（::/0）'),
  vpn_skips_ipv6: () => tr('VPN 没有接管 IPv6（::/0）'),
  udp_rejected: () => tr('代理拒绝了 UDP 转发'),
  udp_no_response: () => tr('STUN 服务器没有经 UDP 回应'),
  system_resolver_checked: () => tr('已同时经系统解析器检测（其他应用的解析路径）'),
}

export const LEAK_PHASE_LABELS: Labels = {
  exit_ip: () => tr('代理出口'),
  dns: () => tr('DNS 泄漏'),
  ipv6: () => tr('IPv6 泄漏'),
  webrtc: () => tr('WebRTC 泄漏'),
}

export function leakPhaseLabel(phase: string): string {
  return pick(LEAK_PHASE_LABELS, phase, () => phase)
}

export function leakCheckLabel(id: string): string {
  return pick(LEAK_CHECK_LABELS, id, () => id)
}

export function leakStatusLabel(status: string): string {
  return pick(LEAK_STATUS_LABELS, status, () => tr('未完成'))
}

export function leakReasonLabel(reason: string): string {
  return pick(LEAK_REASON_LABELS, reason, () => '')
}

export function leakEvidenceLabel(kind: string): string {
  return pick(LEAK_EVIDENCE_LABELS, kind, () => kind)
}

/** A fact code is translated; an address is shown as sent. */
export function leakEvidenceValue(kind: string, value: string): string {
  if (kind !== 'fact') return value
  const label = LEAK_FACT_LABELS[value]
  return label ? label() : value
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
