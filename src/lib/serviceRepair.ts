import { tr } from './i18n'
import type { WinServiceStatus } from './types'

const stages = {
  Authorize: '系统授权',
  Stop: '停止旧服务',
  Files: '更新服务文件',
  Runtime: '更新内核运行时',
  Register: '注册后台服务',
  Start: '启动后台服务',
  Verify: '校验服务状态',
  Pipe: '校验服务通信',
  Version: '校验服务版本',
  Policy: '校验服务策略',
  Busy: '后台服务操作',
  Cancelling: '等待超时操作退出',
}

export type ServiceStage = keyof typeof stages
export type ServiceAction = 'install' | 'repair' | 'restart' | 'uninstall'
export interface ServiceFailure {
  stage: ServiceStage
  code: number
}

function isStage(value: string): value is ServiceStage {
  return Object.prototype.hasOwnProperty.call(stages, value)
}

export function serviceProgress(detail: string | null) {
  const stage = detail?.match(/^progress:([A-Za-z]+)$/)?.[1]
  return stage && isStage(stage) ? stage : null
}

export function serviceProgressText(stage: ServiceStage) {
  return stage === 'Authorize'
    ? tr('等待系统授权…')
    : tr('正在{0}…', { 0: tr(stages[stage]) })
}

// Parse only the bounded diagnostic emitted by win_service.rs. Never include
// raw exception text, paths, policy contents or IPC messages in reports.
export function serviceFailure(error: unknown): ServiceFailure {
  const text = error instanceof Error ? error.message : typeof error === 'string' ? error : ''
  const match = text.match(/^service:([A-Za-z]+):(\d{1,5})$/)
  if (match?.[1] && isStage(match[1]) && Number(match[2]) <= 65535) {
    return { stage: match[1], code: Number(match[2]) }
  }
  return { stage: 'Verify', code: 0 }
}

function recoveryHint({ stage, code }: ServiceFailure) {
  if (stage === 'Authorize' && code === 1223) return tr('已取消授权。需要修复时请手动重试。')
  if (code === 5 || code === 1314) return tr('权限不足，请确认管理员权限后重试。')
  if (stage === 'Runtime' && (code === 2 || code === 3)) return tr('缺少内核或 wintun.dll，请重新安装当前发行版。')
  if (stage === 'Pipe') return tr('服务通信未就绪，请检查安全软件是否拦截本地通信后重试。')
  if ([32, 33, 1224].includes(code)) return tr('文件仍被占用，请关闭占用文件的程序后重试。')
  if (stage === 'Stop') return tr('旧服务尚未停止，请等待进程退出后重试。')
  if (stage === 'Start' && (code === 1460 || code === 1053)) return tr('启动超时，请检查 Windows 服务事件后重试。')
  if (stage === 'Busy') return tr('操作仍在进行，请稍后刷新状态。')
  if (stage === 'Policy' || stage === 'Version' || stage === 'Register') return tr('请确认安装的是当前发行版，再修复后台服务。')
  return tr('操作未完成，请刷新状态后重试。')
}

export function serviceFailureText(failure: ServiceFailure) {
  const { stage, code } = failure
  return [tr(stages[stage]), code ? `Win32 ${code}` : '', recoveryHint(failure)].filter(Boolean).join(' · ')
}

export function serviceReady(status: WinServiceStatus, previous: WinServiceStatus | null) {
  return status.supported && status.state === 'running' && !status.detail
    && Boolean(status.expected_version) && status.installed_version === status.expected_version
    && (!previous?.supported || (previous.service_name === status.service_name
      && previous.expected_version === status.expected_version))
}
