import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { applyLocale, t, tr, translate } from './index'
import { EN } from './en'
import { UI_EN } from './ui-en'
import { ZH_CN } from './zh-CN'

function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) return entry.name === 'i18n' ? [] : sourceFiles(full)
    if (!/\.(ts|vue)$/.test(entry.name) || entry.name.endsWith('.test.ts')) return []
    return [full]
  })
}

afterEach(() => {
  applyLocale('zh-CN')
})

describe('frontend dictionary', () => {

  it('covers every static Chinese tr() call in src/ and keeps new bilingual copy aligned', () => {
    const srcRoot = join(__dirname, '..', '..')
    const missing: string[] = []
    const trRe = /\btr\(\s*(['"`])((?:\\.|(?!\1)[\s\S])*?)\1/g
    for (const file of sourceFiles(srcRoot)) {
      const content = readFileSync(file, 'utf8')
      for (const match of content.matchAll(trRe)) {
        const key = match[2]!
          .replace(/\\'/g, "'")
          .replace(/\\"/g, '"')
          .replace(/\\n/g, '\n')
          .replace(/\\\\/g, '\\')
        if (/[\u3400-\u9fff]/.test(key) && !UI_EN[key]) {
          missing.push(`${file}: ${key}`)
        }
      }
    }
    expect(missing).toEqual([])

    applyLocale('en')
    expect(tr('取消测速')).toBe('Cancel test')
    expect(tr('重测超时 ({0})', { 0: 3 })).toBe('Retest timed out (3)')
    expect(tr('仅内核运行')).toBe('Kernel only')
    expect(tr('查看当前发行版内核与运行状态')).toBe('View the bundled kernel and runtime status')
    expect(tr('开启后在首页显示出口 IP 卡片并自动查询，关闭时隐藏')).toBe(
      'Shows the exit IP card on Home with automatic lookup when on; hides it when off',
    )
    expect(t('settings.exitIp.detail')).toContain('hides the card when off')
    expect(t('settings.exitIp.detail')).toContain('ip.sb')
    expect(t('settings.exitIp.detail')).toContain('ipinfo.io')

    // R1-R7 competitive parity copy spot-checks and zero stray CJK in UI_EN values
    expect(tr('覆写库')).toBe('Override Library')
    expect(tr('可视化分流规则')).toBe('Visual Routing Rules')
    expect(tr('配置快照与回滚')).toBe('Snapshots & Rollback')
    expect(tr('后台服务模式')).toBe('Background Service Mode')
    expect(tr('Wi-Fi 场景自动化')).toBe('Wi-Fi Scene Automation')
    expect(tr('WebDAV 自动云同步')).toBe('WebDAV Auto-Sync')
    expect(tr('查出口 IP')).toBe('Check exit IP')
    expect(tr('数据目录')).toBe('Data directory')
    expect(tr('本机与云端（{0} · r{1}）存在同步冲突，自动同步已暂停', { 0: 'MacBook', 1: 4 })).toBe(
      'Sync conflict with cloud (MacBook · r4); auto-sync is paused',
    )
    // UI/UX layered simplification copy spot-checks
    expect(tr('网络与测速')).toBe('Network & Speed')
    expect(tr('高级设置')).toBe('Advanced settings')
    expect(tr('高级与维护')).toBe('Advanced & Maintenance')
    expect(tr('同步选项')).toBe('Sync options')
    expect(tr('添加规则')).toBe('Add rule')
    expect(tr('预览规则')).toBe('Preview rules')
    // Competitive parity R1–R8 bilingual copy spot-checks
    expect(tr('分应用 / 分进程分流')).toBe('Per-App / Per-Process Split Routing')
    expect(tr('隧道路由排除、MTU 与 DNS 劫持')).toBe('Tunnel route exclusions, MTU and DNS hijack')
    expect(tr('备用 DNS 过滤')).toBe('Fallback DNS Filter')
    expect(tr('Fake-IP IPv6 地址段')).toBe('Fake-IP IPv6 Range')
    expect(tr('节点域名解析策略')).toBe('Proxy Server Nameserver Policy')
    expect(tr('带宽测速')).toBe('Bandwidth Test')
    expect(tr('组合配置')).toBe('Composite profile')
    expect(tr('全链路预览')).toBe('Full pipeline preview')
    expect(tr('手动检查点')).toBe('Manual checkpoint')
    expect(tr('直连 vs 代理对照')).toBe('Direct vs Proxy')
    expect(tr('按分类合并')).toBe('Merge by category')
    expect(tr('进程名称或路径「bad,app」不能包含逗号或括号')).toBe(
      'Process name or path "bad,app" cannot contain commas or parentheses',
    )
    expect(tr('未找到节点「JP 01」')).toBe('Node "JP 01" not found')
    expect(t('backup.webdav.kindComposite')).toBe('Composite')
    expect(t('traffic.hourly')).toBe('Today by hour')
    // R1–R12 minimal upgrade & competitive parity bilingual copy spot-checks
    expect(tr('精选规则包')).toBe('Curated Rule Packs')
    expect(tr('外置控制接口')).toBe('External Controller')
    expect(tr('网络场景自动化')).toBe('Network Scene Automation')
    expect(tr('延迟测速模式')).toBe('Latency test mode')
    expect(tr('开启节点探针并继续')).toBe('Enable node probe & continue')
    expect(tr('手动备份加密')).toBe('Manual backup encryption')
    expect(tr('{0} 个活跃连接', { 0: 12 })).toBe('12 active connections')
    expect(tr('广告拦截')).toBe('Ad Blocking')
    // 2027-01-02 UI/UX redesign copy spot-checks
    expect(tr('开发者')).toBe('Developer')
    expect(tr('已固定为跨订阅静态节点')).toBe('Pinned as cross-subscription static node')
    expect(tr('同步托管入口')).toBe('Sync shims')
    expect(tr('环境体检')).toBe('Run doctor')
    expect(tr('紧急解除网络锁')).toBe('Emergency unlock')
    const strayCjk = Object.entries(UI_EN).filter(([k, v]) => k !== '简体中文' && /[\u3400-\u9fff]/.test(v))
    expect(strayCjk).toEqual([])
  })

  it('keeps every key non-empty in both languages', () => {
    for (const key of Object.keys(ZH_CN) as (keyof typeof ZH_CN)[]) {
      expect(ZH_CN[key].trim()).not.toBe('')
      expect(translate('zh-CN', key).trim()).not.toBe('')
      expect(translate('en', key).trim()).not.toBe('')
      expect(translate('en', key)).not.toBe(key)
      // A missing translation must be the Chinese text, never something else.
      if (!EN[key]) expect(translate('en', key)).toBe(ZH_CN[key])
    }
  })
})
