/**
 * JavaScript 覆写 helpers, shared by the editor and the profile view. A script
 * defines `main(config, profileName)` and returns the config (Clash Party /
 * Clash Verge compatible); the backend runs it in QuickJS.
 */
import { resolve } from './schema'
import { locale, tr } from '../i18n'

export type OverrideLanguage = 'yaml' | 'javascript'

/**
 * Mirrors `src-tauri/src/override_engine.rs::kind_of`:
 * Recognises top-level or indented `main` / `export` / CommonJS export
 * definitions (after UTF-8 BOM or comments), while strictly ignoring text
 * inside YAML block scalars (`|` / `>`) so YAML documents embedding scripts
 * remain `'yaml'`.
 */
function leadingIndent(line: string): number {
  let count = 0
  while (count < line.length && (line[count] === ' ' || line[count] === '\t')) count += 1
  return count
}

function isYamlBlockHeader(rest: string): boolean {
  if (!rest) return false
  const first = rest[0]
  if (first !== '|' && first !== '>') return false
  let seenChomp = false
  let seenDigit = false
  for (let i = 1; i < rest.length; i += 1) {
    const ch = rest[i]!
    if ((ch === '-' || ch === '+') && !seenChomp) {
      seenChomp = true
    } else if (ch >= '1' && ch <= '9' && !seenDigit) {
      seenDigit = true
    } else if (ch === ' ' || ch === '\t') {
      const tail = rest.slice(i).trimStart()
      return tail === '' || tail.startsWith('#')
    } else {
      return false
    }
  }
  return true
}

function opensYamlBlockScalar(trimmed: string): boolean {
  if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//') || trimmed.startsWith('/*')) {
    return false
  }
  if (trimmed.startsWith('-')) {
    const afterDash = trimmed.slice(1)
    if (!afterDash || afterDash[0] === ' ' || afterDash[0] === '\t') {
      if (isYamlBlockHeader(afterDash.trimStart())) return true
    }
  }
  let quote: string | null = null
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i]!
    if (quote !== null) {
      if (ch === '\\' && quote === '"') {
        i += 1
        continue
      }
      if (ch === quote) quote = null
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
    } else if (ch === ':') {
      const next = trimmed[i + 1]
      if (next === undefined || next === ' ' || next === '\t') {
        if (isYamlBlockHeader(trimmed.slice(i + 1).trimStart())) return true
      }
    }
  }
  return false
}

function stripJsCommentsOnLine(line: string, state: { inBlockComment: boolean }): string {
  let out = ''
  let quote: string | null = null
  for (let i = 0; i < line.length; i += 1) {
    if (state.inBlockComment) {
      if (line[i] === '*' && line[i + 1] === '/') {
        state.inBlockComment = false
        i += 1
        out += ' '
      }
      continue
    }
    const ch = line[i]!
    if (quote !== null) {
      out += ch
      if (ch === '\\' && i + 1 < line.length) {
        out += line[i + 1]!
        i += 1
        continue
      }
      if (ch === quote) quote = null
      continue
    }
    if (ch === '/' && line[i + 1] === '/') break
    if (ch === '/' && line[i + 1] === '*') {
      state.inBlockComment = true
      i += 1
      continue
    }
    if (ch === "'" || ch === '"' || ch === '`') quote = ch
    out += ch
  }
  return out
}

function stripKeyword(text: string, kw: string): string | null {
  if (!text.startsWith(kw)) return null
  const rest = text.slice(kw.length)
  if (!rest || !/^\s/.test(rest)) return null
  return rest.trimStart()
}

function isJsIdent(value: string): boolean {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(value)
}

function parseExportAlias(part: string): [string, string] | null {
  const tokens = part.trim().split(/\s+/)
  if (tokens.length === 3 && tokens[1] === 'as' && isJsIdent(tokens[0]!) && isJsIdent(tokens[2]!)) {
    return [tokens[0]!, tokens[2]!]
  }
  return null
}

function stripExportPrefix(line: string): string | null {
  if (!line.startsWith('export')) return null
  const rest = line.slice('export'.length)
  if (rest.startsWith('{') || /^\s/.test(rest)) return rest.trimStart()
  return null
}

function isMainDecl(rest: string): boolean {
  const trimmed = rest.trimStart()
  if (!trimmed.startsWith('main')) return false
  const after = trimmed.slice('main'.length).trimStart()
  return after.startsWith('(') || after.startsWith('=')
}

function isJsEntryLine(line: string): boolean {
  let body = line
  const afterExport = stripExportPrefix(line)
  if (afterExport !== null) {
    const afterDefault = stripKeyword(afterExport, 'default')
    if (afterDefault !== null) {
      if (afterDefault.startsWith(':')) return false
      if (
        afterDefault.startsWith('(') ||
        afterDefault.startsWith('{') ||
        afterDefault.startsWith('[') ||
        stripKeyword(afterDefault, 'function') !== null ||
        afterDefault.startsWith('function(') ||
        stripKeyword(afterDefault, 'async') !== null
      ) {
        return true
      }
      const identMatch = /^[A-Za-z0-9_$]+/.exec(afterDefault)
      if (identMatch) {
        const tail = afterDefault.slice(identMatch[0].length).trimStart()
        return !tail.startsWith(':')
      }
      return false
    }
    if (afterExport.startsWith('{')) {
      const close = afterExport.indexOf('}')
      if (close === -1) return false
      const inside = afterExport.slice(1, close)
      const tail = afterExport.slice(close + 1).trimStart()
      if (tail.startsWith(':')) return false
      return inside.split(',').some((rawPart) => {
        const part = rawPart.trim()
        if (part === 'main') return true
        const alias = parseExportAlias(part)
        return alias !== null && (alias[1] === 'default' || alias[1] === 'main')
      })
    }
    body = afterExport
  }

  const fnRest = stripKeyword(body, 'function')
  if (fnRest !== null && isMainDecl(fnRest)) return true

  const asyncRest = stripKeyword(body, 'async')
  if (asyncRest !== null) {
    const asyncFnRest = stripKeyword(asyncRest, 'function')
    if (asyncFnRest !== null && isMainDecl(asyncFnRest)) return true
  }

  for (const decl of ['const', 'let', 'var']) {
    const declRest = stripKeyword(body, decl)
    if (declRest !== null && isMainDecl(declRest)) return true
  }

  if (body.startsWith('module')) {
    const afterModule = body.slice('module'.length).trimStart()
    if (afterModule.startsWith('.')) {
      const afterDot = afterModule.slice(1).trimStart()
      if (afterDot.startsWith('exports')) {
        const afterExports = afterDot.slice('exports'.length).trimStart()
        if (afterExports.startsWith('=') && !afterExports.startsWith('==')) return true
        if (afterExports.startsWith('.')) {
          const prop = afterExports.slice(1).trimStart()
          const afterProp = prop.startsWith('main')
            ? prop.slice('main'.length).trimStart()
            : prop.startsWith('default')
              ? prop.slice('default'.length).trimStart()
              : null
          if (afterProp !== null && afterProp.startsWith('=') && !afterProp.startsWith('==')) {
            return true
          }
        }
      }
    }
  }

  if (body.startsWith('exports')) {
    const afterExports = body.slice('exports'.length).trimStart()
    if (afterExports.startsWith('.')) {
      const prop = afterExports.slice(1).trimStart()
      const afterProp = prop.startsWith('main')
        ? prop.slice('main'.length).trimStart()
        : prop.startsWith('default')
          ? prop.slice('default'.length).trimStart()
          : null
      if (afterProp !== null && afterProp.startsWith('=') && !afterProp.startsWith('==')) {
        return true
      }
    }
  }

  return false
}

export function overrideLanguage(text: string): OverrideLanguage {
  const source = text.startsWith('\uFEFF') ? text.slice(1) : text
  let yamlBlockIndent: number | null = null
  const commentState = { inBlockComment: false }

  for (const rawLine of source.split(/\r?\n/)) {
    const line = rawLine.replace(/[ \t]+$/, '')
    const indent = leadingIndent(line)
    const trimmed = line.slice(indent)

    if (yamlBlockIndent !== null) {
      if (!trimmed || indent > yamlBlockIndent) continue
      yamlBlockIndent = null
    }

    if (!commentState.inBlockComment && opensYamlBlockScalar(trimmed)) {
      yamlBlockIndent = indent
      continue
    }

    const cleaned = stripJsCommentsOnLine(trimmed, commentState).trim()
    if (!cleaned) continue
    if (isJsEntryLine(cleaned)) return 'javascript'
  }
  return 'yaml'
}

export function scriptTemplate(): string {
  return `// ${tr('返回修改后的 config；profileName 是当前配置名称')}
function main(config, profileName) {
  // ${tr('在规则最前面插入直连规则')}
  config.rules = config.rules ?? []
  config.rules.unshift('DOMAIN-SUFFIX,example.com,DIRECT')

  return config
}
`
}

export function yamlTemplate(): string {
  return `# ${tr('只写需要改的部分，其余沿用原配置')}
# key: ${tr('值')}        ${tr('深度合并（对象递归合并，其余直接替换）')}
# +rules:        ${tr('插入到原列表前面；rules+: 追加到后面')}
# dns!:          ${tr('整体替换，不与原配置合并')}
# <+.a.com>:     ${tr('键名本身以 + 开头或结尾时用尖括号包裹')}
+rules:
  - DOMAIN-SUFFIX,example.com,DIRECT
`
}

export interface ScriptCompletion {
  label: string
  /** Replacement for the text after `from`. */
  apply: string
  detail?: string
  type: 'property' | 'function' | 'text'
}

const IDENT = /^[A-Za-z_$][\w$]*$/

/** Property path written before the cursor, e.g. `config.dns['fake-ip-filter'].` → ['dns', 'fake-ip-filter']. */
function accessPath(chain: string): string[] | null {
  const path: string[] = []
  const pattern = /\.([A-Za-z_$][\w$]*)|\[\s*(['"])([^'"]+)\2\s*\]/y
  let index = 0
  while (index < chain.length) {
    pattern.lastIndex = index
    const match = pattern.exec(chain)
    if (!match) return null
    path.push(match[1] ?? match[3])
    index = pattern.lastIndex
  }
  return path
}

/**
 * Completions for `config.<key>` chains from the mihomo schema. Keys that are not
 * identifiers (`mixed-port`) switch to bracket access.
 */
export function completeConfigAccess(before: string): { from: number; options: ScriptCompletion[] } | null {
  const match = /\bconfig((?:\.[A-Za-z_$][\w$]*|\[\s*['"][^'"]+['"]\s*\])*)(\.([\w$-]*)|\[\s*(['"])([\w-]*))$/.exec(before)
  if (!match) return null
  const path = accessPath(match[1])
  if (!path) return null
  const node = resolve(path)
  if (!node?.keys) return null
  const bracket = match[4] != null
  const typed = bracket ? match[5] : match[3]
  const dotFrom = before.length - match[2].length
  const options: ScriptCompletion[] = []
  for (const [key, child] of Object.entries(node.keys)) {
    if (typed && !key.toLowerCase().startsWith(typed.toLowerCase())) continue
    const apply = bracket ? `${match[4]}${key}${match[4]}]` : IDENT.test(key) ? `.${key}` : `['${key}']`
    const doc = child.doc ? tr(child.doc) : key
    const detail = locale.value === 'en' && doc === child.doc ? key : doc
    options.push({ label: key, apply, detail, type: 'property' })
  }
  return { from: bracket ? before.length - match[2].length + match[2].indexOf(match[4]) : dotFrom, options }
}

/** Ready-made statements for the common edits. */
export const SCRIPT_SNIPPETS: { label: string; detail: string; snippet: string }[] = [
  { label: 'main', detail: '入口函数', snippet: 'function main(config, profileName) {\n  ${}\n  return config\n}' },
  { label: 'prepend rule', detail: '在最前面插入规则', snippet: "config.rules.unshift('${DOMAIN-SUFFIX},${example.com},${DIRECT}')" },
  { label: 'append rule', detail: '在末尾追加规则（MATCH 之前）', snippet: "config.rules.splice(Math.max(0, config.rules.length - 1), 0, '${DOMAIN-SUFFIX},${example.com},${DIRECT}')" },
  { label: 'add proxy group', detail: '新增代理组', snippet: "config['proxy-groups'].push({\n  name: '${名称}',\n  type: 'select',\n  proxies: config.proxies.map((proxy) => proxy.name),\n})" },
  { label: 'filter proxies', detail: '按名称筛选节点', snippet: "config.proxies = config.proxies.filter((proxy) => !/${过期|剩余}/.test(proxy.name))" },
  { label: 'nameserver-policy', detail: '为域名指定 DNS', snippet: "config.dns = config.dns ?? {}\nconfig.dns['nameserver-policy'] = {\n  ...config.dns['nameserver-policy'],\n  '${+.corp.example}': ['${223.5.5.5}'],\n}" },
  { label: 'console.log', detail: '在预览中输出日志', snippet: 'console.log(${})' },
]
