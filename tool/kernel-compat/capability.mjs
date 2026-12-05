#!/usr/bin/env node
// Builds a reviewable capability index from the locked Mihomo source tree. Everything is
// extracted statically from the pinned files, with a source location for each entry; entries
// whose shape cannot be mapped statically (free-form maps, platform-only code) are kept in an
// unmapped list rather than dropped. The Rust engine records what it implements in
// evidence/rust-mapping.json; that file is merged here so every entry carries an explicit
// status and an unimplemented entry can never be reported as compatible.
import { readFileSync } from 'node:fs'
import { readdir, readFile, writeFile } from 'node:fs/promises'
import { join, relative } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { defaultCacheDir, ensureDir } from './manifest.mjs'
import { probeSource } from './source.mjs'

const read = (tree, path) => readFile(join(tree, path), 'utf8')

// The Rust side's own statement of coverage, kept as a reviewable checked-in file. It is
// merged into the generated index instead of being written by this script: a claim needs a
// test reference, and the pinned source cannot know what the Rust kernel runs.
export function loadRustMapping() {
  const path = fileURLToPath(new URL('./evidence/rust-mapping.json', import.meta.url))
  return JSON.parse(readFileSync(path, 'utf8'))
}

const unimplemented = (reason) => ({ status: 'unimplemented', reason })

// Attach `rustMapping` to one upstream entry, keeping the Rust file's explicit statement.
function mapEntry(kind, key, mapping) {
  const entry = mapping[kind]?.[key]
  if (entry) return { status: entry.status, ...entry }
  return unimplemented('not recorded by the Rust kernel; treat as unimplemented (T4/T5 scope)')
}

function lineOf(text, index) {
  return text.slice(0, index).split('\n').length
}

function goStructBody(source, structName) {
  const start = source.search(new RegExp(`type ${structName} struct \\{`))
  if (start < 0) return null
  const open = source.indexOf('{', start)
  let depth = 0
  let end = open
  for (let index = open; index < source.length; index += 1) {
    if (source[index] === '{') depth += 1
    else if (source[index] === '}') {
      depth -= 1
      if (depth === 0) {
        end = index
        break
      }
    }
  }
  return { body: source.slice(open + 1, end), offset: open + 1 }
}

// Reads a Go struct block by name and returns its fields with tags.
export function goStructFields(source, structName) {
  const block = goStructBody(source, structName)
  if (!block) return []
  const fields = []
  const { body } = block
  let offset = block.offset
  for (const line of body.split('\n')) {
    const parsed = /^\s*([A-Z]\w*)\s+([^\s`]+)(?:\s+`([^`]*)`)?/.exec(line)
    if (parsed) {
      const tags = {}
      for (const tag of (parsed[3] ?? '').split(/\s+/)) {
        const match = /^(\w+):"([^"]*)"/.exec(tag)
        if (match) tags[match[1]] = match[2].split(',')[0]
      }
      fields.push({ name: parsed[1], goType: parsed[2], yaml: tags.yaml ?? null, json: tags.json ?? null, line: lineOf(source, offset) })
    }
    offset += line.length + 1
  }
  return fields
}

// Case labels of a Go switch, with the constructor called in the same case.
export function goSwitchCases(source, switchPattern) {
  const start = source.search(switchPattern)
  if (start < 0) return []
  const cases = []
  const pattern = /case ((?:"[^"]+"(?:,\s*)?)+):\n([\s\S]*?)(?=\n\tcase |\n\tdefault:|\n\t\}\n)/g
  const chunk = source.slice(start)
  for (const match of chunk.matchAll(pattern)) {
    const labels = [...match[1].matchAll(/"([^"]+)"/g)].map((label) => label[1])
    const constructor = /(?:outbound|outboundgroup|IN|inbound|RC)\.[A-Z]\w+\(/.exec(match[2])?.[0]?.replace('(', '') ?? null
    const optionType = /&(?:outbound|IN)\.(\w+)\{/.exec(match[2])?.[1] ?? /\bopt := (\w+Option)\{/.exec(match[2])?.[1] ?? null
    for (const label of labels) {
      cases.push({ value: label, constructor, optionType, line: lineOf(source, start + match.index) })
    }
  }
  return cases
}

// Capture explicit values from the gofmt-formatted pinned default constructor. Values are
// Go expressions, not evaluated assumptions about what each shipped binary does.
function configDefaults(source) {
  const defaults = new Map()
  const start = source.indexOf('return &RawConfig{', source.indexOf('func DefaultRawConfig('))
  if (start === -1) return defaults
  const sections = []
  const lines = source.slice(start).split('\n')
  const firstLine = lineOf(source, start)
  for (let index = 1; index < lines.length; index += 1) {
    const line = lines[index]
    if (/^\t\}/.test(line)) break
    const field = /^(\t{2,})(\w+):\s+(.+)$/.exec(line)
    if (!field) continue
    const [, indent, name, body] = field
    const level = indent.length - 2
    while (sections.length > level) sections.pop()
    if (sections.length !== level) continue
    if (/^Raw\w+\{$/.test(body)) {
      sections.push(name)
      continue
    }
    const sourceRef = `config/config.go:${firstLine + index}`
    const withoutComment = (value) => value.replace(/("(?:[^"\\]|\\.)*")|\/\/.*$/g, '$1').trim()
    let value = withoutComment(body).replace(/,$/, '')
    if (value.endsWith('{')) {
      while (index + 1 < lines.length && lines[index + 1].startsWith(`${indent}\t`)) {
        value += ` ${withoutComment(lines[++index])}`
      }
      if (lines[index + 1] !== `${indent}},`) continue
      index += 1
      value += ' }'
    }
    defaults.set([...sections, name].join('.'), { expression: value, source: sourceRef })
  }
  return defaults
}

async function taggedOptionTypes(tree, files) {
  const structs = new Map()
  for (const file of files) {
    const source = await readFile(file, 'utf8')
    const ref = relative(tree, file).replaceAll('\\', '/')
    for (const match of source.matchAll(/^type (\w+) struct \{/gm)) {
      const block = goStructBody(source, match[1])
      if (!block) continue
      const fields = []
      let offset = block.offset
      for (const line of block.body.split('\n')) {
        const tagged = /^\s*\w+\s+(\S+)\s+`[^`]*?\b(proxy|inbound|group|provider):"([^",]*)(?:,[^"]*)?"/.exec(line)
        const embedded = /^\s*(\w+(?:\.\w+)?)\s*(?:\/\/.*)?$/.exec(line)
        if (tagged?.[3] && tagged[3] !== '-') {
          fields.push({ name: tagged[3], goType: tagged[1], source: `${ref}:${lineOf(source, offset)}` })
        } else if (embedded) {
          fields.push({ embedded: embedded[1].split('.').at(-1) })
        }
        offset += line.length + 1
      }
      if (fields.length) structs.set(match[1], fields)
    }
  }
  return structs
}

function resolveOptions(structs, type, prefix = '', ancestors = new Set()) {
  const name = type?.replace(/^\[\]|^\*/, '').split('.').at(-1)
  const fields = structs.get(name)
  if (!fields || ancestors.has(name)) return []
  const seen = new Set([...ancestors, name])
  const options = new Map()
  for (const field of fields) {
    if (field.embedded) {
      for (const option of resolveOptions(structs, field.embedded, prefix, seen)) options.set(option.name, option)
    } else {
      const key = `${prefix}${field.name}`
      options.set(key, { name: key, source: field.source })
      for (const option of resolveOptions(structs, field.goType, `${key}.`, seen)) options.set(option.name, option)
    }
  }
  return [...options.values()]
}

async function controllerRoutes(tree, files) {
  const handlers = new Map()
  for (const file of files) {
    const source = await readFile(file, 'utf8')
    const ref = relative(tree, file).replaceAll('\\', '/')
    let statements = null
    const scopes = []
    for (const [index, line] of source.split('\n').entries()) {
      const handler = /^func (\w+)\(/.exec(line)?.[1]
      if (handler && (handler === 'router' || handler.endsWith('Router'))) {
        statements = []
        scopes.length = 0
        handlers.set(handler, statements)
      } else if (line === '}') {
        statements = null
      }
      if (!statements) continue
      const match = /^(\t+)r\.(Get|Post|Put|Delete|Patch|Route|Mount)\("([^"]*)",\s*(.*)/.exec(line)
      if (!match) continue
      const [, indent, method, path, target] = match
      while (scopes.length && scopes.at(-1).depth >= indent.length) scopes.pop()
      if (method === 'Route' || (method === 'Mount' && target.startsWith('func('))) {
        scopes.push({ depth: indent.length, path })
        continue
      }
      statements.push({ method, path: [...scopes.map((scope) => scope.path), path].join('').replace(/\/$/, ''),
        target: /^(\w+)\(\)/.exec(target)?.[1], source: `${ref}:${index + 1}` })
    }
  }

  const routes = new Map()
  function visit(handler, prefix, ancestors) {
    if (ancestors.includes(handler)) return
    for (const route of handlers.get(handler) ?? []) {
      const path = `${prefix}${route.path}`
      if (route.method === 'Mount') visit(route.target, path, [...ancestors, handler])
      else {
        const method = route.method.toUpperCase()
        routes.set(`${method} ${path || '/'}`, { method, path: path || '/', source: route.source })
      }
    }
  }
  visit('router', '', [])
  return [...routes.values()]
}

function rawConfigFields(source, defaults, struct, ancestry) {
  return goStructFields(source, struct).map((field) => {
    const path = [...ancestry, field.name]
    return { ...field, referenceDefault: defaults.get(path.join('.')),
      nested: /^Raw\w+$/.test(field.goType) ? rawConfigFields(source, defaults, field.goType, path) : undefined }
  })
}

function groupOptions(types, parser, type, loadBalance) {
  const defaults = [
    ['lazy', parser, 'parser.go', /^\s*Lazy:\s*(true|false),/m],
    ['empty-fallback', parser, 'parser.go', /^\s*groupOption\.EmptyFallback = ("[^"]+")/m],
    ['strategy', loadBalance, 'loadbalance.go', /^\s*case "", ("[^"]+"):/m],
  ]
  const options = [...resolveOptions(types, 'GroupCommonOption'), ...resolveOptions(types, type)]
  return options.map((option) => {
    const entry = defaults.find(([key]) => key === option.name)
    if (!entry) return option
    const [, source, path, pattern] = entry
    const match = pattern.exec(source)
    if (!match) throw new Error(`Review the default for ${option.name} in adapter/outboundgroup/${path}`)
    // Whitespace at the start of a source match can contain a preceding newline.
    const index = match.index + match[0].search(/\S/)
    return { ...option, referenceDefault: { expression: match[1], source: `adapter/outboundgroup/${path}:${lineOf(source, index)}` } }
  })
}

async function routingMarkSemantics(tree) {
  const refs = [
    ['dialLinux', 'component/dialer/mark_linux.go', 'return sockopt.RawConnMark(c, mark)'],
    ['dialOther', 'component/dialer/mark_nonlinux.go', 'func bindMarkToDialer'],
    ['dialLoopback', 'component/dialer/mark_linux.go', '!addrPort.Addr().IsGlobalUnicast()'],
    ['dialSocketHook', 'component/dialer/dialer.go', 'ignore interfaceName, routingMark and tfo'],
    ['listen', 'adapter/inbound/listen.go', 'err := sockopt.RawConnMark(c, l.routeMark)'],
    ['socketLinux', 'common/sockopt/mark_linux.go', 'syscall.SO_MARK'],
    ['socketOther', 'common/sockopt/mark_other.go', 'func markControl(fd uintptr, mark int) error { return nil }'],
  ]
  const result = {}
  for (const [key, path, marker] of refs) {
    const source = await read(tree, path)
    const index = source.indexOf(marker)
    if (index < 0) throw new Error(`Review routing-mark platform behavior: ${path} changed`)
    result[key] = `${path}:${lineOf(source, index)}`
  }
  const noProxySocket = {
    reject: ['NewRejectWithOption', 'return NewConn(nopConn{}, r), nil', 'return NewPacketConn(&nopPacketConn{}, r), nil'],
    dns: ['NewDnsWithOption', 'resolver.RelayDnsConn(context.Background(), right, 0)', 'resolver.RelayDnsPacket(ctx, buf[:len(p)], buf)'],
    rematch: ['NewRematch', 'return NewConn(nopConn{}, l), nil', 'return NewPacketConn(&nopPacketConn{}, l), nil'],
  }
  result.noProxySocketMark = {}
  for (const [type, [constructorName, ...relayCalls]] of Object.entries(noProxySocket)) {
    const path = `adapter/outbound/${type}.go`
    const source = await read(tree, path)
    const constructor = new RegExp(`^func ${constructorName}\\([^\n]+\n([\\s\\S]*?)^\\}`, 'm').exec(source)
    const relayLocations = relayCalls.map((call) => source.indexOf(call))
    if (!constructor || relayLocations.some((index) => index < 0)) throw new Error(`Review routing-mark behavior for ${type}: ${path} changed`)
    result.noProxySocketMark[type] = {
      storedInBase: /\bRoutingMark:\s*option\.RoutingMark\b/.test(constructor[1]),
      sources: [constructor.index, ...relayLocations].map((index) => `${path}:${lineOf(source, index)}`),
    }
  }
  return result
}

async function walk(root, filter = () => true) {
  const files = []
  async function visit(directory) {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      const path = join(directory, entry.name)
      if (entry.isDirectory()) await visit(path)
      else if (filter(path)) files.push(path)
    }
  }
  await visit(root)
  return files.sort()
}

// Platform evidence: build constraint lines and file-name suffixes that the pinned tree uses
// to compile a feature only on some targets. Both are recorded because a tag alone does not
// say which platform a file belongs to, and a file suffix does not say why it exists.
export function platformEvidence(files, root) {
  const tags = new Map()
  const suffixes = new Map()
  for (const file of files) {
    const name = relative(root, file).replaceAll('\\', '/')
    const match = /_(windows|darwin|linux|android|ios|freebsd|openbsd|netbsd|unix|other|posix|mips|arm64|amd64|386)\.go$/.exec(name)
    if (match) {
      const list = suffixes.get(match[1]) ?? []
      list.push(name)
      suffixes.set(match[1], list)
    }
  }
  return { byFileSuffix: Object.fromEntries([...suffixes].sort()), note: 'derived from file names; build tags are listed separately' }
}

export function buildTags(files, root) {
  const found = new Map()
  for (const file of files) {
    const text = readFileSyncSafe(file)
    if (text === null) continue
    const lines = text.split('\n').slice(0, 12)
    for (const line of lines) {
      const match = /^\/\/go:build (.+)$/.exec(line)
      if (match) {
        const value = match[1].trim()
        const list = found.get(value) ?? []
        list.push(relative(root, file).replaceAll('\\', '/'))
        found.set(value, list)
      }
    }
  }
  return [...found].map(([expression, locations]) => ({ expression, locations })).sort((left, right) => left.expression.localeCompare(right.expression))
}

function readFileSyncSafe(path) {
  try {
    return readFileSync(path, 'utf8')
  } catch {
    return null
  }
}

export async function generateCapabilities(tree, { version, commit, archiveSha256, treeSha256, androidTags = [] } = {}) {
  const config = await read(tree, 'config/config.go')
  const parser = await read(tree, 'adapter/parser.go')
  const listeners = await read(tree, 'listener/parse.go')
  const groups = await read(tree, 'adapter/outboundgroup/parser.go')
  const loadBalance = await read(tree, 'adapter/outboundgroup/loadbalance.go')
  const rules = await read(tree, 'rules/parser.go')
  const goMod = await read(tree, 'go.mod')
  const files = await walk(tree, (path) => path.endsWith('.go'))
  const defaults = configDefaults(config)
  const outboundTypes = await taggedOptionTypes(tree, files.filter((file) => relative(tree, file).replaceAll('\\', '/').startsWith('adapter/outbound/')))
  const listenerTypes = await taggedOptionTypes(tree, files.filter((file) => relative(tree, file).replaceAll('\\', '/').startsWith('listener/inbound/')))
  const providerTypes = await taggedOptionTypes(tree, [
    join(tree, 'adapter/provider/parser.go'), join(tree, 'rules/provider/parse.go'),
  ])
  const groupTypesByName = await taggedOptionTypes(tree, files.filter((file) => relative(tree, file).replaceAll('\\', '/').startsWith('adapter/outboundgroup/') && !file.endsWith('_test.go')))
  const rawConfig = goStructFields(config, 'RawConfig')
  const routes = await controllerRoutes(tree, files.filter((file) => relative(tree, file).replaceAll('\\', '/').startsWith('hub/route/')))
  const freeFormTypes = new Set(['map[string]map[string]any', '[]map[string]any', 'map[string]any', '[]LC.Tunnel'])
  const unmapped = []
  for (const field of rawConfig) {
    if (freeFormTypes.has(field.goType)) {
      unmapped.push({ kind: 'config-field', name: field.yaml ?? field.name, goType: field.goType, source: `config/config.go:${field.line}`, reason: 'free-form shape; keys are defined by another parser and are indexed there' })
    }
  }
  const protocols = goSwitchCases(parser, /switch proxyType \{/)
  const inboundTypes = goSwitchCases(listeners, /switch proxyType \{/)
  const groupTypes = goSwitchCases(groups, /switch groupOption\.Type \{/)
  const ruleTypes = [...rules.matchAll(/case ((?:"[^"]+"(?:,\s*)??)+):/g)].flatMap((match) =>
    [...match[1].matchAll(/"([^"]+)"/g)].map((label) => ({ value: label[1], line: lineOf(rules, match.index) })))
  const tags = buildTags(files, tree)
  const rustMapping = loadRustMapping()
  const allEntries = [
    ...rawConfig.map((field) => ({ rustMapping: mapEntry('configFields', field.yaml ?? field.name, rustMapping) })),
    ...protocols.map((entry) => ({ rustMapping: mapEntry('proxies', entry.value, rustMapping) })),
    ...inboundTypes.map((entry) => ({ rustMapping: mapEntry('listeners', entry.value, rustMapping) })),
    ...groupTypes.map((entry) => ({ rustMapping: mapEntry('groups', entry.value, rustMapping) })),
    ...ruleTypes.map((entry) => ({ rustMapping: mapEntry('rules', entry.value, rustMapping) })),
  ]
  return {
    format: 'kernel-capability-index',
    version: 1,
    generatedFrom: 'locked Mihomo source tree (static extraction)',
    engine: 'mihomo',
    upstream: {
      repository: 'MetaCubeX/mihomo',
      version,
      commit: commit ?? null,
      archiveSha256: archiveSha256 ?? null,
      treeSha256: treeSha256 ?? null,
      goDirective: /^go (\S+)/m.exec(goMod)?.[1] ?? null,
      androidBuildTags: androidTags,
      notes: [
        'the desktop manifest pins only release binaries; the source identity here comes from the Android manifest and the observed archive checksum',
        'static extraction reads declarations; it cannot prove runtime behaviour of a field, which is what the differential fixtures are for',
      ],
    },
    configFields: rawConfig.map((field) => ({
      name: field.yaml ?? field.name,
      goName: field.name,
      goType: field.goType,
      source: `config/config.go:${field.line}`,
      referenceDefault: defaults.get(field.name),
      referenceOptions: field.yaml === 'proxy-providers' ? resolveOptions(providerTypes, 'proxyProviderSchema')
        : field.yaml === 'rule-providers' ? resolveOptions(providerTypes, 'ruleProviderSchema') : undefined,
      nested: /^Raw\w+$/.test(field.goType) ? { struct: field.goType,
        fields: rawConfigFields(config, defaults, field.goType, [field.name]) } : null,
      rustMapping: mapEntry('configFields', field.yaml ?? field.name, rustMapping),
    })),
    proxies: protocols.map((entry) => ({ type: entry.value, constructor: entry.constructor, source: `adapter/parser.go:${entry.line}`,
      referenceOptions: [...resolveOptions(outboundTypes, entry.optionType), ...resolveOptions(outboundTypes, 'SingMuxOption', 'smux.')],
      rustMapping: mapEntry('proxies', entry.value, rustMapping) })),
    listeners: inboundTypes.map((entry) => ({ type: entry.value, constructor: entry.constructor, source: `listener/parse.go:${entry.line}`,
      referenceOptions: resolveOptions(listenerTypes, entry.optionType), rustMapping: mapEntry('listeners', entry.value, rustMapping) })),
    groups: groupTypes.map((entry) => ({ type: entry.value, constructor: entry.constructor, source: `adapter/outboundgroup/parser.go:${entry.line}`,
      referenceOptions: entry.value === 'relay' ? [] : groupOptions(groupTypesByName, groups, entry.optionType, loadBalance), rustMapping: mapEntry('groups', entry.value, rustMapping) })),
    rules: ruleTypes.map((entry) => ({ type: entry.value, source: `rules/parser.go:${entry.line}`, rustMapping: mapEntry('rules', entry.value, rustMapping) })),
    controllerRoutes: routes,
    platforms: {
      desktopTargets: [],
      androidBuildTags: androidTags,
      buildTags: tags,
      byFileSuffix: platformEvidence(files, tree).byFileSuffix,
      routingMark: await routingMarkSemantics(tree),
    },
    unmapped: [
      ...unmapped,
      ...protocols.filter((entry) => !entry.constructor).map((entry) => ({ kind: 'protocol', name: entry.value, source: `adapter/parser.go:${entry.line}`, reason: 'no constructor recognised; needs manual review' })),
      ...(rustMapping.unmappedNotes ?? []).map((reason) => ({ kind: 'rust-scope', name: '*', reason })),
    ],
    rust: {
      engine: rustMapping.kernel,
      mapping: 'evidence/rust-mapping.json',
      platform: rustMapping.platform,
      note: 'rustMapping on each entry comes from that file; partial entries name the options they reject, unimplemented entries are rejected at load time and are never compatible.',
    },
    coverage: {
      mapped: allEntries.filter((entry) => entry.rustMapping?.status === 'implemented').length,
      partial: allEntries.filter((entry) => entry.rustMapping?.status === 'partial').length,
      unimplemented: allEntries.filter((entry) => entry.rustMapping?.status === 'unimplemented').length,
      total: allEntries.length,
      note: 'mapped counts only entries the Rust kernel implements and tests observe; partial and unimplemented entries are not compatibility claims.',
    },
  }
}

export async function generateFromCache({ cacheDir = defaultCacheDir } = {}) {
  const locked = await probeSource({ cacheDir })
  const { readManifests } = await import('./manifest.mjs')
  const { desktop, android } = await readManifests()
  const index = await generateCapabilities(locked.source.tree, {
    version: desktop.version,
    commit: locked.source.commit,
    archiveSha256: locked.source.archiveSha256,
    treeSha256: locked.source.treeSha256,
    androidTags: android.tags,
  })
  index.platforms.desktopTargets = Object.keys(desktop.targets)
  index.upstream.desktopVersion = desktop.version
  index.upstream.androidCommit = android.commit
  return { index, locked }
}

function parseArgs(argv) {
  const options = { cacheDir: defaultCacheDir, out: null }
  for (let index = 0; index < argv.length; index += 1) {
    if (argv[index] === '--cache') options.cacheDir = argv[++index]
    else if (argv[index] === '--out') options.out = argv[++index]
    else throw new Error(`unknown argument ${argv[index]}`)
  }
  return options
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const options = parseArgs(process.argv.slice(2))
  generateFromCache(options).then(async ({ index }) => {
    if (options.out) {
      await ensureDir(options.out.replace(/\/[^/]+$/, ''))
      await writeFile(options.out, JSON.stringify(index, null, 2))
    }
    console.log(JSON.stringify({
      entries: { configFields: index.configFields.length, proxies: index.proxies.length, listeners: index.listeners.length, groups: index.groups.length, rules: index.rules.length },
      unmapped: index.unmapped.length,
      out: options.out,
    }))
  }).catch((error) => {
    console.error(error.message)
    process.exitCode = 1
  })
}
