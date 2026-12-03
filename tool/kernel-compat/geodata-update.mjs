// Observe which databases a kernel fetches and whether those bytes change routing.
import { mkdtemp, readFile, rm, writeFile, utimes, stat, readdir } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import assert from 'node:assert/strict'
import { createServer as tcpServer } from 'node:net'
import { createServer, get, request } from 'node:http'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { setTimeout as sleep } from 'node:timers/promises'
import { allocatePorts } from './ports.mjs'
import { domain, geoipDat, geositeDat } from './geodata-fixture.mjs'

const binary = resolve(process.argv[2])
const mihomo = process.argv.includes('--mihomo')
const sim = process.argv.indexOf('--ios-simulator')
const site = (revision) => geositeDat([{ code: 'CN', domains: [domain(3, revision + '.test')] }])
const ip = geoipDat([{ code: 'CN', cidrs: [{ bytes: [127, 0, 0, 1], prefix: 32 }] }])
let phase = 'old'
let hits = []
let pausedDownload
const data = createServer((req, res) => {
  hits.push(req.url)
  if (phase === 'held' && req.url === '/geosite') {
    res.writeHead(200, { 'Content-Length': 1024 }).write('X')
    pausedDownload(once(res, 'close'))
    return
  }
  const body = phase === 'bad' || (phase === 'partial' && req.url === '/geoip')
    ? Buffer.from('invalid data') : req.url === '/geoip' ? ip : site(phase)
  res.writeHead(200, { 'Content-Length': body.length }).end(body)
})
const origin = createServer((_, res) => res.end('geo origin'))
const echo = tcpServer(socket => socket.pipe(socket))
for (const server of [data, origin, echo]) {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
}

function routed(port, host) {
  return new Promise((done) => {
    const req = get({ host: '127.0.0.1', port, path: 'http://' + host + ':' + origin.address().port + '/marker',
      headers: { Host: host + ':' + origin.address().port }, agent: false, timeout: 1500 }, (res) => {
      let body = ''
      res.on('data', chunk => { body += chunk })
      res.on('end', () => done(body === 'geo origin'))
      res.on('error', () => done(false))
    })
    req.on('timeout', () => req.destroy())
    req.on('error', () => done(false))
  })
}

async function openEcho(port) {
  const req = request({ host: '127.0.0.1', port, method: 'CONNECT', path: 'old.test:' + echo.address().port })
  const connected = once(req, 'connect', { signal: AbortSignal.timeout(3000) })
  req.end()
  const [response, socket] = await connected
  assert.equal(response.statusCode, 200)
  return socket
}

async function echoed(socket) {
  const read = once(socket, 'data', { signal: AbortSignal.timeout(3000) })
  socket.write('existing connection')
  return (await read)[0].toString() === 'existing connection'
}

async function observe(scenario) {
  const home = await mkdtemp(join(tmpdir(), 'billow-geo-'))
  const { mixed, controller } = await allocatePorts({ controller: true })
  const url = 'http://127.0.0.1:' + data.address().port
  const config = join(home, 'profile.yaml')
  const geoFile = join(home, 'GeoSite.dat')
  const yaml = [
    'mixed-port: ' + mixed, 'external-controller: 127.0.0.1:' + controller,
    'geodata-mode: true', 'geo-auto-update: ' + (scenario === 'expired'),
    'geo-update-interval: 1', 'geox-url: {geoip: ' + url + '/geoip, geosite: ' + url + '/geosite, asn: ' + url + '/asn, mmdb: ' + url + '/mmdb}',
    'hosts: {old.test: 127.0.0.1, next.test: 127.0.0.1}',
    "rules: ['GEOSITE,cn,DIRECT', 'DOMAIN-SUFFIX,test,REJECT', 'GEOIP,cn,DIRECT,no-resolve', 'MATCH,REJECT']"
  ].join('\n')
  const lifecycle = scenario === 'lifecycle'
  const profile = lifecycle ? yaml.replace("'GEOSITE,cn,DIRECT'", "'RULE-SET,site,Choice'") + [
    '', 'rule-providers:', '  site: {type: file, behavior: classical, path: ./local.yaml}',
    'proxy-groups:', '  - {name: Choice, type: select, proxies: [REJECT, DIRECT]}'
  ].join('\n') : yaml
  if (lifecycle) await writeFile(join(home, 'local.yaml'), "payload: ['GEOSITE,cn']")
  await writeFile(config, profile)
  hits = []
  phase = scenario === 'expired' ? 'next' : 'old'
  if (scenario !== 'missing') {
    await writeFile(geoFile, scenario === 'corrupt' ? 'damaged' : site('old'))
    await writeFile(join(home, 'GeoIP.dat'), ip)
    if (scenario === 'expired') {
      for (const file of ['GeoSite.dat', 'GeoIP.dat']) await utimes(join(home, file), 1, 1)
    }
  }
  const args = mihomo ? ['-d', home, '-f', config] : [config, '--geosite-dir', home]
  const stdio = process.env.GEO_PROBE_LOG ? ['ignore', 'inherit', 'inherit'] : 'ignore'
  const child = sim < 0 ? spawn(binary, args, { stdio }) :
    spawn('xcrun', ['simctl', 'spawn', '--standalone', process.argv[sim + 1], binary, ...args], { detached: true, stdio })
  const ended = once(child, 'exit')
  const api = (path, method = 'GET', body) => fetch('http://127.0.0.1:' + controller + path, { method, body: body && JSON.stringify(body), headers: { 'Content-Type': 'application/json' }, signal: AbortSignal.timeout(4000) })
  const routes = async () => ({ old: await routed(mixed, 'old.test'), next: await routed(mixed, 'next.test'), ip: await routed(mixed, '127.0.0.1') })
  const result = {}
  try {
    const deadline = Date.now() + 15000
    while (true) {
      if (child.exitCode !== null || child.signalCode) return { ready: false, hits }
      try { if ((await api('/version')).ok && await routed(mixed, '127.0.0.1')) break } catch {}
      if (Date.now() > deadline) throw Error('startup timed out: ' + scenario)
      await sleep(60)
    }
    result.ready = true
    const status = await (await api('/configs')).json()
    result.intervalHours = status['geo-update-interval'] ?? null
    result.sourcesMatch = ['geo-ip', 'geo-site', 'mmdb', 'asn'].every(key =>
      status['geox-url']?.[key] === url + '/' + key.replace('-', ''))
    if (scenario === 'expired') {
      const end = Date.now() + 3000
      while (Date.now() < end && !(await routed(mixed, 'next.test'))) await sleep(50)
    }
    result.routes = await routes()
    result.startupFetches = [...hits].sort()
    if (scenario === 'manual') {
      for (const update of ['next', 'bad', 'old']) {
        phase = update
        hits = []
        const status = (await api('/configs/geo', 'POST')).status
        result[update] = { status, hits: [...hits].sort(), routes: await routes(),
          file: (await readFile(geoFile)).equals(site('next')) ? 'next' : (await readFile(geoFile)).equals(site('old')) ? 'old' : 'invalid' }
      }
    }
    if (lifecycle) {
      assert.equal((await api('/proxies/Choice', 'PUT', { name: 'DIRECT' })).status, 204)
      const { mixed: httpPort } = await allocatePorts()
      assert.equal((await api('/configs', 'PATCH', { port: httpPort })).status, 204)
      const stream = await openEcho(mixed)
      try {
        phase = 'next'
        assert.equal((await api('/configs/geo', 'POST')).status, 204)
        assert.deepEqual(await routes(), { old: false, next: true, ip: true })
        result.preserved = {
          tunnel: await echoed(stream), selection: (await (await api('/proxies/Choice')).json()).now,
          patchedListener: (await (await api('/configs')).json()).port === httpPort
        }
        assert.deepEqual(result.preserved, { tunnel: true, selection: 'DIRECT', patchedListener: true })
        const before = await stat(geoFile, { bigint: true })
        assert.equal((await api('/upgrade/geo', 'POST')).status, 204)
        const after = await stat(geoFile, { bigint: true })
        result.identicalFile = before.ino === after.ino && before.mtimeNs === after.mtimeNs
        assert.equal(result.identicalFile, true)
        phase = 'partial'
        assert.equal((await api('/configs/geo', 'POST')).status, 500)
        assert.deepEqual(await readFile(geoFile), site('next'))
        assert.deepEqual(await routes(), { old: false, next: true, ip: true })
        result.partialUpdateRolledBack = true
      } finally { stream.destroy() }

      const hold = async () => {
        phase = 'held'
        let notify
        const started = new Promise(resolve => { notify = resolve })
        pausedDownload = closed => notify({ closed })
        const status = api('/configs/geo', 'POST').then(r => r.status, () => 0)
        const { closed } = await Promise.race([started, status.then(code => { throw Error('update exited early ' + code) })])
        return { closed, status }
      }
      const pending = await hold()
      result.whileDownloading = {
        controller: (await api('/version')).status,
        duplicate: (await api('/configs/geo', 'POST')).status, existingRoute: await routed(mixed, 'next.test')
      }
      assert.deepEqual(result.whileDownloading, { controller: 200, duplicate: 500, existingRoute: true })
      const noGeo = yaml.replace(/^rules:.*$/m, "rules: ['MATCH,DIRECT']")
      assert.equal((await api('/configs?force=true', 'PUT', { payload: noGeo })).status, 204)
      assert.equal(await pending.status, 500)
      await pending.closed
      assert.deepEqual(await readFile(geoFile), site('next'))
      hits = []
      assert.equal((await api('/configs/geo', 'POST')).status, 204)
      result.noDependenciesFetches = hits.slice()
      assert.deepEqual(hits, [])
      assert.equal((await api('/configs?force=true', 'PUT', { payload: profile })).status, 204)
      const stopping = await hold()
      const start = Date.now()
      if (sim < 0) child.kill('SIGTERM')
      else process.kill(-child.pid, 'SIGTERM')
      await Promise.all([ended, stopping.closed, stopping.status])
      result.stopMs = Date.now() - start
      assert.ok(result.stopMs < 3000)
      const files = await readdir(home)
      result.temporaryFiles = files.filter(file => /\.[0-9a-f-]{36}$/.test(file))
      assert.deepEqual(result.temporaryFiles, [])
    }
    return result
  } finally {
    if (child.exitCode === null && !child.signalCode) {
      if (sim < 0) child.kill()
      else process.kill(-child.pid, 'SIGTERM')
    }
    await ended
    await rm(home, { recursive: true, force: true })
  }
}

try {
  const result = {}
  for (const scenario of ['missing', 'corrupt', 'manual', 'expired']) result[scenario] = await observe(scenario)
  if (process.argv.includes('--lifecycle')) {
    const oldRoutes = { old: true, next: false, ip: true }
    const nextRoutes = { old: false, next: true, ip: true }
    for (const startup of [result.missing, result.corrupt, result.manual]) assert.deepEqual(startup.routes, oldRoutes)
    assert.deepEqual(result.expired.routes, nextRoutes)
    assert.deepEqual(result.expired.startupFetches, ['/geoip', '/geosite'])
    for (const [key, status, routes, file] of [
      ['next', 204, nextRoutes, 'next'], ['bad', 500, nextRoutes, 'next'], ['old', 204, oldRoutes, 'old']
    ]) {
      assert.deepEqual(result.manual[key], { status, hits: ['/geoip', '/geosite'], routes, file })
    }
    result.lifecycle = await observe('lifecycle')
  }
  console.log(JSON.stringify(result, null, 2))
} finally {
  data.close()
  origin.close()
  echo.close()
}
