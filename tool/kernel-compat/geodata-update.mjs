// Observe which databases a kernel fetches and whether those bytes change routing.
import { mkdtemp, readFile, rm, writeFile, utimes } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { createServer, get } from 'node:http'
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
const data = createServer((req, res) => {
  hits.push(req.url)
  const body = phase === 'bad' ? Buffer.from('invalid data') : req.url === '/geoip' ? ip : site(phase)
  res.writeHead(200, { 'Content-Length': body.length }).end(body)
})
const origin = createServer((_, res) => res.end('geo origin'))
for (const server of [data, origin]) {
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
  await writeFile(config, yaml)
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
  const api = (path, method = 'GET') => fetch('http://127.0.0.1:' + controller + path, { method, signal: AbortSignal.timeout(3000) })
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
  console.log(JSON.stringify(result, null, 2))
} finally {
  data.close()
  origin.close()
}
