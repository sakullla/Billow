// Compare the controller setting, console and an independent live log reader.
import assert from 'node:assert/strict'
import { spawn, execFileSync } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import http from 'node:http'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { allocatePorts } from './ports.mjs'

const binary = resolve(process.argv[2])
const mihomo = process.argv.includes('--mihomo')
const sim = process.argv.indexOf('--ios-simulator')
const home = await mkdtemp(join(tmpdir(), 'billow-log-'))
const { mixed, controller } = await allocatePorts({ controller: true })
const yaml = [
  'mixed-port: ' + mixed, 'external-controller: 127.0.0.1:' + controller,
  'log-level: warning', "rules: ['MATCH,DIRECT']"
].join('\n')
const config = join(home, 'profile.yaml')
await writeFile(config, yaml)
const args = mihomo ? ['-d', home, '-f', config] : [config]
const child = sim < 0 ? spawn(binary, args) : spawn('xcrun', ['simctl', 'spawn', '--standalone', process.argv[sim + 1], binary, ...args], { detached: true })
const exited = once(child, 'exit')
let output = ''
for (const stream of [child.stdout, child.stderr]) stream.on('data', data => { output += data })
const api = async (method, payload) => fetch('http://127.0.0.1:' + controller + '/configs', {
  method, body: payload && JSON.stringify(payload), headers: { 'Content-Type': 'application/json', Connection: 'close' },
  signal: AbortSignal.timeout(3000)
})
async function until(predicate, timeout = 2500) {
  const end = Date.now() + timeout
  do {
    if (await predicate()) return true
    await sleep(20)
  } while (Date.now() < end)
  return false
}
async function connectedLog(path) {
  const socket = net.connect(controller, '127.0.0.1')
  await once(socket, 'connect')
  socket.write('GET ' + path + ' HTTP/1.1\r\nHost: localhost\r\n\r\n')
  return socket
}

const result = {}
let reader, debugReader
try {
  if (!await until(async () => {
    try { return (await api('GET')).ok } catch { return false }
  }, 12000)) throw Error('kernel did not start')
  const level = async () => (await (await api('GET')).json())['log-level']
  result.initial = await level()
  // Cold warning and silent should suppress INFO on the console while /logs
  // continues to receive it. Each phase uses its own real origin port.
  reader = await connectedLog('/logs?level=info')
  let received = ''
  reader.on('data', chunk => { received += chunk })
  let debugFrames = ''
  if (!mihomo) {
    debugReader = await connectedLog('/logs?level=debug')
    debugReader.on('data', chunk => { debugFrames += chunk })
  }
  await sleep(120)
  result.phases = []
  for (const setting of [undefined, 'DEBUG', 'silent', 'error', 'INFO']) {
    const status = setting && (await api('PATCH', { 'log-level': setting })).status
    const actual = await level()
    const origin = http.createServer((_, res) => res.end('marker'))
    origin.listen(0, '127.0.0.1')
    await once(origin, 'listening')
    try {
      const target = '127.0.0.1:' + origin.address().port
      const from = output.length
      const readerFrom = received.length
      const debugFrom = debugFrames.length
      const body = await new Promise((done, reject) => {
        const req = http.get({ host: '127.0.0.1', port: mixed, path: 'http://' + target + '/marker',
          headers: { Host: target }, agent: false, signal: AbortSignal.timeout(3000) }, res => {
          let body = ''
          res.on('data', chunk => { body += chunk })
          res.on('end', () => done(body))
        })
        req.on('error', reject)
      })
      const liveInfo = await until(() => received.slice(readerFrom).split('\n').some(line => line.includes(target) && line.includes('"type":"info"')), 800)
      await sleep(80)
      const lines = output.slice(from).split('\n').filter(line => line.includes(target))
      result.phases.push({ setting: setting ?? 'startup', status: status ?? null, actual, routed: body === 'marker',
        consoleInfo: lines.some(line => /\bINFO\b|level=info/i.test(line)), liveInfo,
        ...(mihomo ? {} : { consoleDebug: lines.some(line => /\bDEBUG\b/.test(line)),
          liveDebug: debugFrames.slice(debugFrom).split('\n').some(line => line.includes(target) && line.includes('"type":"debug"')) }) })
    } finally { await new Promise(done => origin.close(done)) }
  }
  result.invalid = (await api('PATCH', { 'log-level': 'trace' })).status
  result.afterInvalid = await level()
  result.nullPatch = (await api('PATCH', { 'log-level': null })).status
  result.failedReload = (await api('PUT', { payload: 'mode: invalid' })).status
  result.afterFailedReload = await level()
  result.reload = (await api('PUT', { payload: yaml.replace('log-level: warning', 'log-level: error') })).status
  result.afterReload = await level()
  reader.destroy()
  debugReader?.destroy()
  if (process.platform === 'darwin' && !mihomo) {
    // An idle GUI log view is opened and closed several times without any new
    // events at its level. Count only sockets for this kernel's controller port.
    const pid = sim < 0 ? child.pid : Number(output.match(/\bpid=(\d+)/)?.[1])
    const listen = execFileSync('/usr/sbin/lsof', ['-nP', '-a', '-p', String(pid), '-iTCP:' + controller, '-sTCP:LISTEN', '-Fn'], { encoding: 'utf8' })
    assert.ok(listen.includes(':' + controller), 'sampled process must own the controller listener')
    const waitSockets = () => {
      try {
        return execFileSync('/usr/sbin/lsof', ['-nP', '-a', '-p', String(pid), '-iTCP:' + controller, '-sTCP:CLOSE_WAIT', '-Fn'], { encoding: 'utf8' })
          .split('\n').filter(line => line.startsWith('n')).length
      } catch (error) { if (error.status === 1) return 0; throw error }
    }
    await sleep(250)
    const before = waitSockets()
    const rounds = []
    for (const level of ['silent', 'debug', 'debug']) {
      for (let i = 0; i < 12; i++) {
        const socket = await connectedLog('/logs?level=' + level)
        await once(socket, 'data', { signal: AbortSignal.timeout(2000) })
        socket.destroy()
      }
      await until(() => waitSockets() <= before, 1200)
      rounds.push({ level, extraCloseWaitSockets: waitSockets() - before })
    }
    result.idleViews = { closed: 36, rounds }
  }
  if (process.argv.includes('--verify')) {
    assert.equal(result.initial, 'warning')
    for (const phase of result.phases) {
      const startup = phase.setting === 'startup'
      const expected = startup ? 'warning' : phase.setting.toLowerCase()
      assert.equal(phase.actual, expected)
      assert.equal(phase.status, startup ? null : 204)
      assert.ok(phase.routed && phase.liveInfo)
      assert.equal(phase.consoleInfo, ['info', 'debug'].includes(expected))
      if (!mihomo) {
        assert.equal(phase.consoleDebug, expected === 'debug')
        assert.equal(phase.liveDebug, true)
      }
    }
    assert.equal(result.invalid, 400)
    assert.equal(result.afterInvalid, 'info')
    assert.equal(result.nullPatch, 204)
    assert.equal(result.failedReload, 400)
    assert.equal(result.afterFailedReload, 'info')
    assert.equal(result.reload, 204)
    assert.equal(result.afterReload, 'error')
    for (const round of result.idleViews?.rounds ?? []) assert.equal(round.extraCloseWaitSockets, 0)
  }
  console.log(JSON.stringify(result, null, 2))
} finally {
  reader?.destroy()
  debugReader?.destroy()
  if (child.exitCode === null && !child.signalCode) {
    if (sim < 0) child.kill()
    else process.kill(-child.pid, 'SIGTERM')
  }
  await exited
  await rm(home, { recursive: true, force: true })
}
