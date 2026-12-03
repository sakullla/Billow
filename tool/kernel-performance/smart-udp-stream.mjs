// Keep one SOCKS association open to measure actual inter-arrival times of numbered datagrams.
import { createHash } from 'node:crypto'
import dgram from 'node:dgram'
import { once } from 'node:events'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import net from 'node:net'
import { cpus, release, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { parseArgs } from 'node:util'
import { allocatePorts } from '../kernel-compat/ports.mjs'
import { writeAtomic } from '../kernel-compat/manifest.mjs'
import { startKernel } from './benchmark.mjs'
import { desktopBuildTarget, loadCandidateBuilds, snapshotCandidate } from './candidate-build.mjs'
import { statistics } from './evidence.mjs'
import { host } from './loopback.mjs'
import { config } from './smart-baseline.mjs'
import { bindUdp, dnsAnswer, dnsQuery, healthSite, readBytes, startSmartFixture } from './smart-fixture.mjs'

const target = Buffer.from([0, 0, 0, 1, 192, 0, 2, 1, 0, 53])
const workload = { rounds: 3, packets: 60, intervalMs: 20, dropAFrom: 24, dropAUntil: 36, lateWindowMs: 200 }
const roundMs = (x) => Math.round(x * 100) / 100
const digest = (x) => createHash('sha256').update(x).digest('hex')

// In this workload a SOCKS CONNECT names only the fixture's health origin.
// Count all bytes on that TCP socket, including the SOCKS and HTTP exchanges.
async function meter(port) {
  const connections = []
  const sockets = new Set()
  const server = net.createServer((client) => {
    const peer = net.connect(port, host)
    const fact = { mode: null, upBytes: 0, downBytes: 0 }
    connections.push(fact)
    for (const socket of [client, peer]) {
      sockets.add(socket)
      socket.setNoDelay(true)
      socket.on('error', () => socket.destroy())
      socket.once('close', () => {
        sockets.delete(socket)
        client.destroy()
        peer.destroy()
      })
    }
    let prefix = Buffer.alloc(0)
    client.on('data', (chunk) => {
      fact.upBytes += chunk.length
      if (fact.mode) return
      prefix = Buffer.concat([prefix, chunk])
      if (prefix.length < 2) return
      const request = 2 + prefix[1]
      if (prefix.length < request + 4) return
      if (prefix[request + 1] === 3) fact.mode = 'association'
      else if (prefix[request + 1] === 1 && prefix[request + 3] === 3 && prefix.length >= request + 5 + prefix[request + 4]) {
        fact.mode = prefix.subarray(request + 5, request + 5 + prefix[request + 4]).toString()
      }
    })
    peer.on('data', (chunk) => { fact.downBytes += chunk.length })
    client.pipe(peer).pipe(client)
  })
  server.listen(0, host)
  await once(server, 'listening')
  return { port: server.address().port, connections, close: async () => {
    for (const socket of sockets) socket.destroy()
    await new Promise((done) => server.close(done))
  } }
}

async function stream(port, round) {
  const control = net.connect(port, host)
  const udp = dgram.createSocket('udp4')
  const packets = []
  const replies = []
  const expected = new Map()
  const timer = setTimeout(() => control.destroy(new Error('SOCKS association timeout')), 2000)
  control.on('error', () => {})
  try {
    await bindUdp(udp)
    control.write(Buffer.from([5, 1, 0]))
    if (!(await readBytes(control, 2)).equals(Buffer.from([5, 0]))) throw new Error('SOCKS authentication failure')
    control.write(Buffer.from([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]))
    const relay = await readBytes(control, 10)
    if (relay[1] !== 0 || relay[3] !== 1) throw new Error('SOCKS UDP association failure')
    clearTimeout(timer)
    const zero = performance.now()
    udp.on('message', (bytes) => {
      const match = expected.get(bytes.toString('hex'))
      replies.push({ ...(match ?? { id: null, exit: null }), atMs: roundMs(performance.now() - zero), bytes: bytes.length })
    })
    for (let i = 0; i < workload.packets; i++) {
      const id = [round, i].join('-')
      const phase = i >= workload.dropAFrom && i < workload.dropAUntil ? 'udp-drop-A' : 'udp-echo'
      const query = dnsQuery(id, phase)
      for (const exit of ['A', 'B']) {
        const bytes = Buffer.concat([target, dnsAnswer(query, exit)])
        expected.set(bytes.toString('hex'), { id, exit })
      }
      await delay(Math.max(0, zero + i * workload.intervalMs - performance.now()))
      const bytes = Buffer.concat([target, query])
      packets.push({ id, phase, atMs: roundMs(performance.now() - zero), bytes: bytes.length })
      await new Promise((done, reject) => udp.send(bytes, relay.readUInt16BE(8), host, (err) => err ? reject(err) : done()))
    }
    await delay(workload.lateWindowMs)
    return { packets, replies }
  } finally {
    clearTimeout(timer)
    control.destroy()
    udp.close()
  }
}

async function trial(binary, policy, round) {
  const directory = await mkdtemp(join(tmpdir(), 'billow-udp-stream-'))
  const fixture = await startSmartFixture()
  const meters = []
  let kernel
  try {
    const peers = {}
    for (const exit of ['A', 'B']) {
      const item = await meter(fixture.peers[exit])
      meters.push(item)
      peers[exit] = item.port
    }
    const ports = await allocatePorts({ mixed: true, controller: true })
    const path = join(directory, 'config.yaml')
    await writeFile(path, config(policy, ports, peers))
    kernel = await startKernel({ path: binary, engine: 'rust' }, ports.mixed, path, directory)
    for (let i = 0; i < 200; i++) {
      if (kernel.failure()) throw new Error(JSON.stringify(kernel.failure()))
      try {
        const response = await fetch('http://' + host + ':' + ports.controller + '/version', { signal: AbortSignal.timeout(150) })
        if (response.ok) break
      } catch {}
      if (i === 199) throw new Error('controller readiness timeout')
      await delay(25)
    }
    const { packets, replies } = await stream(ports.mixed, round)
    await kernel.stop()
    kernel = null
    const connections = meters.flatMap((m) => m.connections)
    if (connections.some((c) => ![healthSite, 'association'].includes(c.mode))) throw new Error('unclassified TCP bytes')
    const probes = connections.filter((c) => c.mode === healthSite)
    const receipts = fixture.receipts.filter((r) => r.protocol === 'udp')
    const arrived = new Map(replies.map((r) => [r.id, r]))
    const acknowledgements = packets.filter((p) => arrived.has(p.id))
    const gaps = replies.slice(1).map((r, i) => r.atMs - replies[i].atMs)
    const rtt = acknowledgements.map((p) => arrived.get(p.id).atMs - p.atMs)
    const checks = []
    if (receipts.length !== packets.length || receipts.some((r, i) => r.id !== packets[i].id)) checks.push('origin numbering')
    if (new Set(receipts.map((r) => r.exit)).size !== 1) checks.push('flow route changed')
    const wanted = receipts.filter((r) => !(r.phase === 'udp-drop-A' && r.exit === 'A'))
    if (new Set(replies.map((r) => r.id)).size !== replies.length || wanted.length !== replies.length ||
        wanted.some((r) => arrived.get(r.id)?.exit !== r.exit)) checks.push('reply loss, duplication or unexpected source')
    return { round, policy, packets, receipts, replies, probes, checks, metrics: { gapsMs: statistics(gaps), rttMs: statistics(rtt),
      probeBytes: probes.reduce((n, p) => n + p.upBytes + p.downBytes, 0) } }
  } finally {
    try { if (kernel) await kernel.stop() } finally {
      await Promise.all(meters.map((m) => m.close()))
      await fixture.close()
      await rm(directory, { recursive: true, force: true })
    }
  }
}

const { values } = parseArgs({ options: { catalog: { type: 'string' }, baseline: { type: 'string' }, out: { type: 'string' } } })
if (!values.catalog || !values.out) throw new Error('--catalog <file> --out <file> [--baseline <frozen.json>]')
const catalog = JSON.parse(await readFile(values.catalog, 'utf8'))
const { platform, executable } = desktopBuildTarget()
const build = (await loadCandidateBuilds(resolve(values.catalog), { ...catalog, platforms: [platform] }))[platform]
const snapshot = await snapshotCandidate(build.artifact, build, executable)
try {
  const environment = { os: process.platform, arch: process.arch, release: release(), cpu: cpus()[0].model, node: process.version }
  const baseBytes = values.baseline && await readFile(values.baseline)
  const baseline = baseBytes && JSON.parse(baseBytes)
  if (baseline && (baseline.format !== 'billow-udp-stream-v1' || baseline.baselineSha256 || !baseline.runs?.length ||
      baseline.runs.some((r) => r.checks.length) || JSON.stringify(baseline.environment) !== JSON.stringify(environment) ||
      JSON.stringify(baseline.workload) !== JSON.stringify(workload))) throw new Error('incompatible UDP stream control')
  const runs = []
  for (let round = 0; round < workload.rounds; round++) {
    const policies = baseline ? ['smart'] : (round % 2 ? ['url-test', 'fixed'] : ['fixed', 'url-test'])
    for (const policy of policies) runs.push(await trial(snapshot.path, policy, round))
  }
  const budget = baseline?.probeBytesLimit ?? Math.max(...runs.map((r) => r.metrics.probeBytes))
  if (baseline) for (const r of runs) if (r.metrics.probeBytes > budget) r.checks.push('probe byte budget')
  const data = { format: 'billow-udp-stream-v1', environment, workload, build: { commit: catalog.commit, target: build.target, sha256: build.sha256 },
    capturedAt: new Date().toISOString(), probeBytesLimit: budget, ...(baseline && { baselineSha256: digest(baseBytes) }), runs }
  await writeAtomic(resolve(values.out), JSON.stringify(data) + '\n')
  if (runs.some((r) => r.checks.length)) process.exitCode = 1
} finally {
  await snapshot.close()
}
