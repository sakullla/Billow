// Two SOCKS5 exits with independent target-side receipts. All sockets stay on loopback.
import dgram from 'node:dgram'
import { once } from 'node:events'
import http from 'node:http'
import net from 'node:net'
import { setTimeout as delay } from 'node:timers/promises'
import { host } from './loopback.mjs'

export const sites = ['login.alpha.test', 'media.beta.test']
export const healthSite = 'health.measure.test'
export const bodyBytes = 1024 * 1024
const block = Buffer.alloc(64 * 1024, 0x55)

async function listen(server) {
  server.listen(0, host)
  await once(server, 'listening')
  return server.address().port
}

export async function bindUdp(socket) {
  socket.bind(0, host)
  await once(socket, 'listening')
  return socket.address().port
}

function track(server, sockets) {
  server.on('connection', (socket) => {
    sockets.add(socket)
    socket.on('error', () => socket.destroy())
    socket.once('close', () => sockets.delete(socket))
  })
}

async function readUntil(socket, take) {
  let data = Buffer.alloc(0)
  for (;;) {
    const count = take(data)
    if (count && data.length >= count) {
      if (count < data.length) socket.unshift(data.subarray(count))
      return data.subarray(0, count)
    }
    const chunk = socket.read()
    if (chunk) {
      data = Buffer.concat([data, chunk])
    } else {
      if (socket.destroyed || socket.readableEnded) throw new Error('unexpected socket closure')
      await new Promise((resolve, reject) => {
        function done() {
          for (const [event, handler] of pairs) socket.off(event, handler)
        }
        function ready() { done(); resolve() }
        function closed() { done(); reject(new Error('unexpected socket closure')) }
        const pairs = [['readable', ready], ['close', closed], ['end', closed], ['error', closed]]
        for (const [event, handler] of pairs) socket.once(event, handler)
      })
    }
    if (data.length > 32768 && !take(data)) throw new Error('oversized handshake')
  }
}

export const readBytes = (socket, count) => readUntil(socket, () => count)
export const readHeader = (socket) => readUntil(socket, (b) => {
  const end = b.indexOf('\r\n\r\n')
  return end === -1 ? 0 : end + 4
})

async function getTarget(socket, type) {
  let name
  if (type === 3) name = (await readBytes(socket, (await readBytes(socket, 1))[0])).toString()
  else if (type === 1) name = [...await readBytes(socket, 4)].join('.')
  else throw new Error('unexpected address family')
  return { name, port: (await readBytes(socket, 2)).readUInt16BE(0) }
}

const reply = (port = 0, code = 0) => Buffer.from([5, code, 0, 1, 127, 0, 0, 1, port >> 8, port & 255])

// Takes a snapshot of the injected condition at the handshake. Late events stay
// attached to that phase, even if the driver has started the next one.
export function shape(phase, exit, site) {
  if (site === healthSite) return { dial: exit === 'A' ? 2 : 28 }
  const alpha = site === sites[0]
  const poor = alpha ? exit === 'B' : exit === 'A'
  if (phase === 'cross-site') return { first: poor ? 90 : 3 }
  if (phase === 'slow-first') return { first: alpha && exit === 'A' ? 100 : 3 }
  if (phase === 'slow-body') return { chunk: alpha && exit === 'A' ? 16 : 0 }
  if (phase === 'common-slow') return { first: alpha ? 85 : 3 }
  if (phase === 'hang-A' && exit === 'A') return { dial: 420, reject: true }
  if (phase === 'all-down') return { dial: 25, reject: true }
  return { dial: 3 }
}

// The target can recognize a bidirectional transaction from its wire format.
// The DNS answer names the actual exit; the transaction id and question are echoed.
export function dnsQuery(id, phase) {
  const head = Buffer.from([0x4f, 0x21, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0])
  const labels = [id, phase, 'test'].map((s) => {
    const bytes = Buffer.from(s)
    if (!bytes.length || bytes.length > 63) throw new Error('invalid fixture DNS label')
    return Buffer.concat([Buffer.from([bytes.length]), bytes])
  })
  return Buffer.concat([head, ...labels, Buffer.from([0, 0, 1, 0, 1])])
}

export function dnsAnswer(query, exit) {
  const message = Buffer.from(query)
  message.writeUInt16BE(0x8180, 2)
  message.writeUInt16BE(1, 6)
  const record = Buffer.from([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, exit === 'A' ? 1 : 2])
  return Buffer.concat([message, record])
}

export async function startSmartFixture() {
  let phase = 'cold'
  let incumbent
  const sockets = new Set()
  const servers = []
  const datagrams = new Set()
  const attempts = []
  const receipts = []
  const peers = {}
  // One shared bottleneck: requests to either exit contend for the same service slot.
  let nextSlot = 0
  const phaseStarts = []
  const close = async () => {
    for (const socket of sockets) socket.destroy()
    await Promise.all(servers.filter((s) => s.listening).map((s) => new Promise((done) => s.close(done))))
    for (const socket of datagrams) socket.close()
    datagrams.clear()
  }

  try {
    for (const exit of ['A', 'B']) {
      const origins = new Map()
      for (const site of [...sites, healthSite]) {
        const origin = http.createServer(async (req, res) => {
          const { phase: acceptedPhase, policy } = res.socket.measurement
          if (site === healthSite) {
            receipts.push({ protocol: 'probe', phase: acceptedPhase, exit })
            res.writeHead(204, { Connection: 'close' })
            res.end()
            return
          }
          const chunks = []
          try {
            for await (const chunk of req) chunks.push(chunk)
            const id = req.headers['x-measurement-id']
            if (req.headers.host !== site || !id || Buffer.concat(chunks).toString() !== id) {
              res.writeHead(400)
              res.end()
              return
            }
            receipts.push({ protocol: 'tcp', phase: acceptedPhase, site, exit, id })
            if (policy.first) await delay(policy.first)
            if (res.destroyed) return
            const size = req.url === '/body' ? bodyBytes : Buffer.byteLength(id)
            res.writeHead(200, { 'Content-Length': size, 'X-Measurement-Exit': exit, Connection: 'close' })
            if (req.url !== '/body') return res.end(id)
            for (let offset = 0; offset < size; offset += block.length) {
              if (res.destroyed) return
              res.write(block)
              if (policy.chunk && offset + block.length < size) await delay(policy.chunk)
            }
            res.end()
          } catch { res.destroy() }
        })
        origins.set(site, origin)
      }
      const udpOrigin = dgram.createSocket('udp4')
      datagrams.add(udpOrigin)
      const originPort = await bindUdp(udpOrigin)
      udpOrigin.on('message', (packet, sender) => {
        if (packet.length < 10 || packet[3] !== 1) return
        const query = packet.subarray(10)
        if (query.length < 20) return
        const end = 13 + query[12]
        const id = query.subarray(13, end).toString()
        const requestPhase = query.subarray(end + 1, end + 1 + query[end]).toString()
        if (!id || !requestPhase || !query.equals(dnsQuery(id, requestPhase))) return
        receipts.push({ protocol: 'udp', phase: requestPhase, exit, id })
        if (requestPhase === 'udp-drop-A' && exit === 'A') return
        const ack = Buffer.concat([packet.subarray(0, 10), dnsAnswer(query, exit)])
        udpOrigin.send(ack, sender.port, host)
      })

      const proxy = net.createServer((socket) => {
        serve(socket).catch(() => socket.destroy())
      })
      track(proxy, sockets)
      servers.push(proxy)
      peers[exit] = await listen(proxy)

      async function serve(socket) {
        socket.setNoDelay(true)
        const hello = await readBytes(socket, 2)
        if (hello[0] !== 5 || !(await readBytes(socket, hello[1])).includes(0)) throw new Error('bad greeting')
        socket.write(Buffer.from([5, 0]))
        const head = await readBytes(socket, 4)
        const target = await getTarget(socket, head[3])
        if (head[1] === 3) {
          const relay = dgram.createSocket('udp4')
          datagrams.add(relay)
          const port = await bindUdp(relay)
          if (socket.destroyed) { datagrams.delete(relay); relay.close(); return }
          let client
          relay.on('message', (packet, sender) => {
            if (sender.port === originPort) {
              if (client) relay.send(packet, client.port, host)
            } else {
              client = sender
              relay.send(packet, originPort, host)
            }
          })
          socket.once('close', () => { if (datagrams.delete(relay)) relay.close() })
          socket.write(reply(port))
          socket.resume()
          return
        }
        if (head[1] !== 1 || target.port !== 80 || !origins.has(target.name)) throw new Error('unknown target')
        const policy = phase === 'hang-incumbent' && target.name !== healthSite && exit === incumbent
          ? { silent: true } : shape(phase, exit, target.name)
        const fact = { phase, exit, site: target.name, started: performance.now(), ended: null, behavior: policy.silent ? 'silent' : policy.reject ? 'reject' : 'connect' }
        attempts.push(fact)
        const end = () => { fact.ended ??= performance.now() }
        socket.once('close', end)
        if (policy.silent) {
          // No response, even after the driver's deadline. Record cancellation/teardown.
          socket.resume()
          return
        }
        let wait = policy.dial ?? 3
        if (phase === 'shared-burst' && target.name !== healthSite) {
          nextSlot = Math.max(performance.now(), nextSlot) + 22
          wait = Math.max(0, nextSlot - performance.now())
        }
        if (wait) await delay(wait)
        if (socket.destroyed) return
        end()
        if (policy.reject) return socket.end(reply(0, 5))
        socket.measurement = { phase: fact.phase, policy }
        socket.write(reply())
        origins.get(target.name).emit('connection', socket)
        socket.resume()
      }
    }
    return {
      peers, attempts, receipts, phaseStarts, close,
      setPhase(name, selected) {
        phase = name
        incumbent = selected
        phaseStarts.push({ name, at: performance.now(), ...(selected ? { incumbent: selected } : {}) })
        nextSlot = 0
      },
    }
  } catch (error) {
    await close()
    throw error
  }
}
