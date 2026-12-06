#!/usr/bin/env node
// T22 differential probe: DNS, hosts and fake-ip against the pinned Mihomo
// v1.19.34 binary.
//
// Every DNS upstream is a loopback fixture started here with fixed answers:
// UDP, TCP, DoT, DoH (HTTP/1.1 and HTTP/2 over TLS) and
// a silent UDP port for the timeout case. Both engines run the same effective
// configuration, answer queries on `dns.listen`, and the answers (rcode,
// address, TTL) are compared. The last cases drive real CONNECT sessions
// through the mixed inbound so rule-time resolution and fake-ip destination
// rebuilding are compared too.
//
// Command:
//   node tool/kernel-compat/t22-differential.mjs \
//     --mihomo tool/kernel-compat/.cache/baseline/mihomo-a55a9073f9b7 \
//     --rust native-kernel/target/debug/billow-kernel \
//     --out tool/kernel-compat/.cache/reports/t22-dns.json
import { domain, geositeDat, geoipDat } from './geodata-fixture.mjs'
import { execFileSync, spawn } from 'node:child_process'
import dgram from 'node:dgram'
import { writeFile, readFile, mkdir, mkdtemp, rm, copyFile } from 'node:fs/promises'
import net from 'node:net'
import http from 'node:http'
import http2 from 'node:http2'
import { once } from 'node:events'
import { createInterface } from 'node:readline'
import { networkInterfaces, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import tls from 'node:tls'
import { fileURLToPath } from 'node:url'
import { reserveMixedPort } from './ports.mjs'
import { openTunnel } from './process.mjs'

const here = dirname(fileURLToPath(import.meta.url))

// ---------------------------------------------------------------------------
// DNS wire format
// ---------------------------------------------------------------------------

const TYPE = { A: 1, CNAME: 5, SOA: 6, TXT: 16, AAAA: 28, ZONEMD: 63 }
const QUERY_ID = 0x2222

function encodeName(name) {
  const parts = []
  for (const label of name.replace(/\.$/, '').split('.')) {
    const bytes = Buffer.from(label)
    parts.push(Buffer.from([bytes.length]), bytes)
  }
  parts.push(Buffer.from([0]))
  return Buffer.concat(parts)
}

function optRecord(options, size = 1400, flags = 0x8000) {
  const header = Buffer.alloc(11)
  header.writeUInt16BE(41, 1)
  header.writeUInt16BE(size, 3)
  header.writeUInt32BE(flags, 5)
  header.writeUInt16BE(options.length, 9)
  return Buffer.concat([header, options])
}

function buildQuery(name, qtype, id = QUERY_ID, opt = null) {
  const header = Buffer.alloc(12)
  header.writeUInt16BE(id, 0)
  header.writeUInt16BE(0x0100, 2)
  header.writeUInt16BE(1, 4)
  const question = Buffer.concat([
    encodeName(name),
    Buffer.from([qtype >> 8, qtype & 0xff, 0, 1]),
  ])
  if (!opt) return Buffer.concat([header, question])
  header.writeUInt16BE(1, 10)
  return Buffer.concat([header, question, opt])
}

function readName(message, offset) {
  const labels = []
  let cursor = offset
  let end = offset
  let jumped = false
  for (let guard = 0; guard < 32; guard += 1) {
    const len = message[cursor]
    if (len === 0) {
      if (!jumped) end = cursor + 1
      return { name: labels.join('.'), end }
    }
    if ((len & 0xc0) === 0xc0) {
      if (!jumped) end = cursor + 2
      jumped = true
      cursor = ((len & 0x3f) << 8) | message[cursor + 1]
      continue
    }
    labels.push(message.subarray(cursor + 1, cursor + 1 + len).toString('latin1'))
    cursor += 1 + len
  }
  throw new Error('compression loop')
}

function parseMessage(message, inspectReplyOpt = false) {
  if (message.length < 12) throw new Error('short DNS message')
  const flags = message.readUInt16BE(2)
  const qd = message.readUInt16BE(4)
  const an = message.readUInt16BE(6)
  let offset = 12
  for (let i = 0; i < qd; i += 1) {
    offset = readName(message, offset).end + 4
  }
  const answers = []
  for (let i = 0; i < an; i += 1) {
    const named = readName(message, offset)
    offset = named.end
    const rtype = message.readUInt16BE(offset)
    const ttl = message.readUInt32BE(offset + 4)
    const rdlength = message.readUInt16BE(offset + 8)
    const rdataStart = offset + 10
    const data = message.subarray(rdataStart, rdataStart + rdlength)
    offset = rdataStart + rdlength
    if (rtype === TYPE.A && rdlength === 4) {
      answers.push({ type: 'A', ip: `${data[0]}.${data[1]}.${data[2]}.${data[3]}`, ttl })
    } else if (rtype === TYPE.AAAA && rdlength === 16) {
      const groups = []
      for (let j = 0; j < 16; j += 2) groups.push(data.readUInt16BE(j).toString(16))
      answers.push({ type: 'AAAA', ip: groups.join(':'), ttl })
    } else if (rtype === TYPE.TXT && rdlength === data[0] + 1) {
      answers.push({ type: 'TXT', text: data.subarray(1).toString('utf8'), ttl })
    } else if (rtype === TYPE.CNAME) {
      // `ip` carries the CNAME target so `normalizedDns` compares it too.
      answers.push({ type: 'CNAME', ip: readName(message, rdataStart).name, ttl })
    }
  }
  return {
    id: message.readUInt16BE(0),
    response: (flags & 0x8000) !== 0,
    questionCount: qd,
    rcode: flags & 0x000f,
    truncated: (flags & 0x0200) !== 0,
    answers,
    // The EDNS fixture sends only answer records followed by the hop-local OPT.
    ...(inspectReplyOpt && { replyOpt: message.subarray(offset).toString('hex') }),
  }
}

/** Build an answer for `query`; `spec.ips` are strings. */
function buildAnswer(query, spec) {
  const question = query.subarray(12)
  // Locate the end of the question section (QNAME + type + class).
  let offset = 12
  while (query[offset] !== 0) offset += 1 + query[offset]
  const questionLength = offset + 1 + 4 - 12
  const header = Buffer.alloc(12)
  header.writeUInt16BE(query.readUInt16BE(0), 0)
  header.writeUInt16BE(0x8180 | (spec.truncated ? 0x0200 : 0) | (spec.rcode ?? 0), 2)
  header.writeUInt16BE(1, 4)
  header.writeUInt16BE((spec.ips ?? []).length + (spec.txt ? 1 : 0), 6)
  const answerParts = []
  for (const entry of spec.ips ?? []) {
    const type = entry.includes(':') ? TYPE.AAAA : TYPE.A
    const data = type === TYPE.A
      ? Buffer.from(entry.split('.').map(Number))
      : Buffer.from(entry.split(':').flatMap((group) => {
        const value = parseInt(group || '0', 16)
        return [value >> 8, value & 0xff]
      }))
    // RR after the 2-byte name pointer: type, class, ttl, rdlength (10 bytes)
    const rr = Buffer.alloc(12)
    rr.writeUInt16BE(0xc00c, 0) // pointer to the question name
    rr.writeUInt16BE(type, 2)
    rr.writeUInt16BE(1, 4)
    rr.writeUInt32BE(spec.ttl ?? 60, 6)
    rr.writeUInt16BE(data.length, 10)
    answerParts.push(rr, data)
  }
  if (spec.txt) {
    const text = Buffer.from(spec.txt)
    const rr = Buffer.from([0xc0, 0x0c, 0, TYPE.TXT, 0, 1, 0, 0, 0, 0, 0, 0, text.length])
    rr.writeUInt32BE(spec.ttl ?? 60, 6)
    rr.writeUInt16BE(text.length + 1, 10)
    answerParts.push(rr, text)
  }
  if (spec.negativeTtl) {
    header.writeUInt16BE(1, 8)
    // SOA with the root as MNAME and RNAME, followed by five uint32 fields.
    const rr = Buffer.from([0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 0, 0, 0, 22])
    rr.writeUInt32BE(spec.negativeTtl, 6)
    const soa = Buffer.alloc(22)
    soa.writeUInt32BE(spec.negativeTtl, 18)
    answerParts.push(rr, soa)
  }
  return Buffer.concat([header, question.subarray(0, questionLength), ...answerParts])
}

// ---------------------------------------------------------------------------
// Controlled DNS fixtures
// ---------------------------------------------------------------------------

/** A scripted resolver: `answers` maps "name/TYPE" to {ips, ttl, rcode, delayMs}. */
function resolver(answers) {
  return (name, qtype) => {
    const type = qtype === TYPE.AAAA ? 'AAAA' : qtype === TYPE.A ? 'A' : String(qtype)
    return answers[`${name.toLowerCase()}/${type}`] ?? { rcode: 3, ips: [] }
  }
}

function startUdpDns(handler, port = 0) {
  const socket = dgram.createSocket('udp4')
  const counters = { queries: 0, aQueries: 0, aaaaQueries: 0 }
  socket.on('message', (message, peer) => {
    counters.queries += 1
    let name = ''
    let qtype = 0
    try {
      const question = readName(message, 12)
      name = question.name
      qtype = message.readUInt16BE(question.end)
    } catch {
      return
    }
    if (qtype === TYPE.A) counters.aQueries += 1
    if (qtype === TYPE.AAAA) counters.aaaaQueries += 1
    const spec = handler(name, qtype, counters, message)
    if (spec.silent) return
    const reply = buildAnswer(message, spec)
    const send = () => socket.send(reply, peer.port, peer.address, spec.onSend)
    if (spec.wrongIdFirst) {
      const stray = buildAnswer(message, { truncated: true })
      stray.writeUInt16BE(message.readUInt16BE(0) ^ 1)
      socket.send(stray, peer.port, peer.address, send)
    } else if (spec.waitFor) spec.waitFor.then(() => setTimeout(send, spec.delayMs))
    else if (spec.delayMs) setTimeout(send, spec.delayMs)
    else send()
  })
  return new Promise((resolveServer) => {
    socket.bind(port, '127.0.0.1', () => {
      resolveServer({
        port: socket.address().port,
        counters,
        close: () => new Promise((done) => socket.close(done)),
      })
    })
  })
}

function startTcpDns(handler, host = '127.0.0.1') {
  const counters = { queries: 0 }
  const server = net.createServer((socket) => {
    let buffered = Buffer.alloc(0)
    socket.on('data', (chunk) => {
      buffered = Buffer.concat([buffered, chunk])
      while (buffered.length >= 2) {
        const length = buffered.readUInt16BE(0)
        if (buffered.length < 2 + length) return
        const query = buffered.subarray(2, 2 + length)
        buffered = buffered.subarray(2 + length)
        counters.queries += 1
        const question = readName(query, 12)
        const qtype = query.readUInt16BE(question.end)
        const reply = buildAnswer(query, handler(question.name, qtype))
        const prefix = Buffer.alloc(2)
        prefix.writeUInt16BE(reply.length)
        socket.write(Buffer.concat([prefix, reply]))
      }
    })
    socket.on('error', () => socket.destroy())
  })
  return new Promise((resolveServer) => {
    server.listen(0, host, () => {
      resolveServer({
        port: server.address().port,
        counters,
        close: () => new Promise((done) => server.close(done)),
      })
    })
  })
}

function startTlsDns(handler, tlsOptions, host = '127.0.0.1') {
  const counters = { queries: 0, servername: '' }
  const server = tls.createServer(tlsOptions, (socket) => {
    counters.servername = socket.servername
    let buffered = Buffer.alloc(0)
    socket.on('data', (chunk) => {
      buffered = Buffer.concat([buffered, chunk])
      while (buffered.length >= 2) {
        const length = buffered.readUInt16BE(0)
        if (buffered.length < 2 + length) return
        const query = buffered.subarray(2, 2 + length)
        buffered = buffered.subarray(2 + length)
        counters.queries += 1
        const question = readName(query, 12)
        const qtype = query.readUInt16BE(question.end)
        const reply = buildAnswer(query, handler(question.name, qtype))
        const prefix = Buffer.alloc(2)
        prefix.writeUInt16BE(reply.length)
        socket.write(Buffer.concat([prefix, reply]))
      }
    })
    socket.on('error', () => socket.destroy())
  })
  return new Promise((resolveServer) => {
    server.listen(0, host, () => {
      resolveServer({
        port: server.address().port,
        counters,
        close: () => new Promise((done) => server.close(done)),
      })
    })
  })
}

/** DoH over HTTP/1.1 + TLS (the pinned `DefaultHTTPVersions` starts with 1.1). */
function startDohDns(handler, tlsOptions, host = '127.0.0.1') {
  const counters = { queries: 0, servername: '', authority: '', id: null }
  const server = tls.createServer(tlsOptions, (socket) => {
    counters.servername = socket.servername
    let buffered = Buffer.alloc(0)
    const onData = (chunk) => {
      buffered = Buffer.concat([buffered, chunk])
      const headEnd = buffered.indexOf('\r\n\r\n')
      if (headEnd < 0) return
      const head = buffered.subarray(0, headEnd).toString('latin1')
      buffered = buffered.subarray(headEnd + 4)
      counters.authority = /^host: *([^\r\n]+)/im.exec(head)?.[1] ?? ''
      const path = head.split('\r\n')[0].split(/\s+/)[1] ?? ''
      const encoded = new URL(path, 'https://example.invalid').searchParams.get('dns') ?? ''
      const query = Buffer.from(encoded.replace(/-/g, '+').replace(/_/g, '/'), 'base64')
      counters.queries += 1
      let reply = Buffer.alloc(0)
      let name
      try {
        counters.id = query.readUInt16BE(0)
        const question = readName(query, 12)
        const qtype = query.readUInt16BE(question.end)
        name = question.name
        reply = buildAnswer(query, handler(question.name, qtype))
        if (question.name === 'wrong-response-id.test') reply.writeUInt16BE(1, 0)
      } catch {
        reply = buildAnswer(query, { rcode: 1, ips: [] })
      }
      if (name === 'keep-open-chunked.test' || name === 'keep-open-length.test') {
        if (name === 'keep-open-chunked.test') {
          socket.write('HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n')
          for (const chunk of [reply.subarray(0, 8), reply.subarray(8)]) {
            socket.write(chunk.length.toString(16) + '\r\n')
            socket.write(chunk)
            socket.write('\r\n')
          }
          socket.write('0\r\n\r\n')
        } else {
          socket.write(`HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: ${reply.length}\r\n\r\n`)
          socket.write(reply)
        }
        return
      }
      socket.write(`HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: ${reply.length}\r\nConnection: close\r\n\r\n`)
      socket.write(reply)
      socket.end()
    }
    socket.on('data', onData)
    socket.on('error', () => socket.destroy())
  })
  return new Promise((resolveServer) => {
    server.listen(0, host, () => {
      resolveServer({
        port: server.address().port,
        counters,
        close: () => new Promise((done) => server.close(done)),
      })
    })
  })
}

// A TLS peer that only accepts HTTP/2. Record negotiated protocol and streams
// independently of the DNS listener's answer and the TCP proxy's receipts.
function startH2Dns(handler, tlsOptions, host = '127.0.0.1', port = 0) {
  const counters = { names: [], requestPeers: [], tcpConnections: 0, sessions: 0, queries: 0, maxActive: 0, unavailable: 0, wrongId: 0, servername: '', authority: '', id: null, alpn: '' }
  const server = http2.createSecureServer(tlsOptions)
  server.on('connection', () => { counters.tcpConnections += 1 })
  server.on('session', (session) => {
    counters.sessions += 1
    session.on('error', () => {})
  })
  server.on('stream', (stream, headers) => {
    stream.on('error', () => {})
    const session = stream.session
    const url = new URL(headers[':path'], 'https://probe.invalid')
    if (headers[':method'] !== 'GET' || headers.accept !== 'application/dns-message' || url.pathname !== '/dns-query') {
      stream.respond({ ':status': 400 })
      stream.end()
      return
    }
    const query = Buffer.from(url.searchParams.get('dns'), 'base64url')
    const question = readName(query, 12)
    counters.names.push(question.name)
    counters.requestPeers.push(session.socket.remotePort)
    counters.queries += 1
    counters.servername = session.socket.servername
    counters.authority = headers[':authority']
    counters.alpn = session.socket.alpnProtocol
    counters.id = query.readUInt16BE(0)
    if (question.name === 'unavailable.test') counters.unavailable += 1
    if (question.name === 'wrong-response-id.test') counters.wrongId += 1
    session.activeQueries = (session.activeQueries ?? 0) + 1
    counters.maxActive = Math.max(counters.maxActive, session.activeQueries)
    const respond = () => {
      session.activeQueries -= 1
      if (stream.destroyed) return
      const reply = buildAnswer(query, handler(question.name, query.readUInt16BE(question.end)))
      if (question.name === 'wrong-response-id.test') reply.writeUInt16BE(1)
      if (question.name === 'goaway.test') session.goaway()
      stream.respond({ ':status': question.name === 'unavailable.test' ? 503 : 200, 'content-type': 'application/dns-message' })
      stream.write(reply.subarray(0, 9))
      stream.end(reply.subarray(9))
    }
    if (question.name.startsWith('parallel-')) setTimeout(respond, 100)
    else respond()
  })
  return new Promise((resolveServer) => {
    server.listen(port, host, () => resolveServer({
      port: server.address().port, counters, close: () => new Promise((done) => server.close(done)),
    }))
  })
}

async function startQuicDns(binary, certPath, keyPath, receipts) {
  const peer = spawn(binary, [certPath, keyPath, receipts], { stdio: ['ignore', 'pipe', 'inherit'] })
  const closed = once(peer, 'close')
  const lines = createInterface({ input: peer.stdout })
  try {
    const [line] = await Promise.race([
      once(lines, 'line', { signal: AbortSignal.timeout(5000) }),
      closed.then(() => { throw new Error('QUIC DNS peer exited before listening') }),
    ])
    const port = Number(line)
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('invalid QUIC DNS peer port')
    return {
      port,
      receipts,
      close: async () => { peer.kill(); await closed },
    }
  } catch (error) {
    peer.kill()
    throw error
  } finally {
    lines.close()
  }
}

function startSilentUdp() {
  const socket = dgram.createSocket('udp4')
  const counters = { queries: 0 }
  socket.on('message', () => { counters.queries += 1 })
  return new Promise((resolveServer) => {
    socket.bind(0, '127.0.0.1', () => {
      resolveServer({
        port: socket.address().port,
        counters,
        close: () => new Promise((done) => socket.close(done)),
      })
    })
  })
}

const routedHost = 'upstream.probe.invalid'
const routedHostV6 = 'upstream-v6.probe.invalid'
const delayedRoutedHostV6 = 'upstream-delayed-v6.probe.invalid'

// Relay only to the explicit local fixtures. Each association lives exactly
// as long as its TCP control socket and accepts packets from one client port.
function associateUdp(control, allowedPorts, counters) {
  const relay = dgram.createSocket('udp4')
  let clientPort
  let upstreamPort
  relay.on('message', (frame, peer) => {
    if (peer.address !== '127.0.0.1') return
    if (peer.port === upstreamPort) {
      const header = Buffer.from([0, 0, 0, 1, 127, 0, 0, 1, 0, 0])
      header.writeUInt16BE(peer.port, 8)
      relay.send(Buffer.concat([header, frame]), clientPort, peer.address)
      return
    }
    if (clientPort && clientPort !== peer.port) return
    if (frame.length < 10 || frame.readUInt32BE(0) !== 1 || frame.readUInt32BE(4) !== 0x7f000001) return
    const port = frame.readUInt16BE(8)
    if (!allowedPorts().includes(port)) return
    clientPort = peer.port
    upstreamPort = port
    counters.datagrams += 1
    counters.udpTarget = '127.0.0.1'
    relay.send(frame.subarray(10), port, peer.address)
  })
  relay.on('error', () => control.destroy())
  relay.bind(0, '127.0.0.1', () => {
    const reply = Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
    reply.writeUInt16BE(relay.address().port, 8)
    control.write(reply)
  })
  control.once('close', () => relay.close())
}

/** Local SOCKS5 peer that records the destination for CONNECT and UDP. */
function startSocks5(allowedPorts) {
  const counters = { connects: 0, target: '', datagrams: 0, udpTarget: '' }
  const clients = new Set()
  const server = net.createServer((socket) => {
    clients.add(socket)
    socket.once('close', () => clients.delete(socket))
    let stage = 'greeting'
    let buffered = Buffer.alloc(0)
    const onData = (chunk) => {
      buffered = Buffer.concat([buffered, chunk])
      if (stage === 'greeting') {
        if (buffered.length < 2 || buffered.length < 2 + buffered[1]) return
        buffered = buffered.subarray(2 + buffered[1])
        socket.write(Buffer.from([0x05, 0x00]))
        stage = 'request'
      }
      if (stage === 'request') {
        if (buffered.length < 5) return
        const atyp = buffered[3]
        let target = null
        let offset = 4
        if (atyp === 1) {
          if (buffered.length < 10) return
          target = `${buffered[4]}.${buffered[5]}.${buffered[6]}.${buffered[7]}`
          offset = 8
        } else if (atyp === 4) {
          if (buffered.length < 22) return
          const groups = []
          for (let i = 0; i < 8; i += 1) groups.push(buffered.readUInt16BE(4 + i * 2).toString(16))
          target = groups.join(':')
          offset = 20
        } else if (atyp === 3) {
          offset = 5 + buffered[4]
          if (buffered.length < offset + 2) return
          target = buffered.subarray(5, offset).toString('latin1')
        }
        if (!target) return
        const targetPort = buffered.readUInt16BE(offset)
        const rest = buffered.subarray(offset + 2)
        if (buffered[1] === 3) {
          socket.off('data', onData)
          associateUdp(socket, allowedPorts, counters)
          return
        }
        if (buffered[1] !== 1) return socket.destroy()
        const address = target === routedHost ? '127.0.0.1' : target === routedHostV6 ? '::1' : target
        if (!['127.0.0.1', '::1', '0:0:0:0:0:0:0:1'].includes(address)) {
          socket.destroy()
          return
        }
        stage = 'tunnel'
        socket.off('data', onData)
        counters.connects += 1
        counters.target = target
        const upstream = net.connect(targetPort, address, () => {
          socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
          if (rest.length) upstream.write(rest)
          upstream.pipe(socket)
          socket.pipe(upstream)
        })
        socket.once('close', () => upstream.destroy())
        upstream.once('close', () => socket.destroy())
        upstream.on('error', () => socket.destroy())
        socket.on('error', () => upstream.destroy())
      }
    }
    socket.on('data', onData)
    socket.on('error', () => socket.destroy())
  })
  return new Promise((resolveServer) => {
    server.listen(0, '127.0.0.1', () => {
      resolveServer({
        port: server.address().port,
        counters,
        close: () => new Promise((done) => {
          server.close(done)
          for (const socket of clients) socket.destroy()
        }),
      })
    })
  })
}

async function startHttpProxy(dnsPort) {
  const counters = { connects: 0, target: '' }
  const server = http.createServer()
  server.on('connect', (request, client, head) => {
    if (request.url !== `${routedHost}:${dnsPort}`) return client.destroy()
    counters.connects += 1
    counters.target = request.url
    const upstream = net.connect(dnsPort, '127.0.0.1', () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head.length) upstream.write(head)
      client.pipe(upstream).pipe(client)
    })
    upstream.on('error', () => client.destroy())
    client.on('error', () => upstream.destroy())
    client.once('close', () => upstream.destroy())
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return { port: server.address().port, counters, close: () => new Promise((done) => server.close(done)) }
}

/// HTTP echo with a fixed Content-Length, matching `openTunnel.write` (which
/// delimits replies by HTTP framing).
function startEchoServer() {
  const server = net.createServer((socket) => {
    let buffered = Buffer.alloc(0)
    socket.on('data', (chunk) => {
      buffered = Buffer.concat([buffered, chunk])
      const headEnd = buffered.indexOf('\r\n\r\n')
      if (headEnd < 0) return
      const head = buffered.subarray(0, headEnd).toString('utf8')
      const length = Number(/content-length: *(\d+)/i.exec(head)?.[1] ?? 0)
      const body = buffered.subarray(headEnd + 4)
      if (body.length < length) return
      let marker = null
      try { marker = JSON.parse(body.subarray(0, length).toString('utf8')).marker ?? null } catch { marker = null }
      const reply = Buffer.from(JSON.stringify({ marker, receivedBytes: body.length }))
      socket.write(`HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${reply.length}\r\nConnection: close\r\n\r\n`)
      socket.write(reply)
      socket.end()
    })
    socket.on('error', () => socket.destroy())
  })
  return new Promise((resolveServer) => {
    server.listen(0, '0.0.0.0', () => {
      resolveServer({
        port: server.address().port,
        close: () => new Promise((done) => server.close(done)),
      })
    })
  })
}

// ---------------------------------------------------------------------------
// Process helpers
// ---------------------------------------------------------------------------

function startProcess(command, args, cwd) {
  const logs = { stdout: '', stderr: '' }
  const child = spawn(command, args, { cwd, stdio: ['ignore', 'pipe', 'pipe'] })
  child.stdout.on('data', (chunk) => { logs.stdout = (logs.stdout + chunk).slice(-6000) })
  child.stderr.on('data', (chunk) => { logs.stderr = (logs.stderr + chunk).slice(-6000) })
  const exited = new Promise((done) => child.once('exit', (code, signal) => done({ code, signal })))
  return { child, logs, exited }
}

async function stopProcess(handle) {
  if (!handle) return
  handle.child.kill('SIGTERM')
  const result = await Promise.race([handle.exited, new Promise((done) => setTimeout(() => done({ timeout: true }), 4000))])
  if (result.timeout) {
    handle.child.kill('SIGKILL')
    await handle.exited
  }
}

function queryDns(port, name, qtype = TYPE.A, timeoutMs = 8000, opt = null) {
  return new Promise((resolveQuery) => {
    const socket = dgram.createSocket('udp4')
    const started = performance.now()
    let settled = false
    const finish = (result) => {
      if (settled) return
      settled = true
      socket.close()
      resolveQuery({ ...result, elapsedMs: Math.round(performance.now() - started) })
    }
    socket.on('message', (message) => {
      try {
        const parsed = parseMessage(message, opt !== null)
        finish({ ...parsed, timeout: false })
      } catch (error) {
        finish({ error: error.message, timeout: false })
      }
    })
    socket.on('error', (error) => finish({ error: error.message, timeout: false }))
    socket.send(buildQuery(name, qtype, QUERY_ID, opt), port, '127.0.0.1', (error) => {
      if (error) finish({ error: error.message, timeout: false })
    })
    setTimeout(() => finish({ timeout: true, answers: [], rcode: null }), timeoutMs)
  })
}

async function waitPort(port, timeoutMs = 12000) {
  const started = performance.now()
  while (performance.now() - started < timeoutMs) {
    const ok = await new Promise((resolveProbe) => {
      const socket = net.connect(port, '127.0.0.1')
      socket.once('connect', () => { socket.destroy(); resolveProbe(true) })
      socket.once('error', () => resolveProbe(false))
    })
    if (ok) return true
    await new Promise((done) => setTimeout(done, 100))
  }
  return false
}

async function attempt(mixedPort, host, targetPort, marker) {
  const exchange = await openTunnel({
    host: '127.0.0.1',
    port: mixedPort,
    target: { host, port: targetPort },
    connectTimeoutMs: 4000,
  })
  if (exchange.error) {
    return { category: exchange.error.name === 'TimeoutError' ? 'timeout' : 'closed', connectStatus: 0, error: exchange.error.message }
  }
  const status = exchange.response.status
  if (status !== 200) {
    await exchange.close()
    return { category: 'blocked', connectStatus: status }
  }
  try {
    const payload = `POST /probe HTTP/1.1\r\nHost: probe\r\nContent-Length: ${Buffer.byteLength(JSON.stringify({ marker }))}\r\nConnection: close\r\n\r\n${JSON.stringify({ marker })}`
    const reply = await exchange.write(payload, 4000)
    return {
      category: reply.includes(marker) ? 'echoed' : 'empty',
      connectStatus: status,
      replyLength: reply.length,
    }
  } catch (error) {
    return { category: 'timeout', connectStatus: status, error: error.message }
  } finally {
    await exchange.close()
  }
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

const A = (ip, ttl = 60) => ({ ips: [ip], ttl })
const NX = { rcode: 3, ips: [] }

const upstreamAnswers = {
  'ready.test/A': A('9.9.9.9'),
  'a.test/A': A('1.2.3.4'),
  'loop.test/A': A('127.0.0.1'),
  'filtered.test/A': A('1.1.1.1'),
  'public.test/A': A('8.8.8.8'),
  'only.test/A': A('9.9.9.9'),
  'fake.test/A': A('127.0.0.1'),
  'real.test/A': A('127.0.0.1'),
  'host-only.test/A': A('5.5.5.5'),
  'keep-open-length.test/A': A('192.0.2.61'),
  'keep-open-chunked.test/A': A('192.0.2.61'),
  'tcp.test/A': A('10.0.0.2'),
  [`${routedHost}/A`]: A('127.0.0.1'),
  'dot.test/A': A('10.2.0.1'),
  'doh.test/A': A('10.2.0.2'),
  'policy.test/A': A('10.0.0.1'),
  'deep.policy.test/A': A('10.0.0.1'),
  'v6.test/AAAA': { ips: ['2001:db8::1'], ttl: 60 },
  'rule.test/A': A('127.0.0.1'),
  'hosts-only.test/A': A('127.0.0.1'),
  'alias-target.test/A': A('9.9.9.9'),
  'geoip-zz.test/A': A('1.2.3.4'),
  'geoip-other.test/A': A('8.8.8.8'),
  'mmdb-au.test/A': A('1.1.1.1'),
  'mmdb-foreign.test/A': A('8.8.8.8'),
  'mmdb-lan.test/A': A('192.168.1.10'),
  'mmdb-unspecified.test/A': A('0.0.0.0'),
  'mmdb-multicast.test/A': A('224.0.0.1'),
  'mmdb-mapped-lan.test/AAAA': A('0:0:0:0:0:ffff:c0a8:10a'),
}

const policyAnswers = {
  'policy.test/A': A('10.0.0.3'),
  'deep.policy.test/A': A('10.0.0.3'),
}

const fallbackAnswers = {
  'filtered.test/A': A('7.7.7.7'),
  'only.test/A': A('6.6.6.6'),
  'geoip-zz.test/A': A('7.7.7.7'),
  'geoip-other.test/A': A('6.6.6.6'),
  'mmdb-au.test/A': A('192.0.2.20'),
  'mmdb-foreign.test/A': A('192.0.2.21'),
  'mmdb-lan.test/A': A('192.0.2.22'),
  'mmdb-unspecified.test/A': A('192.0.2.23'),
  'mmdb-multicast.test/A': A('192.0.2.24'),
  'mmdb-mapped-lan.test/AAAA': A('2001:db8:0:0:0:0:0:21'),
}

function needsController(item) {
  return item.providerUpdate || item.queries?.some((q) => q.cacheOperation || q.selectGroup)
}

function formatDns(caseDef, fixtures, trustPem) {
  const nameserver = (specs) => `[${specs.map((spec) => `'${spec}'`).join(', ')}]`
  const lines = [
    `mixed-port: {{mixed}}`,
    `mode: ${caseDef.mode ?? 'rule'}`,
    'log-level: warning',
    'profile:',
    '  store-selected: false',
    '  store-fake-ip: false',
  ]
  if (caseDef.tcpConcurrent !== undefined) lines.push(`tcp-concurrent: ${caseDef.tcpConcurrent}`)
  if (caseDef.generalIpv6 !== undefined) lines.push(`ipv6: ${caseDef.generalIpv6}`)
  if (caseDef.trustCa) lines.push('tls:', '  custom-certifactes:', '    - |',
    ...trustPem.trim().split('\n').map((line) => '      ' + line))
  if (caseDef.geodata) lines.push('geodata-mode: true')
  if (caseDef.mmdb) lines.push('geodata-mode: false')
  if (caseDef.hosts) {
    lines.push('hosts:')
    for (const [domain, ip] of Object.entries(caseDef.hosts)) lines.push(`  ${domain}: ${ip}`)
  }
  if (caseDef.proxies) {
    lines.push('proxies:')
    for (const line of caseDef.proxies) lines.push(`  - ${line}`)
  }
  if (caseDef.groups) {
    lines.push('proxy-groups:')
    for (const group of caseDef.groups) lines.push(`  - ${JSON.stringify(group)}`)
  }
  if (needsController(caseDef)) lines.push('external-controller: 127.0.0.1:{{controller}}')
  if (caseDef.providers) {
    lines.push('rule-providers:')
    for (const [name, provider] of Object.entries(caseDef.providers)) {
      lines.push(`  ${name}: ${JSON.stringify(provider)}`)
    }
  }
  lines.push('dns:')
  if (caseDef.cacheAlgorithm !== undefined) lines.push(`  cache-algorithm: ${JSON.stringify(caseDef.cacheAlgorithm)}`)
  if (caseDef.cacheSize !== undefined) lines.push(`  cache-max-size: ${caseDef.cacheSize}`)
  lines.push(`  enable: ${caseDef.dnsEnabled ?? true}`)
  lines.push(`  listen: 127.0.0.1:{{dns}}`)
  lines.push(`  enhanced-mode: ${caseDef.enhancedMode ?? 'normal'}`)
  if ((caseDef.enhancedMode ?? 'normal') === 'fake-ip') {
    lines.push('  fake-ip-range: 198.18.0.1/16')
    lines.push('  fake-ip-ttl: 3')
    if (caseDef.fakeIpMode) lines.push(`  fake-ip-filter-mode: ${caseDef.fakeIpMode}`)
    if (caseDef.fakeIpFilter) lines.push(`  fake-ip-filter: [${caseDef.fakeIpFilter.map((name) => `'${name}'`).join(', ')}]`)
  }
  if (caseDef.preferH3) lines.push('  prefer-h3: true')
  if (caseDef.ipv6 !== undefined) lines.push(`  ipv6: ${caseDef.ipv6}`)
  if (caseDef.ipv6Timeout !== undefined) lines.push(`  ipv6-timeout: ${caseDef.ipv6Timeout}`)
  if (caseDef.useHosts !== undefined) lines.push(`  use-hosts: ${caseDef.useHosts}`)
  if (caseDef.nameservers) lines.push(`  nameserver: ${nameserver(caseDef.nameservers(fixtures))}`)
  if (caseDef.defaultNameservers) {
    lines.push(`  default-nameserver: ${nameserver(caseDef.defaultNameservers(fixtures))}`)
  }
  if (caseDef.fallback) lines.push(`  fallback: ${nameserver(caseDef.fallback(fixtures))}`)
  if (caseDef.fallbackLazy) lines.push('  fallback-lazy-query: true')
  if (caseDef.fallbackFilter) {
    lines.push('  fallback-filter:')
    for (const [key, value] of Object.entries(caseDef.fallbackFilter)) {
      lines.push(`    ${key}: ${JSON.stringify(value)}`)
    }
  }
  if (caseDef.policy) {
    lines.push('  nameserver-policy:')
    for (const [key, values] of Object.entries(caseDef.policy(fixtures))) {
      lines.push(`    '${key}': ${nameserver(values)}`)
    }
  }
  if (caseDef.respectRules) lines.push('  respect-rules: true')
  if (caseDef.directNameservers) lines.push(`  direct-nameserver: ${nameserver(caseDef.directNameservers(fixtures))}`)
  if (caseDef.proxyServerNameservers) {
    lines.push(`  proxy-server-nameserver: ${nameserver(caseDef.proxyServerNameservers(fixtures))}`)
  }
  lines.push('rules:')
  for (const rule of caseDef.rules ?? ['MATCH,DIRECT']) lines.push(`  - ${rule}`)
  return lines.join('\n') + '\n'
}

const tcpNameserver = (fixtures) => [`tcp://127.0.0.1:${fixtures.tcp.port}`]
const udpNameserver = (fixtures) => [`udp://127.0.0.1:${fixtures.main.port}`]
const rcodeAnswer = (answer, code) => answer?.id === QUERY_ID
  && answer.response && answer.questionCount === 1 && answer.rcode === code && !answer.truncated
const socksProxy = '{name: RULES, type: socks5, server: 127.0.0.1, port: {{socks}}}'
const localBootstrap = (fixtures) => [`udp://127.0.0.1:${fixtures.bootstrap.port}`]
function quicNameserver(fixtures, transport, name) {
  const endpoint = `${routedHost}:${fixtures.quic.port}`
  const url = transport === 'h3' ? `https://${endpoint}/dns-query#h3=true&` : `quic://${endpoint}#`
  return `${url}skip-cert-verify=true&name-cert-verify=${name}`
}

const routedConfig = {
  respectRules: true,
  defaultNameservers: localBootstrap,
  proxyServerNameservers: localBootstrap,
  nameservers: (fixtures) => [`tcp://${routedHost}:${fixtures.tcp.port}`],
  queries: ['tcp.test'],
}
const routedIpv6Config = {
  ...routedConfig,
  ipv6: false,
  defaultNameservers: (fixtures) => [
    ...localBootstrap(fixtures),
    `udp://127.0.0.1:${fixtures.bootstrapEmptyV4.port}`,
  ],
  rules: ['IP-CIDR6,::1/128,DIRECT,no-resolve', 'MATCH,REJECT'],
  queryTimeoutMs: 3000,
}
const routedTcpAnswer = (answer) => rcodeAnswer(answer, 0) && answer.answers[0]?.ip === '10.0.0.2'
const delayedIpv6Nameserver = (fixtures) => [`tcp://${delayedRoutedHostV6}:${fixtures.tcpV6.port}`]

function mmdbFallbackCase(id, code, au, fallbackQueries, rules) {
  const expected = [au, '192.0.2.21', '192.168.1.10', '0.0.0.0', '224.0.0.1', '0:0:0:0:0:ffff:c0a8:10a']
  return {
    id,
    mmdb: true,
    ipv6: true,
    nameservers: udpNameserver,
    fallback: (fixtures) => [`udp://127.0.0.1:${fixtures.fallback.port}`],
    fallbackLazy: true,
    fallbackFilter: { geoip: true, 'geoip-code': code },
    queries: ['mmdb-au.test', 'mmdb-foreign.test', 'mmdb-lan.test',
      'mmdb-unspecified.test', 'mmdb-multicast.test', { name: 'mmdb-mapped-lan.test', type: TYPE.AAAA }],
    rules,
    expect: (answers, counters) => answers.length === expected.length
      && expected.every((ip, index) => rcodeAnswer(answers[index], 0)
        && answers[index].answers[0]?.ip === ip)
      && counters.main === expected.length && counters.fallback === fallbackQueries,
  }
}

const packetProxy = '{name: relay, type: socks5, server: 127.0.0.1, port: {{socks}}, udp: true}'
const packetConfig = {
  ...routedConfig,
  nameservers: (f) => [`udp://${routedHost}:${f.main.port}`],
  proxies: [packetProxy],
}
const relayedUdp = (c) => c.socksUdp > 0 && c.socksUdpTarget === '127.0.0.1'
const h2Upstream = (f) => [`https://${routedHost}:${f.h2.port}/dns-query#name-cert-verify=localhost`]
const h2Config = { nameservers: h2Upstream, defaultNameservers: localBootstrap, trustCa: true }
const h2Answer = (a) => rcodeAnswer(a, 0) && a.answers[0]?.ip === '192.0.2.62'
// The upstream puts its receipt number in the address. Every reply shows
// which earlier lookup populated the cache, including when two policies make
// the same number of upstream requests but evict different entries.
function evictionCase(label, cacheAlgorithm, cacheSize, sequence, receipts) {
  return {
    id: 'dns-eviction-' + label, cacheAlgorithm, cacheSize,
    nameservers: (f) => [`udp://127.0.0.1:${f.recovery.port}`],
    queries: [...sequence].map((key) => key + '.eviction.test'),
    expect: (answers, c) => c.recovery === Math.max(...receipts) && answers.every((a, i) =>
      rcodeAnswer(a, 0) && a.answers[0]?.ip === '192.0.2.' + receipts[i]),
  }
}

const bootstrapCache = {
  defaultNameservers: localBootstrap, generalIpv6: false, ipv6: false,
  nameservers: (f) => [`tcp://${routedHost}:${f.tcp.port}#disable-reuse=true`],
}
const tcpWithSeed = (f, host) => [`tcp://${host}:${f.tcp.port}#disable-reuse=true`]
const positiveAnswers = (answers) => answers.every((a) => rcodeAnswer(a, 0) && a.answers.length === 1)
const namedStream = {
  ...bootstrapCache, proxies: [packetProxy], queries: ['tcp.test'],
  defaultNameservers: (f) => [`udp://127.0.0.1:${f.bootstrapEmptyV4.port}`],
}
const namedTcp = (group) => (f) => [`tcp://${routedHost}:${f.tcp.port}#${group}&disable-reuse=true`]
const usedRemoteName = (c) => c.bootstrapEmptyV4A === 0 && c.socks === 1 && c.socksTarget === routedHost
const dualSeed = 'dual-stack.probe.invalid'
const addressConfig = {
  defaultNameservers: localBootstrap, generalIpv6: true, ipv6: false, queries: ['tcp.test'],
  nameservers: (f) => [`tcp://${dualSeed}:${f.tcpV6.port}`],
}
const bothFamilies = (c) => c.bootstrapA === 1 && c.bootstrapAaaa === 1
const preferHttp3 = {
  quic: true, preferH3: true, defaultNameservers: localBootstrap,
  nameservers: (f) => [`https://${routedHost}:${f.quic.port}/dns-query#skip-cert-verify=true`],
  queries: ['parallel-transport.test'], settleMs: 200,
}
const http3Answer = (a) => rcodeAnswer(a, 0) && a.answers[0]?.ip === '192.0.2.53'
function submissions(c) {
  return [...c.dualHttp.names, ...c.quic.map((r) => r.qname.replace(/\.$/, ''))].sort()
}
function eachSubmittedOnce(answers, c) {
  return answers.every(http3Answer)
    && JSON.stringify(submissions(c)) === JSON.stringify(answers.map((a) => a.name).sort())
}
const loopbackInterface = Object.entries(networkInterfaces()).find(([, addresses]) =>
  addresses?.some((address) => address.internal && address.address === '127.0.0.1'))?.[0]
const interfaceDns = { requiresLoopback: true, defaultNameservers: localBootstrap, queries: ['tcp.test'], trustCa: true }
const cases = [
  ...[
    ['tcp', 'tcp', 'tcp', '', (a, c) => routedTcpAnswer(a) && c.tcp === 1],
    ['udp', 'udp', 'main', '', (a, c) => routedTcpAnswer(a) && c.main === 1],
    ['dot', 'tls', 'dot', '', (a, c) => routedTcpAnswer(a) && c.dotServername === routedHost],
    ['h2', 'https', 'h2', '/dns-query', (a, c) => h2Answer(a) && c.h2.servername === routedHost],
    ...['doq', 'h3'].map((id) => [id, id === 'doq' ? 'quic' : 'https', 'quic', id === 'h3' ? '/dns-query' : '',
      (a, c) => http3Answer(a) && c.quic.some((r) => r.transport === id && r.sni === routedHost && r.id === 0)]),
  ].map(([id, scheme, fixture, path, received]) => ({
    ...interfaceDns, id: 'dns-interface-' + id, quic: fixture === 'quic',
    nameservers: (f) => [`${scheme}://${routedHost}:${f[fixture].port}${path}#${loopbackInterface}&name-cert-verify=localhost${id === 'h3' ? '&h3=true' : ''}`],
    expect: ([a], c) => c.bootstrapA === 1 && received(a, c),
  })),
  {
    ...namedStream, requiresLoopback: true, id: 'dns-interface-proxy-name-priority',
    groups: [{ name: loopbackInterface, type: 'select', proxies: ['relay'] }],
    nameservers: namedTcp(loopbackInterface),
    expect: ([a], c) => routedTcpAnswer(a) && usedRemoteName(c),
  },
  {
    ...interfaceDns, id: 'dns-interface-truncated', nameservers: (f) => [`udp://${routedHost}:${f.tcp.port}#${loopbackInterface}`],
    expect: ([a], c) => routedTcpAnswer(a) && c.truncated === 1 && c.tcp === 1,
  },
  {
    ...interfaceDns, id: 'dns-interface-certificate-mismatch',
    nameservers: (f) => [`https://${routedHost}:${f.h2.port}/dns-query#${loopbackInterface}&name-cert-verify=wrong.invalid`],
    expect: ([a], c) => rcodeAnswer(a, 2) && c.h2.tcpConnections > 0 && c.h2.queries === 0,
  },
  {
    ...interfaceDns, id: 'dns-interface-dual-stack', generalIpv6: true, tcpConcurrent: true,
    nameservers: (f) => [`tcp://${dualSeed}:${f.tcpV6.port}#${loopbackInterface}`],
    expect: ([a], c) => routedTcpAnswer(a) && bothFamilies(c) && c.tcpV6 === 1,
  },
  ...[['bare', 'system'], ['url', 'system://'], ['dhcp-alias', 'dhcp://system']].map(([id, alias]) => ({
    id: 'dns-system-no-uplink-' + id, noSystemUplink: true, useHosts: false, generalIpv6: false,
    nameservers: () => [alias],
    defaultNameservers: (f) => [`tcp://127.0.0.1:${f.tcp.port}`, `udp://127.0.0.1:${f.truncated.port}`],
    queries: ['tcp.test'],
    expect: ([a], c) => rcodeAnswer(a, 2) && c.tcp === 0 && c.truncated === 0,
  })),
  {
    id: 'dns-system-no-uplink-explicit-alternative', noSystemUplink: true, useHosts: false,
    nameservers: (f) => ['system', `udp://127.0.0.1:${f.main.port}`],
    defaultNameservers: (f) => [`tcp://127.0.0.1:${f.tcp.port}`], queries: ['tcp.test'],
    expect: ([a], c) => routedTcpAnswer(a) && c.main === 1 && c.tcp === 0,
  },
  ...[['bare', 'system'], ['url', 'system://'], ['dhcp-alias', 'dhcp://system']].map(([id, alias]) => ({
    id: 'dns-system-bootstrap-' + id, defaultNameservers: () => [alias], hosts: { [routedHost]: '127.0.0.1' },
    nameservers: (f) => [`tcp://${routedHost}:${f.tcp.port}`], queries: ['tcp.test'],
    expect: ([a], c) => routedTcpAnswer(a) && c.tcp === 1,
  })),
  ...['UDP', 'TCP'].map((network) => ({
    ...preferHttp3, id: 'doh-prefer-h3-routed-' + network.toLowerCase(), respectRules: true,
    proxyServerNameservers: localBootstrap, proxies: [packetProxy], rules: [`NETWORK,${network},relay`, 'MATCH,REJECT'],
    expect: (answers, c) => eachSubmittedOnce(answers, c) && (network === 'UDP'
      ? c.socksUdp > 0 && c.quic.length === 1 && c.quic[0].sni === routedHost && c.quic[0].id === 0
      : c.socks > 0 && c.socksTarget === routedHost && c.dualHttp.queries === 1 && c.socksUdp === 0),
  })),
  {
    ...preferHttp3, id: 'doh-prefer-h3-direct-single-submission',
    queries: ['parallel-warm.test', ['parallel-a.test', 'parallel-b.test', 'parallel-c.test']],
    expect: (answers, c) => eachSubmittedOnce(answers, c)
      && (c.dualHttp.queries === 4 && new Set(c.dualHttp.requestPeers).size === 1
        || c.quic.length === 4 && new Set(c.quic.map((r) => r.remote)).size === 1),
  },
  {
    ...preferHttp3, id: 'doh-prefer-h3-named-group', proxies: [packetProxy],
    groups: [{ name: 'choice', type: 'select', proxies: ['relay'] }],
    nameservers: (f) => [`https://${routedHost}:${f.quic.port}/dns-query#choice&skip-cert-verify=true`],
    expect: (answers, c) => eachSubmittedOnce(answers, c) && (c.dualHttp.queries === 1
      ? c.socks > 0 && c.socksTarget === routedHost : relayedUdp(c)),
  },
  {
    ...preferHttp3, id: 'doh-prefer-h3-remote-only-host', proxies: [packetProxy],
    defaultNameservers: (f) => [`udp://127.0.0.1:${f.bootstrapEmptyV4.port}`],
    nameservers: (f) => [`https://${routedHost}:${f.quic.port}/dns-query#relay&skip-cert-verify=true`],
    expect: (answers, c) => eachSubmittedOnce(answers, c) && c.dualHttp.queries === 1
      && c.socksTarget === routedHost && c.socksUdp === 0 && c.bootstrapEmptyV4A > 0,
  },
  {
    ...preferHttp3, id: 'doh-h3-forced-multiplex',
    nameservers: (f) => [`https://${routedHost}:${f.quic.port}/dns-query#h3=true&skip-cert-verify=true`],
    queries: ['parallel-warm.test', ['parallel-a.test', 'parallel-b.test', 'parallel-c.test']],
    expect: (answers, c) => eachSubmittedOnce(answers, c) && c.quic.length === 4
      && new Set(c.quic.map((r) => r.remote)).size === 1 && c.dualHttp.tcpConnections === 0,
  },
  {
    id: 'doq-retries-retired-carrier', quic: true, defaultNameservers: localBootstrap,
    nameservers: (f) => [`quic://${routedHost}:${f.quic.port}#skip-cert-verify=true`],
    queries: ['warm-carrier.test', 'retire-carrier.test', 'after-carrier.test'],
    expect: (answers, c) => answers.every(http3Answer)
      && c.quic.map((r) => r.qname).join(',') === 'warm-carrier.test.,retire-carrier.test.,retire-carrier.test.,after-carrier.test.'
      && c.quic.every((r) => r.transport === 'doq' && r.id === 0)
      && c.quic[0].remote === c.quic[1].remote
      && c.quic[1].remote !== c.quic[2].remote
      && c.quic[2].remote === c.quic[3].remote,
  },
  {
    ...preferHttp3, id: 'doh-h3-forced-and-tcp-sessions-isolated', preferH3: false,
    policy: (f) => ({ 'forced.test': [`https://${routedHost}:${f.quic.port}/dns-query#h3=true&skip-cert-verify=true`] }),
    queries: ['ordinary.test', 'forced.test', 'again.test'],
    expect: (answers, c) => eachSubmittedOnce(answers, c) && c.dualHttp.queries === 2
      && c.quic.length === 1 && c.quic[0].qname === 'forced.test.',
  },
  {
    ...preferHttp3, id: 'doh-prefer-h3-certificate-rejection', trustCa: true,
    nameservers: (f) => [`https://${routedHost}:${f.quic.port}/dns-query#name-cert-verify=wrong.invalid`],
    expect: ([a], c) => rcodeAnswer(a, 2) && !submissions(c).length,
  },
  {
    ...addressConfig, id: 'dns-address-dual-tcp',
    expect: ([a], c) => routedTcpAnswer(a) && bothFamilies(c) && c.tcpV6 === 1,
  },
  ...['dotV6', 'dohV6', 'h2V6'].map((kind) => ({
    ...addressConfig, id: 'dns-address-dual-' + kind, trustCa: true,
    nameservers: (f) => kind === 'dotV6'
      ? [`tls://${dualSeed}:${f.dotV6.port}#name-cert-verify=localhost`]
      : [`https://${dualSeed}:${f[kind].port}/dns-query#name-cert-verify=localhost`],
    expect: ([a], c) => routedTcpAnswer(a) && bothFamilies(c) && c[kind].queries === 1
      && c[kind].servername === dualSeed && (kind === 'dotV6' || c[kind].authority.startsWith(dualSeed + ':')),
  })),
  {
    ...addressConfig, id: 'dns-address-h2-session-reuse', trustCa: true,
    nameservers: (f) => [`https://${dualSeed}:${f.h2V6.port}/dns-query#name-cert-verify=localhost`],
    queries: ['tcp.test', 'a.test', 'dot.test'],
    expect: (answers, c) => positiveAnswers(answers) && bothFamilies(c) && c.h2V6.queries === 3 && c.h2V6.sessions === 1,
  },
  {
    ...addressConfig, id: 'dns-address-h2-prefer-h3', preferH3: true, trustCa: true,
    nameservers: (f) => [`https://${dualSeed}:${f.h2V6.port}/dns-query#name-cert-verify=localhost`],
    expect: ([a], c) => routedTcpAnswer(a) && bothFamilies(c) && c.h2V6.queries === 1,
  },
  {
    ...addressConfig, id: 'dns-address-reject-certificate', trustCa: true,
    nameservers: (f) => [`https://${dualSeed}:${f.h2V6.port}/dns-query#name-cert-verify=wrong.invalid`],
    expect: ([a], c) => rcodeAnswer(a, 2) && c.h2V6.tcpConnections > 0 && c.h2V6.queries === 0,
  },
  ...['serial', 'concurrent'].map((mode) => ({
    ...addressConfig, id: 'dns-address-ipv4-' + mode, generalIpv6: false, tcpConcurrent: mode === 'concurrent',
    nameservers: (f) => [`tcp://${mode}.multi-a.test:${f.tcp.port}`],
    expect: ([a], c) => routedTcpAnswer(a) && c.bootstrapA === 1 && c.bootstrapAaaa === 0 && c.tcp === 1,
  })),
  {
    ...addressConfig, id: 'dns-address-static-host-list', hosts: { [dualSeed]: "['127.0.0.1', '::1']" },
    expect: ([a], c) => routedTcpAnswer(a) && c.tcpV6 === 1 && c.bootstrap === 0,
  },
  {
    ...addressConfig, id: 'dns-address-udp-truncated',
    nameservers: (f) => [`udp://${dualSeed}:${f.truncatedV4.port}`],
    expect: ([a], c) => routedTcpAnswer(a) && bothFamilies(c) && c.truncatedV4 === 1 && c.tcpV6 === 1,
  },
  ...['global-ipv6-off', 'explicit-direct', 'explicit-rules', 'direct-group'].map((kind) => ({
    ...addressConfig, id: 'dns-address-single-' + kind, generalIpv6: kind !== 'global-ipv6-off',
    groups: [{ name: 'direct-group', type: 'select', proxies: ['DIRECT'] }],
    proxyServerNameservers: udpNameserver,
    nameservers: (f) => [`tcp://${dualSeed}:${f.tcpV6.port}` + ({
      'global-ipv6-off': '', 'explicit-direct': '#DIRECT', 'explicit-rules': '#RULES', 'direct-group': '#direct-group',
    })[kind]],
    ...(kind === 'explicit-direct' ? {
      knownDifference: {
        reason: 'With both families allowed, Billow can reach the same direct DNS upstream over IPv6 when its IPv4 address fails.',
        observed: {
          mihomo: [{ rcode: 2, timeout: false, answers: [] }],
          rust: [{ rcode: 0, timeout: false, answers: ['A:10.0.0.2:60'] }],
        },
      },
    } : {}),
    expect: ([a], c, engine) => {
      const usesBootstrap = c.bootstrapA >= 1
        && (kind === 'global-ipv6-off' ? c.bootstrapAaaa === 0 : c.bootstrapAaaa >= 1)
      if (kind === 'explicit-direct' && engine === 'rust') {
        return usesBootstrap && routedTcpAnswer(a) && c.tcpV6 === 1
      }
      return usesBootstrap && rcodeAnswer(a, 2) && c.tcpV6 === 0
    },
  })),
  ...[
    ['tcp', namedTcp('relay'), (a, c) => routedTcpAnswer(a) && c.tcp === 1],
    ['dot', (f) => [`tls://${routedHost}:${f.dot.port}#relay&name-cert-verify=localhost`],
      (a, c) => routedTcpAnswer(a) && c.dot === 1 && c.dotServername === routedHost],
    ['doh', (f) => [`https://${routedHost}:${f.doh.port}/dns-query#relay&name-cert-verify=localhost`],
      (a, c) => routedTcpAnswer(a) && c.doh === 1 && c.dohServername === routedHost && c.dohAuthority.startsWith(routedHost + ':')],
    ['h2', (f) => [`https://${routedHost}:${f.h2.port}/dns-query#relay&name-cert-verify=localhost`],
      (a, c) => h2Answer(a) && c.h2.queries === 1 && c.h2.servername === routedHost && c.h2.authority.startsWith(routedHost + ':')],
  ].map(([kind, nameservers, received]) => ({
    ...namedStream, id: 'named-stream-remote-name-' + kind, trustCa: true, nameservers,
    expect: ([a], c) => usedRemoteName(c) && received(a, c),
  })),
  {
    ...namedStream, id: 'named-stream-http-connect', nameservers: namedTcp('http-relay'),
    proxies: ['{name: http-relay, type: http, server: 127.0.0.1, port: {{httpProxy}}}'],
    expect: ([a], c) => routedTcpAnswer(a) && c.bootstrapEmptyV4A === 0 && c.httpProxy.connects === 1
      && c.httpProxy.target.startsWith(routedHost + ':') && c.tcp === 1,
  },
  {
    ...namedStream, id: 'named-stream-proxy-endpoint-dns', nameservers: namedTcp('relay'),
    proxies: [packetProxy.replace('127.0.0.1', 'loop.test')], proxyServerNameservers: udpNameserver,
    expect: ([a], c) => routedTcpAnswer(a) && usedRemoteName(c) && c.mainA === 1,
  },
  {
    ...namedStream, id: 'named-stream-policy-overrides-rules', respectRules: true, rules: ['MATCH,REJECT'],
    nameservers: udpNameserver, policy: (f) => ({ 'tcp.test': namedTcp('outer')(f) }),
    groups: [{ name: 'outer', type: 'select', proxies: ['inner'] }, { name: 'inner', type: 'select', proxies: ['relay'] }],
    proxyServerNameservers: udpNameserver,
    expect: ([a], c) => routedTcpAnswer(a) && usedRemoteName(c) && c.main === 0,
  },
  ...['DIRECT', 'local'].map((leaf) => ({
    ...namedStream, id: 'named-stream-local-' + leaf, defaultNameservers: localBootstrap,
    proxies: ['{name: local, type: direct}'], nameservers: namedTcp('choice'),
    groups: [{ name: 'choice', type: 'select', proxies: [leaf] }],
    expect: ([a], c) => routedTcpAnswer(a) && c.bootstrapA === 1 && c.tcp === 1 && c.socks === 0,
  })),
  {
    ...namedStream, id: 'named-stream-selector-switch', defaultNameservers: localBootstrap, nameservers: namedTcp('choice'),
    groups: [{ name: 'choice', type: 'select', proxies: ['relay', 'DIRECT', 'REJECT'] }],
    queries: [['a.test', 'relay'], ['tcp.test', 'DIRECT'], ['dot.test', 'REJECT'], ['doh.test', 'relay']]
      .map(([name, leaf]) => ({ name, type: TYPE.A, selectGroup: { group: 'choice', leaf } })),
    expect: (answers) => answers.length === 4 && answers.every((a, i) =>
      rcodeAnswer(a, [0, 0, 2, 0][i]) && a.route.socks === [1, 1, 1, 2][i]
      && a.route.bootstrap === [0, 1, 1, 1][i] && a.route.tcp === [1, 2, 2, 3][i]),
  },
  {
    ...namedStream, id: 'named-stream-reject-without-bootstrap', nameservers: namedTcp('REJECT'),
    expect: ([a], c) => rcodeAnswer(a, 2) && c.bootstrapEmptyV4A === 0 && c.socks === 0 && c.tcp === 0,
  },
  {
    ...namedStream, id: 'named-stream-reject-certificate', trustCa: true,
    nameservers: (f) => [`https://${routedHost}:${f.h2.port}/dns-query#relay&name-cert-verify=wrong.invalid`],
    expect: ([a], c) => rcodeAnswer(a, 2) && c.bootstrapEmptyV4A === 0 && c.socks > 0
      && c.socksTarget === routedHost && c.h2.queries === 0,
  },
  {
    ...namedStream, id: 'named-stream-truncated-udp', defaultNameservers: localBootstrap,
    nameservers: (f) => [`udp://${routedHost}:${f.tcp.port}#relay`],
    expect: ([a], c) => routedTcpAnswer(a) && c.bootstrapA === 1 && relayedUdp(c) && c.truncated === 1
      && c.socks === 1 && c.socksTarget === routedHost && c.tcp === 1,
  },
  ...[
    ['rules', namedTcp('RULES')],
    ['udp', (f) => [`udp://${routedHost}:${f.main.port}#relay`]],
    ['doq', (f) => [`quic://${routedHost}:${f.quic.port}#relay`]],
    ['h3', (f) => [`https://${routedHost}:${f.quic.port}/dns-query#relay&h3=true`]],
  ].map(([kind, nameservers]) => ({
    ...namedStream, id: 'named-stream-bootstrap-required-' + kind, nameservers, quic: kind === 'doq' || kind === 'h3',
    rules: ['MATCH,relay'], proxyServerNameservers: udpNameserver,
    expect: ([a], c) => rcodeAnswer(a, 2) && c.bootstrapEmptyV4A > 0 && c.socks === 0 && c.socksUdp === 0,
  })),
  ...[false, true].flatMap((routed) => ['reuse', 'flush', 'reload'].map((operation) => ({
    ...bootstrapCache,
    id: 'bootstrap-cache-' + (routed ? 'routed-' : 'direct-') + operation,
    ...(routed && { respectRules: true, proxyServerNameservers: udpNameserver }),
    queries: ['a.test', operation === 'reuse' ? 'tcp.test' : { name: 'a.test', type: TYPE.A, cacheOperation: operation }],
    expect: (answers, c) => positiveAnswers(answers) && c.tcp === 2 && c.bootstrapA === (operation === 'reload' ? 2 : 1),
  }))),
  {
    ...bootstrapCache, id: 'bootstrap-cache-concurrent-questions',
    nameservers: (f) => tcpWithSeed(f, 'slow.seed-cache.test'),
    queries: [['a.test', 'tcp.test', 'public.test']],
    expect: (answers, c) => positiveAnswers(answers) && c.tcp === 3 && c.bootstrapA === 1,
  },
  {
    ...bootstrapCache, id: 'bootstrap-cache-stale-address-then-negative-answer',
    nameservers: (f) => tcpWithSeed(f, 'changing.seed-cache.test'),
    queries: ['a.test', { name: 'tcp.test', type: TYPE.A, delayMs: 1150 },
      { name: 'public.test', type: TYPE.A, delayMs: 350 }], settleMs: 150,
    expect: ([initial, stale, updated], c) => positiveAnswers([initial, stale])
      && rcodeAnswer(updated, 2) && c.bootstrapA === 2 && c.tcp === 2,
  },
  {
    ...bootstrapCache, id: 'bootstrap-cache-negative-soa',
    nameservers: (f) => tcpWithSeed(f, 'negative.seed-cache.test'),
    queries: ['a.test', 'tcp.test'], settleMs: 120,
    expect: (answers, c) => answers.every((a) => rcodeAnswer(a, 2)) && c.bootstrapA === 1 && c.tcp === 0,
  },
  {
    ...bootstrapCache, id: 'bootstrap-cache-disabled-ipv4',
    defaultNameservers: (f) => [`udp://127.0.0.1:${f.bootstrap.port}#disable-ipv4=true`],
    queries: ['a.test'], settleMs: 120,
    expect: ([a], c) => rcodeAnswer(a, 2) && c.bootstrapA === 0 && c.tcp === 0,
  },
  ...[false, true].map((routed) => ({
    ...bootstrapCache, id: 'bootstrap-cache-ipv6-only-' + (routed ? 'routed' : 'direct'),
    generalIpv6: true,
    ...(routed && { respectRules: true, proxyServerNameservers: udpNameserver }),
    nameservers: (f) => [`tcp://v6.seed-cache.test:${f.tcpV6.port}#disable-reuse=true`],
    queries: ['a.test', 'tcp.test'],
    expect: (answers, c) => positiveAnswers(answers) && c.tcpV6 === 2 && c.bootstrapA === 1 && c.bootstrapAaaa === 1,
  })),
  ...[false, true].map((routed) => ({
    ...bootstrapCache, id: 'bootstrap-cache-static-host-' + (routed ? 'routed' : 'direct'),
    useHosts: false, hosts: { 'static-upstream.invalid': 'alias-upstream.invalid', 'alias-upstream.invalid': '127.0.0.1' },
    ...(routed && { respectRules: true, proxyServerNameservers: udpNameserver }),
    nameservers: (f) => tcpWithSeed(f, 'static-upstream.invalid'),
    queries: ['a.test', 'tcp.test'],
    expect: (answers, c) => positiveAnswers(answers) && c.tcp === 2 && c.bootstrap === 0,
  })),
  ...['lru', 'arc'].map((cacheAlgorithm) => ({
    ...bootstrapCache, id: 'bootstrap-cache-eviction-' + cacheAlgorithm, cacheSize: 2, cacheAlgorithm,
    policy: (f) => Object.fromEntries(['a.test', 'tcp.test', 'rule.test', 'public.test', 'only.test']
      .map((name, i) => [name, tcpWithSeed(f, 'aabca'[i] + '.seed-cache.test')])),
    queries: ['a.test', 'tcp.test', 'rule.test', 'public.test', 'only.test'],
    expect: (answers, c) => positiveAnswers(answers) && c.tcp === 5 && c.bootstrapA === (cacheAlgorithm === 'arc' ? 3 : 4),
  })),
  ...['dot', 'h2', 'h3', 'doq'].map((transport) => ({
    ...bootstrapCache, id: 'bootstrap-cache-encrypted-' + transport,
    trustCa: true, quic: transport === 'doq' || transport === 'h3',
    defaultNameservers: (f) => {
      if (transport === 'dot') return [`tls://127.0.0.1:${f.dot.port}#skip-cert-verify=true`]
      if (transport === 'h2') return [`https://127.0.0.1:${f.h2.port}/dns-query#skip-cert-verify=true`]
      if (transport === 'h3') return [`https://127.0.0.1:${f.quic.port}/dns-query#h3=true&skip-cert-verify=true`]
      return [`quic://127.0.0.1:${f.quic.port}#skip-cert-verify=true`]
    },
    queries: ['a.test', 'tcp.test'],
    expect: (answers, c) => positiveAnswers(answers) && c.tcp === 2
      && (transport === 'dot' ? c.dot : transport === 'h2' ? c.h2.queries
        : c.quic.filter((r) => r.transport === transport && r.qname === routedHost + '.').length) === 1,
  })),
  evictionCase('arc-scan', 'arc', 2, 'aabca', [1, 1, 2, 3, 1]),
  ...[['lru', 'lru'], ['default', undefined], ['uppercase', 'ARC'], ['unknown', 'other'],
    ['null', null], ['boolean', true]]
    .map(([label, algorithm]) => evictionCase(label + '-scan', algorithm, 2, 'aabca', [1, 1, 2, 3, 4])),
  evictionCase('arc-capacity-one', 'arc', 1, 'aababb', [1, 1, 2, 3, 4, 4]),
  evictionCase('arc-default-size', 'arc', 0, 'aabca', [1, 1, 2, 3, 1]),
  evictionCase('arc-changing-working-set', 'arc', 3, 'aabbcdbacebdfbacdeab', [1, 1, 2, 2, 3, 4, 2, 1, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
  {
    id: 'dns-eviction-arc-negative-after-history-hit', cacheSize: 2, cacheAlgorithm: 'arc',
    nameservers: (f) => [`udp://127.0.0.1:${f.recovery.port}`],
    queries: [...'aabcbabc'].map((key) => key + '.negative.eviction.test'),
    expect: (answers, c) => c.recovery === 7 && answers.every((a, i) => {
      const receipt = [1, 1, 2, 3, null, 5, 6, 7][i]
      return receipt === null ? rcodeAnswer(a, 3)
        : rcodeAnswer(a, 0) && a.answers[0]?.ip === '192.0.2.' + receipt
    }),
  },
  ...['direct', 'proxy'].flatMap((role) => [false, true].map((dedicated) => ({
    id: 'dns-cache-' + role + (dedicated ? '-own-capacity' : '-shares-main'),
    cacheAlgorithm: 'arc', cacheSize: 1, generalIpv6: false, ipv6: false, nameservers: udpNameserver,
    normalizeTtl: (ttl) => ttl > 0 && ttl < 60 ? 'cached' : ttl,
    ...(dedicated && { [role === 'direct' ? 'directNameservers' : 'proxyServerNameservers']:
      (f) => [`udp://127.0.0.1:${f.recovery.port}`] }),
    ...(role === 'proxy' && {
      proxies: ['{name: LOCAL, type: socks5, server: loop.test, port: {{socks}}, ip-version: ipv4}'],
      rules: ['MATCH,LOCAL'],
    }),
    queries: [dedicated ? 'real.test' : 'loop.test', { connectHost: role === 'direct' ? 'loop.test' : '127.0.0.1' },
      { connectHost: role === 'direct' ? 'loop.test' : '127.0.0.1' }, dedicated ? 'real.test' : 'loop.test'],
    expect: (answers, c) => answers.every((a) => rcodeAnswer(a, 0) && a.answers[0]?.ip === '127.0.0.1')
      && answers[0].answers[0].ttl === 60 && answers[1].answers[0].ttl < 60
      && c.echoes === 2 && c.mainA === 1 && c.recoveryA === (dedicated ? 1 : 0)
      && c.socks === (role === 'proxy' ? 2 : 0),
  }))),
  ...['lru', 'arc'].map((algorithm) => ({
    id: 'dns-stale-refresh-' + algorithm, cacheAlgorithm: algorithm,
    nameservers: (f) => [`udp://127.0.0.1:${f.recovery.port}`],
    queries: ['stale.test', { name: 'stale.test', type: TYPE.A, delayMs: 1150 },
      { name: 'stale.test', type: TYPE.A, delayMs: 350 }],
    expect: ([first, stale, refreshed], c) => first.answers[0]?.ip === '192.0.2.71'
      && stale.answers[0]?.ip === '192.0.2.71' && stale.answers[0]?.ttl === 1
      && refreshed.answers[0]?.ip === '192.0.2.72' && c.recovery === 2,
  })),
  {
    id: 'dns-stale-answer-survives-failed-refresh',
    nameservers: (f) => [`udp://127.0.0.1:${f.recovery.port}`],
    queries: ['offline.test', { name: 'offline.test', type: TYPE.A, delayMs: 1150 },
      { name: 'offline.test', type: TYPE.A, delayMs: 200 }], settleMs: 200,
    expect: (answers, c) => answers.every((a) => a.answers[0]?.ip === '192.0.2.71' && a.answers[0]?.ttl === 1)
      && c.recovery === 5,
  },
  {
    id: 'dns-acme-txt-bypasses-cache',
    nameservers: (f) => [`udp://127.0.0.1:${f.recovery.port}`],
    queries: Array(2).fill({ name: '_acme-challenge.parity.test', type: TYPE.TXT }),
    expect: ([first, second], c) => first.answers[0]?.text === 'proof-1'
      && second.answers[0]?.text === 'proof-2' && c.recovery === 2,
  },
  {
    id: 'dns-single-failure-retries-without-client',
    nameservers: (f) => [`udp://127.0.0.1:${f.recovery.port}`], queries: ['failure.test'],
    settleMs: 250,
    expect: ([a], c) => rcodeAnswer(a, 2) && c.recovery === 2,
  },
  {
    id: 'dns-retry-warms-cache-after-servfail',
    nameservers: (f) => [`udp://127.0.0.1:${f.recovery.port}`],
    queries: ['recovers.test', { name: 'recovers.test', type: TYPE.A, delayMs: 250 }],
    expect: ([first, next], c) => rcodeAnswer(first, 2) && next.answers[0]?.ip === '192.0.2.70'
      && c.beforeDelayedQuery === 2 && c.recovery === 2,
  },
  {
    id: 'dns-client-joins-inflight-retry',
    nameservers: (f) => [`udp://127.0.0.1:${f.recovery.port}`],
    queries: ['join.test', { name: 'join.test', type: TYPE.A, delayMs: 60 }],
    expect: ([first, next], c) => rcodeAnswer(first, 2) && next.answers[0]?.ip === '192.0.2.70'
      && c.beforeDelayedQuery === 2 && c.recovery === 2,
  },
  {
    id: 'dns-shared-failure-suppresses-retry',
    nameservers: (f) => [`udp://127.0.0.1:${f.recovery.port}`],
    queries: [['shared-failure.test', 'shared-failure.test', 'shared-failure.test']], settleMs: 250,
    expect: (answers, c) => answers.every((a) => rcodeAnswer(a, 2)) && c.recovery === 1,
  },
  {
    id: 'dns-negative-answer-does-not-retry',
    nameservers: (f) => [`udp://127.0.0.1:${f.recovery.port}`], queries: ['negative.test'], settleMs: 250,
    expect: ([a], c) => rcodeAnswer(a, 3) && c.recovery === 1,
  },

  {
    id: 'doh-http1-fallback-finishes-framed-body',
    nameservers: (f) => [`https://127.0.0.1:${f.doh.port}/dns-query#skip-cert-verify=true`],
    queries: ['keep-open-length.test', 'keep-open-chunked.test'],
    expect: (answers, c) => answers.every((a) => a.answers[0]?.ip === '192.0.2.61') && c.doh === 2,
  },
  {
    ...h2Config, id: 'doh-h2-negotiates-and-multiplexes',
    queries: ['warm.test', ['parallel-a.test', 'parallel-b.test', 'parallel-c.test']],
    expect: (answers, c) => answers.every(h2Answer) && c.h2.queries === 4 && c.h2.sessions === 1
      && c.h2.maxActive === 3 && c.h2.alpn === 'h2' && c.h2.id === 0 && c.h2.servername === routedHost
      && c.h2.authority.startsWith(routedHost + ':'),
  },
  {
    ...h2Config, id: 'doh-h2-routed-domain', respectRules: true, proxyServerNameservers: localBootstrap,
    proxies: [socksProxy], rules: [`DOMAIN,${routedHost},RULES`, 'MATCH,REJECT'], queries: ['routed.test'],
    expect: ([a], c) => h2Answer(a) && c.socks === 1 && c.socksTarget === routedHost && c.h2.queries === 1,
  },
  {
    ...h2Config, id: 'doh-h2-isolates-certificate-policy', queries: ['warm.test', 'denied.test', 'after.test'],
    policy: (f) => ({ 'denied.test': [`https://${routedHost}:${f.h2.port}/dns-query#skip-cert-verify=true&name-cert-verify=wrong.invalid`] }),
    expect: ([first, denied, last], c) => h2Answer(first) && rcodeAnswer(denied, 2) && h2Answer(last)
      && c.h2.queries === 2 && c.h2.sessions === 1,
  },
  {
    ...h2Config, id: 'doh-h2-status-and-transaction-id', queries: ['unavailable.test', 'wrong-response-id.test', 'after.test'],
    expect: ([badStatus, badId, good], c) => rcodeAnswer(badStatus, 2) && rcodeAnswer(badId, 2)
      && h2Answer(good) && c.h2.unavailable >= 1 && c.h2.wrongId >= 1 && c.h2.sessions >= 3 && c.h2.id === 0,
  },
  {
    ...h2Config, id: 'doh-h2-reconnects-after-goaway', queries: ['goaway.test', 'after.test'],
    expect: (answers, c) => answers.every(h2Answer) && c.h2.queries === 2 && c.h2.sessions === 2,
  },
  {
    ...h2Config, id: 'doh-h2-bootstrap-restores-id',
    nameservers: (f) => [`tcp://${routedHost}:${f.tcp.port}`],
    defaultNameservers: (f) => [`https://127.0.0.1:${f.h2.port}/dns-query#name-cert-verify=localhost`],
    queries: ['tcp.test'],
    expect: ([a], c) => routedTcpAnswer(a) && c.tcp > 0 && c.h2.queries > 0 && c.h2.id === 0,
  },
  {
    ...packetConfig, id: 'udp-dns-domain-inner-relay',
    rules: [`AND,((IN-TYPE,INNER),(DOMAIN,${routedHost}),(NETWORK,UDP)),relay`, 'MATCH,REJECT'],
    expect: ([a], c) => routedTcpAnswer(a) && relayedUdp(c) && c.main > 0 && c.bootstrap > 0,
  },
  {
    ...packetConfig, id: 'udp-dns-policy-named-group', respectRules: false, nameservers: () => ['rcode://refused'],
    policy: (f) => ({ 'tcp.test': [`udp://${routedHost}:${f.main.port}#packet-group`] }),
    groups: [{ name: 'packet-group', type: 'select', proxies: ['relay'] }],
    rules: ['MATCH,REJECT'],
    expect: ([a], c) => routedTcpAnswer(a) && relayedUdp(c) && c.main > 0,
  },
  {
    ...packetConfig, id: 'udp-dns-explicit-rules',
    respectRules: false, nameservers: (f) => [`udp://${routedHost}:${f.main.port}#RULES`],
    rules: ['NETWORK,UDP,relay', 'MATCH,REJECT'],
    expect: ([a], c) => routedTcpAnswer(a) && relayedUdp(c),
  },
  ...['direct', 'reject', 'mode-direct', 'skip-tcp-only', 'forced-tcp-only'].map((kind) => ({
    ...packetConfig, id: 'udp-dns-' + kind,
    mode: kind === 'mode-direct' ? 'direct' : 'rule',
    nameservers: (f) => [`udp://127.0.0.1:${f.main.port}` + ({ direct: '#DIRECT', 'forced-tcp-only': '#tcp-only' }[kind] ?? '')],
    proxies: [packetProxy, '{name: tcp-only, type: socks5, server: 127.0.0.1, port: {{socks}}, udp: false}'],
    rules: kind === 'skip-tcp-only' ? ['NETWORK,UDP,tcp-only', 'MATCH,relay'] : ['MATCH,REJECT'],
    expect: ([a], c) => ['reject', 'forced-tcp-only'].includes(kind)
      ? rcodeAnswer(a, 2) && c.main === 0 && c.socksUdp === 0
      : routedTcpAnswer(a) && c.main > 0 && (kind === 'skip-tcp-only' ? relayedUdp(c) : c.socksUdp === 0),
  })),
  ...['DIRECT', 'REJECT', 'relay'].map((action) => ({
    ...packetConfig, id: 'udp-dns-truncated-tcp-' + action.toLowerCase(),
    nameservers: (f) => [`udp://${routedHost}:${f.tcp.port}`],
    rules: ['NETWORK,UDP,relay', `NETWORK,TCP,${action}`, 'MATCH,REJECT'],
    expect: ([a], c) => relayedUdp(c) && c.truncated > 0 && (action === 'REJECT'
      ? rcodeAnswer(a, 2) && c.tcp === 0 && c.socks === 0
      : routedTcpAnswer(a) && c.tcp > 0 && (action === 'DIRECT' ? c.socks === 0 : c.socks > 0 && c.socksTarget === routedHost)),
  })),
  {
    ...packetConfig, id: 'udp-dns-stray-id-before-answer',
    nameservers: (f) => [`udp://127.0.0.1:${f.stray.port}`],
    rules: ['NETWORK,UDP,relay', 'MATCH,REJECT'],
    expect: ([a], c) => routedTcpAnswer(a) && relayedUdp(c) && c.tcp === 0,
  },
  ...['doq', 'h3'].flatMap((transport) => ['allow-name-reject-ip', 'reject-name-relay-ip'].map((kind) => ({
    ...packetConfig, id: transport + '-dns-' + kind, quic: true, trustCa: true,
    nameservers: (f) => [quicNameserver(f, transport, 'localhost')],
    rules: kind === 'allow-name-reject-ip'
      ? [`DOMAIN,${routedHost},DIRECT`, 'MATCH,REJECT']
      : [`DOMAIN,${routedHost},REJECT`, 'MATCH,relay'],
    queries: ['encrypted.test'],
    expect: ([a], c) => kind === 'allow-name-reject-ip'
      ? rcodeAnswer(a, 2) && !c.quic.length && c.socksUdp === 0
      : a.answers[0]?.ip === '192.0.2.53' && relayedUdp(c)
        && c.quic.some((r) => r.transport === transport && r.sni === routedHost && r.id === 0),
  }))),
  ...['doq', 'h3'].map((transport) => ({
    ...packetConfig, id: transport + '-dns-rule-relay', quic: true, trustCa: true,
    nameservers: (f) => [quicNameserver(f, transport, 'localhost')],
    rules: ['NETWORK,UDP,relay', 'MATCH,REJECT'], queries: ['encrypted.test'],
    expect: ([a], c) => a.answers[0]?.ip === '192.0.2.53' && relayedUdp(c)
      && c.quic.some((r) => r.transport === transport && r.sni === routedHost && r.id === 0),
  })),
  {
    id: 'nameserver-policy-negated-geosite-and-attributes',
    geosite: true,
    nameservers: udpNameserver,
    policy: () => ({
      'geosite:CN@absent': ['rcode://server_failure'],
      'geosite:!CN@local@keep': ['rcode://refused'],
    }),
    queries: ['a.test', 'filtered.test', 'only.test'],
    expect: ([included, partial, outside]) => included.answers[0]?.ip === '1.2.3.4'
      && rcodeAnswer(partial, 5) && rcodeAnswer(outside, 5),
  },
  {
    id: 'fallback-negated-geosite',
    geosite: true,
    nameservers: udpNameserver,
    fallback: (fixtures) => [`udp://127.0.0.1:${fixtures.fallback.port}`],
    fallbackLazy: true,
    fallbackFilter: { geoip: false, geosite: ['!CN'] },
    queries: ['filtered.test', 'only.test'],
    expect: ([included, outside], counts) => included.answers[0]?.ip === '1.1.1.1'
      && outside.answers[0]?.ip === '6.6.6.6' && counts.main === 1 && counts.fallback === 1,
  },
  ...['blacklist', 'whitelist'].map((mode) => ({
    id: `fake-ip-${mode}-geosite-and-rule-providers`,
    geosite: true,
    nameservers: udpNameserver,
    enhancedMode: 'fake-ip',
    fakeIpMode: mode,
    fakeIpFilter: ['GEOSITE:CN@local@keep,CN@absent', 'RULE-SET:Classical,Domains'],
    providers: {
      Classical: { type: 'inline', behavior: 'classical', payload: ['DOMAIN-SUFFIX,policy.test', 'IP-CIDR,0.0.0.0/0'] },
      Domains: { type: 'inline', behavior: 'domain', payload: ['real.test'] },
    },
    queries: ['a.test', 'deep.policy.test', 'real.test', 'only.test', 'filtered.test'],
    expect: (answers) => answers.every((answer, i) => {
      const synthetic = mode === 'whitelist' ? i < 3 : i >= 3
      return synthetic ? answer.answers[0]?.ip?.startsWith('198.18.')
        : answer.answers[0]?.ip === ['1.2.3.4', '10.0.0.1', '127.0.0.1', '9.9.9.9', '1.1.1.1'][i]
    }),
  })),
  {
    id: 'fake-ip-filter-rule-routes-real-and-synthetic-answers',
    nameservers: udpNameserver,
    enhancedMode: 'fake-ip',
    fakeIpMode: 'rule',
    fakeIpFilter: ['DOMAIN,a.test,real-ip', 'MATCH,fake-ip'],
    queries: ['a.test', 'only.test'],
    expect: ([real, synthetic], counts) => real.answers[0]?.ip === '1.2.3.4'
      && synthetic.answers[0]?.ip?.startsWith('198.18.') && counts.main === 1,
  },
  ...[['domain', 'localsites'], ['classical', 'LocalSites']].map(([behavior, name]) => ({
    id: `nameserver-policy-live-${behavior}-provider`,
    nameservers: udpNameserver,
    providers: { [name]: { type: 'file', behavior, format: 'text', path: 'policy.txt' } },
    policy: () => ({ [`RULE-SET:${name}`]: ['rcode://refused'] }),
    providerUpdate: {
      name,
      initial: behavior === 'domain' ? '+.policy.test' : 'DOMAIN-SUFFIX,policy.test',
      next: behavior === 'domain' ? 'only.test' : 'DOMAIN,only.test',
      before: 'deep.policy.test',
    },
    queries: ['policy.test', 'deep.policy.test', 'only.test'],
    expect: ([before, removed, added]) => rcodeAnswer(before, 5)
      && removed.answers[0]?.ip === '10.0.0.1' && rcodeAnswer(added, 5),
  })),
  {
    id: 'fake-ip-filter-rejects-ipcidr-provider',
    nameservers: udpNameserver,
    enhancedMode: 'fake-ip',
    fakeIpFilter: ['rule-set:Nets'],
    providers: { Nets: { type: 'inline', behavior: 'ipcidr', payload: ['192.0.2.0/24'] } },
    rejectConfig: /ipcidr/i,
  },
  {
    id: 'a-record-udp',
    nameservers: udpNameserver,
    queries: ['a.test'],
    expect: (answers) => answers[0]?.rcode === 0 && answers[0]?.answers?.[0]?.ip === '1.2.3.4' && answers[0]?.answers?.[0]?.ttl === 60,
  },
  {
    id: 'nxdomain',
    nameservers: udpNameserver,
    queries: ['absent.test'],
    expect: (answers) => answers[0]?.rcode === 3 && (answers[0]?.answers?.length ?? 0) === 0,
  },
  {
    id: 'tcp-upstream',
    nameservers: tcpNameserver,
    queries: ['tcp.test'],
    expect: (answers) => answers[0]?.answers?.[0]?.ip === '10.0.0.2',
  },
  {
    id: 'main-nameserver-omitted',
    // Exercise startup with the pinned defaults without contacting them.
    policy: () => ({ 'default-check.probe.invalid': ['rcode://name_error'] }),
    queries: ['default-check.probe.invalid'],
    expect: ([answer]) => rcodeAnswer(answer, 3) && answer.answers.length === 0,
  },
  {
    id: 'main-nameserver-empty-enabled',
    nameservers: () => [],
    rejectConfig: /nameserver cannot be empty/i,
  },
  {
    id: 'main-nameserver-empty-disabled',
    dnsEnabled: false,
    nameservers: () => [],
    connect: '127.0.0.1',
  },
  {
    id: 'nameserver-policy',
    nameservers: udpNameserver,
    policy: (fixtures) => ({ '+.policy.test': [`udp://127.0.0.1:${fixtures.policy.port}`] }),
    queries: ['policy.test', 'deep.policy.test', 'a.test'],
    expect: (answers) => answers[0]?.answers?.[0]?.ip === '10.0.0.3'
      && answers[1]?.answers?.[0]?.ip === '10.0.0.3'
      && answers[2]?.answers?.[0]?.ip === '1.2.3.4',
  },
  {
    id: 'rcode-nameserver-policy',
    nameservers: () => ['rcode://refused'],
    policy: () => ({
      'success.test': ['rcode://success'],
      'formerr.test': ['rcode://format_error'],
      'servfail.test': ['rcode://server_failure'],
      'nxdomain.test': ['rcode://name_error'],
      'notimp.test': ['rcode://not_implemented'],
    }),
    hosts: { 'alias.test': 'servfail.test' },
    queries: ['success.test', 'formerr.test', 'servfail.test', 'nxdomain.test', 'notimp.test', 'outside.test',
      { name: 'outside.test', type: TYPE.TXT }, { name: 'outside.test', type: TYPE.SOA }, 'alias.test'],
    expect: (answers) => [0, 1, 2, 3, 4, 5, 5, 5].every((code, index) => rcodeAnswer(answers[index], code)
      && answers[index].answers.length === 0)
      && rcodeAnswer(answers[8], 2)
      && answers[8].answers.length === 1
      && answers[8].answers[0]?.type === 'CNAME'
      && answers[8].answers[0]?.ip === 'servfail.test',
  },
  {
    id: 'rcode-first-bare-upstream',
    nameservers: (fixtures) => [...udpNameserver(fixtures), 'rcode://refused', 'rcode://success'],
    queries: ['a.test'],
    expect: ([answer]) => rcodeAnswer(answer, 5) && answer.answers.length === 0,
  },
  {
    id: 'rcode-wrapped-refused-race',
    nameservers: (fixtures) => [...udpNameserver(fixtures), 'rcode://refused#disable-ipv6=true'],
    queries: ['a.test'],
    expect: ([answer]) => rcodeAnswer(answer, 0) && answer.answers[0]?.ip === '1.2.3.4',
  },
  {
    id: 'rcode-wrapped-refused-sole',
    nameservers: () => ['rcode://refused#disable-ipv6=true'],
    policy: () => ({ 'filtered.test': ['rcode://refused#disable-ipv4=true'] }),
    queries: ['a.test', { name: 'a.test', type: TYPE.TXT }, 'filtered.test'],
    expect: (answers) => [2, 2, 0].every((code, index) => rcodeAnswer(answers[index], code)
      && answers[index].answers.length === 0),
  },
  {
    id: 'rcode-fallback-from-empty-main',
    nameservers: () => ['rcode://refused'],
    fallback: udpNameserver,
    fallbackFilter: { geoip: false },
    queries: ['a.test'],
    expect: ([answer]) => rcodeAnswer(answer, 0) && answer.answers[0]?.ip === '1.2.3.4',
  },
  {
    id: 'rcode-fallback-domain',
    nameservers: udpNameserver,
    fallback: () => ['rcode://name_error'],
    fallbackFilter: { geoip: false, domain: ['a.test'] },
    queries: ['a.test'],
    expect: ([answer]) => rcodeAnswer(answer, 3) && answer.answers.length === 0,
  },
  {
    id: 'rcode-invalid-config',
    nameservers: () => ['rcode://unexpected'],
    rejectConfig: /unsupported RCode type: unexpected/,
  },
  {
    id: 'edns-client-subnet-override',
    inspectEdns: true,
    nameservers: (f) => [`udp://127.0.0.1:${f.edns.port}`],
    policy: (f) => {
      const upstream = `udp://127.0.0.1:${f.edns.port}`
      return {
        'default.test': [`${upstream}#ecs=192.0.2.23/25`],
        'append.test': [`${upstream}#ecs=192.0.2.23/25&ecs-override=false`],
        'override.test': [`${upstream}#ecs=192.0.2.23/25&ecs-override=true`],
        'v6-override.test': [`${upstream}#ecs=2001:db8:affe:1234::/57&ecs-override=true`],
        'bare.test': [`${upstream}#ecs=192.0.2.23/25`],
        'invalid.test': [`${upstream}#ecs=invalid&ecs-override=true`],
        'empty.test': [`${upstream}#ecs=`],
      }
    },
    queries: [
      { name: 'plain.test', opt: optRecord(Buffer.from('0008000700011800cb0071', 'hex')) },
      { name: 'plain.test', opt: optRecord(Buffer.from('0008000700011800c63364', 'hex'), 1400, 0) },
      { name: 'default.test', opt: optRecord(Buffer.from('000c00030000000008000700011800cb0071', 'hex')) },
      { name: 'append.test', opt: optRecord(Buffer.from('000c0003000000', 'hex')) },
      { name: 'override.test', opt: optRecord(Buffer.from('0008000b0002380020010db8abcd12000c0003000000', 'hex')) },
      { name: 'v6-override.test', opt: optRecord(Buffer.from('0008000700011800cb0071', 'hex')) },
      'bare.test',
      { name: 'invalid.test', opt: optRecord(Buffer.from('0008000700011800cb0071', 'hex')) },
      'empty.test',
    ],
    normalizeTtl: (ttl) => Math.ceil(ttl / 5),
    expect: (answers, counters) => answers.every((answer, index) => {
      const replyOpt = optRecord(Buffer.alloc(0), 1232, index === 1 ? 0 : 0x8000).toString('hex')
      return rcodeAnswer(answer, 0) && answer.answers[0]?.ip === '192.0.2.53'
        && ([6, 8].includes(index) || answer.replyOpt === replyOpt)
    }) && JSON.stringify(counters.edns) === JSON.stringify([
      '000029057800008000000b0008000700011800cb0071',
      '0000290578000080000012000c00030000000008000700011800cb0071',
      '0000290578000080000013000c00030000000008000800011900c0000200',
      '00002905780000800000130008000800011900c0000200000c0003000000',
      '00002905780000800000100008000c0002390020010db8affe1200',
      '000029000000000000000c0008000800011900c0000200',
      '000029057800008000000b0008000700011800cb0071',
      '',
    ]),
  },
  {
    id: 'rcode-url-parameters',
    nameservers: () => ['RCODE://user:p%40ss@refused/path%20part?ignored=%zz'],
    policy: () => ({
      'unknown.test': ['rcode://refused#disable-qtype-65530=true'],
      'known.test': ['rcode://refused#disable-qtype-6=true'],
      'zonemd.test': ['rcode://refused#disable-qtype-63=true'],
      'encoded-type.test': ['rcode://refused#%64isable-ipv4%3Dtrue'],
      'invalid-ecs.test': ['rcode://refused#ecs=invalid'],
      'encoded-ecs.test': ['rcode://refused#ecs=1.2.3.4%2F24'],
    }),
    queries: ['outside.test', 'unknown.test', 'known.test', { name: 'known.test', type: TYPE.SOA },
      'zonemd.test', { name: 'zonemd.test', type: TYPE.ZONEMD }, 'encoded-type.test', 'invalid-ecs.test', 'encoded-ecs.test'],
    expect: (answers) => [5, 5, 2, 0, 2, 0, 0, 5, 2].every((code, index) => rcodeAnswer(answers[index], code)
      && answers[index].answers.length === 0),
  },
  {
    id: 'rcode-invalid-url-escape',
    nameservers: () => ['rcode://refused/%zz'],
    rejectConfig: /URL escape/,
  },
  {
    id: 'fallback-ipcidr',
    nameservers: udpNameserver,
    fallback: (fixtures) => [`udp://127.0.0.1:${fixtures.fallback.port}`],
    fallbackFilter: { geoip: false, ipcidr: ['1.0.0.0/8'], domain: ['+.only.test'] },
    queries: ['filtered.test', 'public.test', 'only.test'],
    expect: (answers) => answers[0]?.answers?.[0]?.ip === '7.7.7.7'
      && answers[1]?.answers?.[0]?.ip === '8.8.8.8'
      && answers[2]?.answers?.[0]?.ip === '6.6.6.6',
  },
  {
    // T22-A2: `!` in fallback-filter.geoip-code must not be dropped. The
    // filter is inverted by the resolver, so `zz` falls back for a non-zz
    // address and `!zz` for a zz one (pinned `LoadGeoIPMatcher` + `MatchIp`).
    id: 'fallback-geoip-code',
    geodata: true,
    nameservers: udpNameserver,
    fallback: (fixtures) => [`udp://127.0.0.1:${fixtures.fallback.port}`],
    fallbackFilter: { geoip: true, 'geoip-code': 'zz' },
    queries: ['geoip-zz.test', 'geoip-other.test'],
    expect: (answers) => answers[0]?.answers?.[0]?.ip === '1.2.3.4'
      && answers[1]?.answers?.[0]?.ip === '6.6.6.6',
  },
  {
    id: 'fallback-geoip-code-negated',
    geodata: true,
    nameservers: udpNameserver,
    fallback: (fixtures) => [`udp://127.0.0.1:${fixtures.fallback.port}`],
    fallbackFilter: { geoip: true, 'geoip-code': '!zz' },
    queries: ['geoip-zz.test', 'geoip-other.test'],
    expect: (answers) => answers[0]?.answers?.[0]?.ip === '7.7.7.7'
      && answers[1]?.answers?.[0]?.ip === '8.8.8.8',
  },
  {
    id: 'hosts-answer',
    hosts: { 'host-only.test': '1.2.3.4' },
    nameservers: udpNameserver,
    queries: ['host-only.test'],
    expect: (answers) => answers[0]?.answers?.[0]?.ip === '1.2.3.4' && answers[0]?.answers?.[0]?.ttl === 10,
  },
  {
    id: 'use-hosts-false',
    hosts: { 'host-only.test': '1.2.3.4' },
    useHosts: false,
    nameservers: udpNameserver,
    queries: ['host-only.test'],
    expect: (answers) => answers[0]?.answers?.[0]?.ip === '5.5.5.5',
  },
  {
    // T22-A2: the enhancer mutex was locked twice on this path, so a hosts
    // query in redir-host/fake-ip wedged the whole listener. All three queries
    // must answer, the last proving the listener is still serving.
    id: 'hosts-redir-host',
    enhancedMode: 'redir-host',
    hosts: { 'host-only.test': '1.2.3.4' },
    nameservers: udpNameserver,
    queries: ['localhost', 'host-only.test', 'a.test'],
    expect: (answers) => answers[0]?.answers?.[0]?.ip === '127.0.0.1'
      && answers[0]?.answers?.[0]?.ttl === 10
      && answers[1]?.answers?.[0]?.ip === '1.2.3.4'
      && answers[2]?.answers?.[0]?.ip === '1.2.3.4',
  },
  {
    id: 'hosts-fake-ip',
    enhancedMode: 'fake-ip',
    hosts: { 'host-only.test': '1.2.3.4' },
    fakeIpFilter: ['real.test'],
    nameservers: udpNameserver,
    queries: ['localhost', 'host-only.test', 'fake.test'],
    expect: (answers) => answers[0]?.answers?.[0]?.ip === '127.0.0.1'
      && answers[0]?.answers?.[0]?.ttl === 10
      && answers[1]?.answers?.[0]?.ip === '1.2.3.4'
      && answers[2]?.answers?.[0]?.ip === '198.18.0.4',
  },
  {
    // Domain-valued hosts: pinned replaces the question name, resolves the
    // target and prepends a CNAME (TTL 10), so the alias is not delegated.
    id: 'hosts-domain-alias',
    hosts: { 'alias.test': 'alias-target.test' },
    nameservers: udpNameserver,
    queries: ['alias.test'],
    expect: (answers) => answers[0]?.rcode === 0
      && answers[0]?.answers?.[0]?.type === 'CNAME'
      && answers[0]?.answers?.[0]?.ip === 'alias-target.test'
      && answers[0]?.answers?.[0]?.ttl === 10
      && answers[0]?.answers?.[1]?.type === 'A'
      && answers[0]?.answers?.[1]?.ip === '9.9.9.9',
  },
  {
    id: 'hosts-domain-servfail-no-cname',
    // T22-A2 review: pinned `withHosts` sets Id/Question and prepends the
    // CNAME only when the inner exchange returns `err == nil`; a transport
    // failure becomes an empty SERVFAIL reply (`server.go`). The candidate used
    // to prepend a CNAME to its SERVFAIL message.
    hosts: { 'alias.test': 'dead-target.test' },
    nameservers: (fixtures) => [`udp://127.0.0.1:${fixtures.silent.port}`],
    queries: ['alias.test'],
    queryTimeoutMs: 12000,
    expect: (answers) => answers[0]?.rcode === 2 && (answers[0]?.answers?.length ?? 0) === 0,
  },
  mmdbFallbackCase('fallback-geoip-code-mmdb-positive', 'AU', '1.1.1.1', 1),
  mmdbFallbackCase('fallback-geoip-code-mmdb-negated', '!aU', '192.0.2.20', 2),
  mmdbFallbackCase('fallback-geoip-code-mmdb-lan', 'lan', '192.0.2.20', 2),
  // The route's GEOIP rule also loads Country.mmdb before evaluating !lan.
  mmdbFallbackCase('fallback-geoip-code-mmdb-negated-lan', '!lan', '192.0.2.20', 2,
    ['GEOIP,AU,DIRECT,no-resolve', 'MATCH,DIRECT']),
  {
    id: 'fake-ip',
    enhancedMode: 'fake-ip',
    fakeIpFilter: ['real.test'],
    nameservers: udpNameserver,
    queries: ['fake.test', 'fake.test', 'other.test', 'real.test'],
    expect: (answers) => answers[0]?.answers?.[0]?.ip === '198.18.0.4'
      && answers[0]?.answers?.[0]?.ttl === 3
      && answers[1]?.answers?.[0]?.ip === '198.18.0.4'
      && answers[2]?.answers?.[0]?.ip === '198.18.0.5'
      && answers[3]?.answers?.[0]?.ip === '127.0.0.1',
  },
  {
    id: 'ipv6-disabled-aaaa',
    nameservers: udpNameserver,
    ipv6: false,
    queries: [{ name: 'v6.test', type: TYPE.AAAA }],
    expect: (answers) => answers[0]?.rcode === 0 && (answers[0]?.answers?.length ?? 0) === 0,
  },
  {
    id: 'dot-upstream',
    nameservers: (fixtures) => [`tls://127.0.0.1:${fixtures.dot.port}#skip-cert-verify=true`],
    queries: ['dot.test'],
    expect: (answers) => answers[0]?.answers?.[0]?.ip === '10.2.0.1',
  },
  {
    id: 'doh-upstream',
    nameservers: (fixtures) => [`https://127.0.0.1:${fixtures.doh.port}/dns-query#skip-cert-verify=true`],
    queries: ['doh.test'],
    expect: (answers) => answers[0]?.answers?.[0]?.ip === '10.2.0.2',
  },
  {
    id: 'dot-verify-name-preserves-sni',
    trustCa: true,
    nameservers: (f) => [`tls://${routedHost}:${f.dot.port}#name-cert-verify=local%68ost`],
    defaultNameservers: localBootstrap,
    queries: ['dot.test'],
    expect: ([a], c) => a.answers[0]?.ip === '10.2.0.1' && c.dotServername === routedHost,
  },
  {
    id: 'doh-verify-ip-preserves-authority',
    trustCa: true,
    nameservers: (f) => [`https://${routedHost}:${f.doh.port}/dns-query#name-cert-verify=127.0.0.1`],
    defaultNameservers: localBootstrap,
    queries: ['doh.test'],
    expect: ([a], c) => a.answers[0]?.ip === '10.2.0.2' && c.dohServername === routedHost
      && c.dohAuthority.startsWith(`${routedHost}:`),
  },
  {
    id: 'dot-pooled-stream-keeps-verification-name',
    trustCa: true,
    nameservers: (f) => [`tls://127.0.0.1:${f.dot.port}#skip-cert-verify=true&name-cert-verify=localhost`],
    policy: (f) => ({ 'only.test': [`tls://127.0.0.1:${f.dot.port}#skip-cert-verify=true&name-cert-verify=wrong.invalid`] }),
    queries: ['dot.test', 'only.test', 'a.test'],
    expect: ([first, denied, last], c) => first.answers[0]?.ip === '10.2.0.1'
      && denied.rcode === 2 && !denied.answers.length && last.answers[0]?.ip === '1.2.3.4' && c.dot === 2,
  },
  {
    id: 'doh-verify-name-requires-trusted-chain',
    nameservers: (f) => [`https://127.0.0.1:${f.doh.port}/dns-query#skip-cert-verify=true&name-cert-verify=localhost`],
    queries: ['doh.test'],
    expect: ([a], c) => a.rcode === 2 && !a.answers.length && c.doh === 0,
  },
  {
    id: 'tls-invalid-verify-name-escape',
    nameservers: () => ['tls://127.0.0.1#name-cert-verify=bad%zz'],
    rejectConfig: /URL escape/,
  },
  {
    id: 'dot-empty-verify-name-keeps-default',
    trustCa: true,
    nameservers: (f) => [`tls://${routedHost}:${f.dot.port}#name-cert-verify=`],
    defaultNameservers: localBootstrap,
    queries: ['dot.test'],
    expect: ([a], c) => a.rcode === 2 && !a.answers.length && c.dot === 0,
  },
  {
    id: 'doh-rejects-mismatched-response-id',
    nameservers: (f) => [`https://127.0.0.1:${f.doh.port}/dns-query#skip-cert-verify=true`],
    queries: ['wrong-response-id.test'],
    expect: ([a], c) => a.rcode === 2 && !a.answers.length && c.doh > 0 && c.dohId === 0,
  },
  ...['doh', 'h3', 'doq'].map((transport) => ({
    id: `${transport}-bootstrap-restores-transaction-id`,
    quic: transport !== 'doh',
    defaultNameservers: (f) => {
      if (transport === 'doh') return [`https://127.0.0.1:${f.doh.port}/dns-query#skip-cert-verify=true`]
      if (transport === 'h3') return [`https://127.0.0.1:${f.quic.port}/dns-query#h3=true&skip-cert-verify=true`]
      return [`quic://127.0.0.1:${f.quic.port}#skip-cert-verify=true`]
    },
    nameservers: (f) => [`tcp://${routedHost}:${f.tcp.port}`],
    queries: ['tcp.test'],
    expect: ([a], c) => a.answers[0]?.ip === '10.0.0.2' && c.tcp > 0 && (transport === 'doh'
      ? c.doh > 0 && c.dohId === 0
      : c.quic.some((r) => r.transport === transport && r.id === 0 && r.qname === routedHost + '.')),
  })),
  {
    id: 'h3-rejects-mismatched-response-id',
    quic: true,
    nameservers: (f) => [`https://127.0.0.1:${f.quic.port}/dns-query#h3=true&skip-cert-verify=true`],
    queries: ['wrong-response-id.test'],
    expect: ([a], c) => a.rcode === 2 && !a.answers.length && c.quic.length > 0
      && c.quic.every((r) => r.transport === 'h3' && r.id === 0 && r.qname === 'wrong-response-id.test.'),
  },
  ...['doq', 'h3'].map((transport) => ({
    id: `${transport}-verify-name-and-enforce-mismatch`,
    quic: true,
    trustCa: true,
    defaultNameservers: localBootstrap,
    nameservers: (f) => [quicNameserver(f, transport, 'localhost')],
    policy: (f) => ({ 'denied.test': [quicNameserver(f, transport, 'wrong.invalid')] }),
    queries: ['encrypted.test', 'denied.test'],
    expect: ([ok, denied], counters) => {
      const [receipt] = counters.quic
      return ok.answers[0]?.ip === '192.0.2.53' && denied.rcode === 2 && !denied.answers.length
        && counters.quic.length === 1 && receipt.qname === 'encrypted.test.'
        && receipt.transport === transport && receipt.sni === routedHost && receipt.id === 0
        && (transport !== 'h3' || receipt.authority.startsWith(`${routedHost}:`))
    },
  })),
  {
    id: 'timeout-is-servfail',
    nameservers: (fixtures) => [`udp://127.0.0.1:${fixtures.silent.port}`],
    queries: ['slow.test'],
    queryTimeoutMs: 12000,
    expect: (answers) => answers[0]?.rcode !== 0 && (answers[0]?.answers?.length ?? 0) === 0,
  },
  {
    id: 'respect-rules',
    nameservers: tcpNameserver,
    respectRules: true,
    proxyServerNameservers: localBootstrap,
    proxies: [socksProxy],
    rules: ['IP-CIDR,127.0.0.1/32,RULES', 'MATCH,DIRECT'],
    queries: ['tcp.test'],
    expect: ([answer], counters) => routedTcpAnswer(answer)
      && counters.socks > 0 && counters.socksTarget === '127.0.0.1',
  },
  {
    ...routedConfig,
    id: 'respect-rules-domain-socks',
    proxies: [socksProxy],
    rules: [`DOMAIN,${routedHost},RULES`, 'MATCH,REJECT'],
    expect: ([answer], counters) => routedTcpAnswer(answer)
      && counters.bootstrap > 0 && counters.tcp > 0
      && counters.socks > 0 && counters.socksTarget === routedHost,
  },
  {
    ...routedIpv6Config,
    id: 'respect-rules-bootstrap-ipv6-cidr',
    nameservers: (fixtures) => [`tcp://${routedHostV6}:${fixtures.tcpV6.port}`],
    expect: ([answer], counters) => routedTcpAnswer(answer)
      && counters.bootstrapAaaa > 0 && counters.bootstrapEmptyV4A > 0 && counters.tcpV6 > 0,
  },
  {
    ...routedIpv6Config,
    id: 'respect-rules-bootstrap-zero-ipv6-timeout',
    ipv6Timeout: 0,
    nameservers: delayedIpv6Nameserver,
    expect: ([answer], counters) => routedTcpAnswer(answer)
      && counters.bootstrapAaaa > 0 && counters.bootstrapEmptyV4A > 0 && counters.tcpV6 > 0,
  },
  {
    ...routedIpv6Config,
    id: 'respect-rules-bootstrap-short-ipv6-timeout',
    ipv6Timeout: 1,
    nameservers: delayedIpv6Nameserver,
    expect: ([answer], counters) => rcodeAnswer(answer, 2)
      && answer.answers.length === 0 && counters.bootstrapEmptyV4A > 0 && counters.tcpV6 === 0,
  },
  {
    ...routedConfig,
    id: 'respect-rules-domain-reject',
    rules: [`DOMAIN,${routedHost},REJECT`, 'MATCH,DIRECT'],
    expect: ([answer], counters) => rcodeAnswer(answer, 2)
      && answer.answers.length === 0 && counters.bootstrap > 0 && counters.tcp === 0,
  },
  {
    ...routedConfig,
    id: 'respect-rules-domain-named-direct',
    proxies: ['{name: local, type: direct}'],
    rules: [`DOMAIN,${routedHost},local`, 'MATCH,REJECT'],
    expect: ([answer], counters) => routedTcpAnswer(answer)
      && counters.bootstrap > 0 && counters.tcp > 0,
  },
  {
    ...routedConfig,
    id: 'respect-rules-dot-identity',
    nameservers: (fixtures) => [`tls://${routedHost}:${fixtures.dot.port}#skip-cert-verify=true`],
    rules: [`DOMAIN,${routedHost},DIRECT`, 'MATCH,REJECT'],
    queries: ['dot.test'],
    expect: ([answer], counters) => rcodeAnswer(answer, 0) && answer.answers[0]?.ip === '10.2.0.1'
      && counters.bootstrap > 0 && counters.dotServername === routedHost,
  },
  {
    ...routedConfig,
    id: 'respect-rules-doh-identity',
    nameservers: (fixtures) => [`https://${routedHost}:${fixtures.doh.port}/dns-query#skip-cert-verify=true`],
    rules: [`DOMAIN,${routedHost},DIRECT`, 'MATCH,REJECT'],
    queries: ['doh.test'],
    expect: ([answer], counters) => rcodeAnswer(answer, 0) && answer.answers[0]?.ip === '10.2.0.2'
      && counters.bootstrap > 0 && counters.dohServername === routedHost
      && counters.dohAuthority.startsWith(`${routedHost}:`),
  },
  {
    id: 'engine-ip-rule',
    nameservers: udpNameserver,
    rules: ['IP-CIDR,127.0.0.0/8,REJECT', 'MATCH,DIRECT'],
    connect: 'loop.test',
    expectConnect: 'blocked',
  },
  {
    id: 'engine-no-resolve',
    nameservers: udpNameserver,
    rules: ['IP-CIDR,127.0.0.0/8,REJECT,no-resolve', 'MATCH,DIRECT'],
    connect: 'loop.test',
    expectConnect: 'echoed',
  },
  {
    id: 'engine-fake-ip',
    enhancedMode: 'fake-ip',
    nameservers: udpNameserver,
    rules: ['MATCH,DIRECT'],
    fakeConnect: 'fake.test',
    expectConnect: 'echoed',
  },
]

function fill(template, context) {
  return template
    .replaceAll('{{mixed}}', String(context.mixedPort))
    .replaceAll('{{dns}}', String(context.dnsPort))
    .replaceAll('{{httpProxy}}', String(context.httpProxyPort))
    .replaceAll('{{controller}}', String(context.controllerPort))
}

function rewriteProxies(line, context) {
  if (context.socksPort) {
    return line.replaceAll('{{socks}}', String(context.socksPort))
  }
  return line
}

async function runEngine(engine, binary, item, fixtures, dir, context, trustPem) {
  const template = formatDns(item, fixtures, trustPem)
  const config = template
    .split('\n')
    .map((line) => fill(rewriteProxies(line, context), context))
    .join('\n')
  await writeFile(join(dir, 'config.yaml'), config)
  if (item.providerUpdate) await writeFile(join(dir, 'policy.txt'), item.providerUpdate.initial + '\n')
  if (item.geosite) {
    await writeFile(join(dir, 'GeoSite.dat'), geositeDat([
      { code: 'CN', domains: [domain(3, 'a.test', ['local', 'keep']), domain(3, 'filtered.test', ['local'])] },
    ]))
  }
  if (item.geodata) {
    // Pinned `geodata.InitGeoIP` sanity-loads CN from the file, so keep a CN
    // entry next to the zz one the fallback filter selects.
    await writeFile(join(dir, 'GeoIP.dat'), geoipDat([
      { code: 'CN', cidrs: [{ bytes: [10, 0, 0, 0], prefix: 8 }] },
      { code: 'zz', cidrs: [{ bytes: [1, 2, 3, 4], prefix: 32 }] },
    ]))
  }
  if (item.mmdb) {
    await copyFile(join(context.mmdbDir, 'Country.mmdb'), join(dir, 'Country.mmdb'))
  }
  const args = engine === 'mihomo'
    ? ['-d', dir, '-f', join(dir, 'config.yaml')]
    : item.geodata || item.mmdb || item.geosite
      ? [join(dir, 'config.yaml'), '--geosite-dir', dir]
      : [join(dir, 'config.yaml')]
  if (item.rejectConfig) {
    try {
      const output = execFileSync(binary, [...args, engine === 'mihomo' ? '-t' : '--check'], {
        cwd: dir, encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'pipe'],
      })
      return { engine, config, accepted: true, output }
    } catch (error) {
      if (!Number.isInteger(error.status)) throw error
      return { engine, config, accepted: false, output: `${error.stdout}\n${error.stderr}` }
    }
  }
  if (item.quic) await writeFile(fixtures.quic.receipts, '')
  // Deny only this child access to OS resolver discovery. Its loopback DNS
  // peers are still reachable and record any unintended bootstrap queries.
  const profile = '(version 1)(allow default)(deny process-exec (literal "/usr/sbin/scutil"))'
    + '(deny file-read-data (literal "/private/var/run/resolv.conf") (literal "/private/etc/resolv.conf") (literal "/etc/resolv.conf"))'
  const handle = item.noSystemUplink
    ? startProcess('/usr/bin/sandbox-exec', ['-p', profile, binary, ...args], dir)
    : startProcess(binary, args, dir)
  // Readiness is a TCP/port check: a query-based probe would wait for the
  // 5s resolver timeout in the silent-upstream case.
  const dnsEnabled = item.dnsEnabled ?? true
  const readyMixed = await waitPort(context.mixedPort)
  const dnsListening = readyMixed && await waitPort(context.dnsPort, dnsEnabled ? 12000 : 250)
  const ready = readyMixed && dnsListening === dnsEnabled
  const result = { engine, ready, dnsListening, config, logs: handle.logs, dns: [], connect: null }
  if (!result.ready) {
    await stopProcess(handle)
    return result
  }
  try {
    if (item.fakeConnect) {
      const answer = await queryDns(context.dnsPort, item.fakeConnect)
      const fakeIp = answer.answers?.[0]?.ip
      result.fakeIp = fakeIp
      if (fakeIp) {
        result.connect = await attempt(context.mixedPort, fakeIp, fixtures.echo.port, 't22-fake')
      }
    } else if (item.connect) {
      result.connect = await attempt(context.mixedPort, item.connect, fixtures.echo.port, 't22-probe')
    } else {
      const resolveQuery = async (query) => {
        const spec = typeof query === 'string' ? { name: query, type: TYPE.A } : query
        if (spec.delayMs) {
          await new Promise((done) => setTimeout(done, spec.delayMs))
          result.beforeDelayedQuery = fixtures.recovery.counters.queries
        }
        if (spec.selectGroup) {
          const { group, leaf } = spec.selectGroup
          const response = await fetch(`http://127.0.0.1:${context.controllerPort}/proxies/${encodeURIComponent(group)}`, {
            method: 'PUT', signal: AbortSignal.timeout(5000), headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ name: leaf }),
          })
          if (!response.ok) throw new Error(`${engine} select ${group}/${leaf} returned ${response.status}`)
        }
        if (spec.cacheOperation) {
          const reload = spec.cacheOperation === 'reload'
          const path = reload ? '/configs?force=true' : '/cache/dns/flush'
          const response = await fetch(`http://127.0.0.1:${context.controllerPort}${path}`, {
            method: reload ? 'PUT' : 'POST', signal: AbortSignal.timeout(6000),
            ...(reload && { headers: { 'content-type': 'application/json' }, body: JSON.stringify({ payload: config }) }),
          })
          if (!response.ok) throw new Error(`${engine} ${path} returned ${response.status}`)
        }
        if (item.providerUpdate?.before === spec.name) {
          await writeFile(join(dir, 'policy.txt'), item.providerUpdate.next + '\n')
          const response = await fetch(`http://127.0.0.1:${context.controllerPort}/providers/rules/${item.providerUpdate.name}`, {
            method: 'PUT', signal: AbortSignal.timeout(5000),
          })
          if (!response.ok) throw new Error(`${engine} rule provider update failed: ${response.status}`)
        }
        const answer = await queryDns(context.dnsPort, spec.name, spec.type, item.queryTimeoutMs ?? 8000, spec.opt)
        return { name: spec.name, type: spec.type, ...answer, ...(spec.selectGroup && { route: {
          socks: fixtures.socks.counters.connects, bootstrap: fixtures.bootstrap.counters.aQueries, tcp: fixtures.tcp.counters.queries,
        } }) }
      }
      for (const query of item.queries) {
        if (query.connectHost) {
          const echo = await attempt(context.mixedPort, query.connectHost, fixtures.echo.port, 'cache-scope')
          result.cacheConnections ??= []
          result.cacheConnections.push(echo)
        } else if (Array.isArray(query)) result.dns.push(...await Promise.all(query.map(resolveQuery)))
        else result.dns.push(await resolveQuery(query))
      }
    }
    if (item.settleMs) await new Promise((done) => setTimeout(done, item.settleMs))
    const receipts = item.quic ? (await readFile(fixtures.quic.receipts, 'utf8')).trim() : ''
    result.counters = {
      ...(item.inspectEdns && { edns: fixtures.edns.counters.optRecords }),
      ...(item.quic && { dualHttp: { ...fixtures.dualHttp.counters }, quic: receipts ? receipts.split('\n').map((line) => JSON.parse(line)) : [] }),
      bootstrap: fixtures.bootstrap.counters.queries,
      bootstrapA: fixtures.bootstrap.counters.aQueries,
      bootstrapAaaa: fixtures.bootstrap.counters.aaaaQueries,
      bootstrapEmptyV4A: fixtures.bootstrapEmptyV4.counters.aQueries,
      main: fixtures.main.counters.queries,
      mainA: fixtures.main.counters.aQueries,
      echoes: result.cacheConnections?.filter((conn) => conn.category === 'echoed').length,
      recovery: fixtures.recovery.counters.queries,
      recoveryA: fixtures.recovery.counters.aQueries,
      beforeDelayedQuery: result.beforeDelayedQuery,
      policy: fixtures.policy.counters.queries,
      fallback: fixtures.fallback.counters.queries,
      tcp: fixtures.tcp.counters.queries,
      tcpV6: fixtures.tcpV6.counters.queries,
      dot: fixtures.dot.counters.queries,
      dotServername: fixtures.dot.counters.servername,
      h2: { ...fixtures.h2.counters },
      doh: fixtures.doh.counters.queries,
      dohServername: fixtures.doh.counters.servername,
      dohAuthority: fixtures.doh.counters.authority,
      dohId: fixtures.doh.counters.id,
      httpProxy: { ...fixtures.httpProxy.counters },
      socks: fixtures.socks.counters.connects,
      socksTarget: fixtures.socks.counters.target,
      socksUdp: fixtures.socks.counters.datagrams,
      socksUdpTarget: fixtures.socks.counters.udpTarget,
      truncated: fixtures.truncated.counters.queries,
      truncatedV4: fixtures.truncatedV4.counters.queries,
      dotV6: { ...fixtures.dotV6.counters },
      dohV6: { ...fixtures.dohV6.counters },
      h2V6: { ...fixtures.h2V6.counters },
    }
  } finally {
    await stopProcess(handle)
  }
  return result
}

function normalizedDns(answers, normalizeTtl = (ttl) => ttl) {
  return answers.map((answer) => ({
    rcode: answer.rcode,
    timeout: answer.timeout,
    answers: (answer.answers ?? []).map((entry) => `${entry.type}:${entry.text ?? entry.ip}:${normalizeTtl(entry.ttl)}`),
  }))
}

function normalizeConnect(engine, observation) {
  if (!observation) return null
  if (observation.category === 'closed') return 'blocked'
  if (observation.category === 'timeout' && engine === 'mihomo') return 'blocked'
  return observation.category
}

function parseArgs(argv) {
  const args = { mihomo: null, rust: null, out: null, mmdbDir: null }
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]
    if (arg === '--mihomo') args.mihomo = resolve(argv[++index])
    else if (arg === '--rust') args.rust = resolve(argv[++index])
    else if (arg === '--out') args.out = resolve(argv[++index])
    else if (arg === '--quic-peer') args.quicPeer = resolve(argv[++index])
    else if (arg === '--mmdb-dir') args.mmdbDir = resolve(argv[++index])
    else throw new Error(`unknown argument ${arg}`)
  }
  if (!args.mihomo || !args.rust || !args.out) throw new Error('usage: --mihomo <binary> --rust <binary> --out <json> [--mmdb-dir <dir>] [--quic-peer <binary>]')
  return args
}

async function main() {
  const args = parseArgs(process.argv.slice(2))
  const certDir = await mkdtemp(join(tmpdir(), 'billow-t22-cert-'))
  const keyPath = join(certDir, 'key.pem')
  const certPath = join(certDir, 'cert.pem')
  const caKey = join(certDir, 'ca.key')
  const caPath = join(certDir, 'ca.pem')
  const csr = join(certDir, 'leaf.csr')
  const ext = join(certDir, 'leaf.ext')
  const openssl = (...args) => execFileSync('openssl', args, { stdio: 'ignore' })
  openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=Billow DNS test CA', '-addext', 'basicConstraints=critical,CA:TRUE',
    '-keyout', caKey, '-out', caPath)
  openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=localhost', '-keyout', keyPath, '-out', csr)
  await writeFile(ext, 'subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n')
  openssl('x509', '-req', '-in', csr, '-CA', caPath, '-CAkey', caKey, '-CAcreateserial',
    '-days', '1', '-extfile', ext, '-out', certPath)
  const trustPem = await readFile(caPath, 'utf8')
  const tlsOptions = { key: await readFile(keyPath), cert: await readFile(certPath) }

  const bootstrapAnswers = resolver({
    [`${routedHost}/A`]: A('127.0.0.1'),
    [`${routedHostV6}/A`]: { silent: true },
    [`${routedHostV6}/AAAA`]: A('0:0:0:0:0:0:0:1'),
  })
  const bootstrapEmptyV4 = resolver({
    [`${routedHostV6}/A`]: { ips: [] },
    [`${routedHostV6}/AAAA`]: { silent: true },
  })
  let bootstrapASent
  let signalBootstrapASent
  const fixtures = {
    bootstrap: await startUdpDns((name, qtype, counters) => {
      if (name === dualSeed) return qtype === TYPE.A ? A('127.0.0.1') : A('0:0:0:0:0:0:0:1')
      if (name === 'serial.multi-a.test') return { ips: ['255.255.255.255', '127.0.0.1'] }
      if (name === 'concurrent.multi-a.test') return { ips: ['127.0.0.2', '127.0.0.1'] }
      if (name.endsWith('.seed-cache.test')) {
        if (name === 'v6.seed-cache.test') return qtype === TYPE.AAAA ? A('0:0:0:0:0:0:0:1') : { ...NX, negativeTtl: 60 }
        if (qtype !== TYPE.A) return NX
        if (name === 'negative.seed-cache.test') return { ...NX, negativeTtl: 60 }
        if (name === 'changing.seed-cache.test') return counters.aQueries === 1
          ? A('127.0.0.1', 1) : { ...NX, negativeTtl: 60, delayMs: 150 }
        return { ...A('127.0.0.1'), delayMs: name === 'slow.seed-cache.test' ? 100 : 0 }
      }
      if (name !== delayedRoutedHostV6) return bootstrapAnswers(name, qtype)
      if (qtype !== TYPE.AAAA) return { silent: true }
      return { ...A('0:0:0:0:0:0:0:1'), waitFor: bootstrapASent, delayMs: 50 }
    }),
    bootstrapEmptyV4: await startUdpDns((name, qtype) => {
      if (name !== delayedRoutedHostV6) return bootstrapEmptyV4(name, qtype)
      return qtype === TYPE.A ? { ips: [], onSend: signalBootstrapASent } : { silent: true }
    }),
    main: await startUdpDns(resolver(upstreamAnswers)),
    edns: await startUdpDns((_name, _qtype, counters, message) => {
      const end = readName(message, 12).end + 4
      counters.optRecords.push(message.subarray(end).toString('hex'))
      return A('192.0.2.53')
    }),
    policy: await startUdpDns(resolver(policyAnswers)),
    fallback: await startUdpDns(resolver(fallbackAnswers)),
    tcp: await startTcpDns(resolver(upstreamAnswers)),
    tcpV6: await startTcpDns(resolver(upstreamAnswers), '::1'),
    dotV6: await startTlsDns(resolver(upstreamAnswers), tlsOptions, '::1'),
    dohV6: await startDohDns(resolver(upstreamAnswers), tlsOptions, '::1'),
    h2V6: await startH2Dns(resolver(upstreamAnswers), tlsOptions, '::1'),
    dot: await startTlsDns(resolver(upstreamAnswers), tlsOptions),
    h2: await startH2Dns((name, type) => {
      if (name === routedHost) return type === TYPE.A ? A('127.0.0.1') : { ips: [] }
      return A('192.0.2.62')
    }, tlsOptions),
    doh: await startDohDns(resolver(upstreamAnswers), tlsOptions),
    silent: await startSilentUdp(),
    recovery: await startUdpDns((name, _type, counters) => {
      if (name === 'b.negative.eviction.test' && counters.queries === 4) return NX
      if (name.endsWith('.eviction.test')) return A('192.0.2.' + counters.queries, 2)
      if (name === 'loop.test') return _type === TYPE.A ? A('127.0.0.1') : NX
      if (name.startsWith('_acme-challenge.')) return { txt: 'proof-' + counters.queries }
      if (name === 'stale.test' || name === 'offline.test') {
        if (counters.queries === 1) return A('192.0.2.71', 1)
        if (name === 'offline.test') return { rcode: 2 }
        return { ...A('192.0.2.72', 2), delayMs: 150 }
      }
      if (name === 'negative.test') return { rcode: 3 }
      if (name === 'shared-failure.test') return { rcode: 2, delayMs: 100 }
      if (name === 'failure.test' || counters.queries === 1) return { rcode: 2 }
      return { ...A('192.0.2.70', 2), delayMs: name === 'join.test' ? 200 : 0 }
    }),
    stray: await startUdpDns(() => ({ ...A('10.0.0.2'), wrongIdFirst: true })),
    socks: await startSocks5(() => [fixtures.main.port, fixtures.truncated.port, fixtures.stray.port, fixtures.quic?.port]),
    echo: await startEchoServer(),
  }
  fixtures.httpProxy = await startHttpProxy(fixtures.tcp.port)
  fixtures.truncatedV4 = await startUdpDns(() => ({ truncated: true }), fixtures.tcpV6.port)
  fixtures.truncated = await startUdpDns(() => ({ truncated: true }), fixtures.tcp.port)
  const sandbox = await mkdtemp(join(tmpdir(), 'billow-t22-diff-'))
  const results = []
  fixtures.edns.counters.optRecords = []
  try {
    if (args.quicPeer) {
      fixtures.quic = await startQuicDns(args.quicPeer, certPath, keyPath, join(sandbox, 'quic-receipts.jsonl'))
      fixtures.dualHttp = await startH2Dns(() => A('192.0.2.53'), tlsOptions, '127.0.0.1', fixtures.quic.port)
    }
    for (const item of cases) {
      if (item.noSystemUplink && process.platform !== 'darwin') {
        results.push({ id: item.id, status: 'skipped', reason: 'resolver isolation fixture requires macOS sandbox-exec' })
        continue
      }
      if (item.requiresLoopback && !loopbackInterface) {
        results.push({ id: item.id, status: 'skipped', reason: 'no IPv4 loopback interface found' })
        continue
      }
      if (item.quic && !fixtures.quic) {
        results.push({ id: item.id, status: 'skipped', reason: 'build peers/dns-quic and pass --quic-peer' })
        continue
      }
      if (item.mmdb && !args.mmdbDir) {
        results.push({ id: item.id, status: 'skipped', reason: 'pass --mmdb-dir with decompressed Country.mmdb (brotli -dk on src-tauri/resources/runtime/geo/Country.mmdb.br)' })
        continue
      }
      const entry = { id: item.id, engines: {} }
      for (const engine of ['mihomo', 'rust']) {
        const binary = engine === 'mihomo' ? args.mihomo : args.rust
        // A reserved TCP port can be taken by a UDP ephemeral socket before
        // the kernel binds `dns.listen`; retry once with fresh ports.
        let run = null
        for (let attempt = 0; attempt < 3; attempt += 1) {
          const dir = join(sandbox, `${item.id}-${engine}-${attempt}`)
          await mkdir(dir, { recursive: true })
          const context = {
            mixedPort: await reserveMixedPort(),
            dnsPort: await reserveMixedPort(),
            controllerPort: needsController(item) ? await reserveMixedPort() : null,
            socksPort: fixtures.socks.port,
            httpProxyPort: fixtures.httpProxy.port,
            mmdbDir: args.mmdbDir,
          }
          // Counters are per-run for the cases that depend on them.
          for (const fixture of Object.values(fixtures).filter((fixture) => fixture.counters)) {
            for (const key of Object.keys(fixture.counters)) fixture.counters[key] = Array.isArray(fixture.counters[key]) ? [] : 0
          }
          // Delay this case's AAAA from the second fixture's A response,
          // independent of the first fixture's silent A query.
          bootstrapASent = new Promise((resolveSent) => { signalBootstrapASent = resolveSent })
          run = await runEngine(engine, binary, item, fixtures, dir, context, trustPem)
          run.context = context
          if (item.rejectConfig || run.ready) break
          const stderr = run.logs?.stderr ?? ''
          const startupLogs = run.logs?.stdout ?? ''
          if (!/Address already in use|address already in use/.test(stderr + startupLogs)) break
        }
        entry.engines[engine] = run
      }
      const mihomo = entry.engines.mihomo
      const rust = entry.engines.rust
      let status
      if (item.rejectConfig) {
        const rejectedAsExpected = (engine) => !engine.accepted && item.rejectConfig.test(engine.output)
        status = rejectedAsExpected(mihomo) && rejectedAsExpected(rust) ? 'pass' : 'unexpected'
      } else if (!mihomo.ready || !rust.ready) {
        status = 'startup-failed'
      } else if (item.connect || item.fakeConnect) {
        const normalized = {
          mihomo: normalizeConnect('mihomo', mihomo.connect),
          rust: normalizeConnect('rust', rust.connect),
        }
        entry.observed = normalized
        status = normalized.mihomo === normalized.rust && normalized.rust === (item.expectConnect ?? 'echoed')
          ? 'pass'
          : normalized.mihomo !== normalized.rust ? 'differ' : 'unexpected'
        if (item.fakeConnect) {
          entry.fakeIp = { mihomo: mihomo.fakeIp, rust: rust.fakeIp }
          if (mihomo.fakeIp !== rust.fakeIp) status = 'differ'
        }
      } else {
        const left = normalizedDns(mihomo.dns, item.normalizeTtl)
        const right = normalizedDns(rust.dns, item.normalizeTtl)
        entry.observed = { mihomo: left, rust: right }
        const same = JSON.stringify(left) === JSON.stringify(right)
        const expectation = item.expect(mihomo.dns, mihomo.counters, 'mihomo')
          && item.expect(rust.dns, rust.counters, 'rust')
        status = same && expectation ? 'pass' : !same ? 'differ' : 'unexpected'
        if (item.knownDifference) {
          // Registered divergence: the exact observed pair is checked so a
          // later change on either side is still reported.
          const recorded = item.knownDifference.observed
          const observed = { mihomo: left, rust: right }
          entry.knownDifference = { reason: item.knownDifference.reason, observed }
          status = expectation && recorded && JSON.stringify(recorded) === JSON.stringify(observed)
            ? 'known-difference'
            : 'unexpected'
        }
        if (item.id === 'respect-rules') {
          entry.socksConnects = { mihomo: mihomo.counters?.socks ?? 0, rust: rust.counters?.socks ?? 0 }
        }
      }
      entry.status = status
      results.push(entry)
    }
    const summary = {
      cases: results.length,
      pass: results.filter((entry) => entry.status === 'pass').length,
      differ: results.filter((entry) => entry.status === 'differ').length,
      knownDifference: results.filter((entry) => entry.status === 'known-difference').length,
      unexpected: results.filter((entry) => entry.status === 'unexpected').length,
      startupFailed: results.filter((entry) => entry.status === 'startup-failed').length,
      skipped: results.filter((entry) => entry.status === 'skipped').length,
    }
    const report = {
      format: 't22-differential',
      version: 1,
      startedAt: new Date().toISOString(),
      mihomo: args.mihomo,
      rust: args.rust,
      mmdbDir: args.mmdbDir,
      fixtures: Object.fromEntries(Object.entries(fixtures).map(([name, value]) => [name, value.port])),
      summary,
      notes: [
        'Both engines answer on their own dns.listen with the same effective configuration; answers are compared as rcode + A/AAAA address + TTL.',
        'The rcode cases also validate the query ID, response bit, question count, first bare rcode priority and wrapped refusal fallback.',
        'The EDNS case compares the actual upstream OPT bytes and the per-client response OPT, including preservation and replacement of Client Subnet.',
        'HTTP/2 cases record negotiated ALPN, session and stream counts, request authority and DNS ID. Failure cases compare client errors and recovery; asynchronous background retry counts are recorded separately.',
        'DoT/DoH use a local signing CA. Verification cases compare answers and upstream identity with and without the configured trust anchor.',
        'The timeout case compares the failure rcode, not elapsed time: both resolvers use the pinned 5s timeout.',
        'Routed DNS cases record bootstrap, DNS traffic, SOCKS destination and TLS/HTTPS identity through local fixtures.',
        'CONNECT cases normalize Mihomo\'s 200-then-close rejection to `blocked`; the Rust inbound answers 403.',
        'Packet cases distinguish an empty QUIC address probe from the subsequent numeric-IP data route. SOCKS UDP receipts only count datagrams addressed to the controlled local peers.',
      ],
      results,
      exitOk: summary.differ === 0 && summary.unexpected === 0 && summary.startupFailed === 0,
    }
    await writeFile(args.out, JSON.stringify(report, null, 2))
    console.log(JSON.stringify(summary))
    process.exitCode = report.exitOk ? 0 : 1
  } finally {
    await Promise.all(Object.values(fixtures).map((fixture) => fixture.close()))
    await rm(sandbox, { recursive: true, force: true }).catch(() => null)
    await rm(certDir, { recursive: true, force: true }).catch(() => null)
  }
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 2
})
