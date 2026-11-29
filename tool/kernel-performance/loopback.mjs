import { createHash } from 'node:crypto'
import http from 'node:http'
import net from 'node:net'
import { setTimeout as delay } from 'node:timers/promises'

export const host = '127.0.0.1'
const headLimit = 16 * 1024
const queueLimit = 4 * 1024 * 1024

async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, host, () => {
      server.removeListener('error', reject)
      resolve()
    })
  })
  return server.address().port
}

function trackSockets(server) {
  const sockets = new Set()
  server.on('connection', (socket) => {
    sockets.add(socket)
    socket.on('error', () => socket.destroy())
    socket.once('close', () => sockets.delete(socket))
  })
  return sockets
}

async function closeServer(server, sockets) {
  for (const socket of sockets) socket.destroy()
  if (server.listening) await new Promise((resolve) => server.close(resolve))
}

function readHead(socket) {
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0)
    function cleanup() {
      socket.removeListener('data', receive)
      socket.removeListener('error', failure)
      socket.removeListener('close', closed)
    }
    function failure(error) {
      cleanup()
      reject(error)
    }
    function closed() {
      failure(new Error('connection closed before the response head'))
    }
    function receive(chunk) {
      buffer = Buffer.concat([buffer, chunk])
      const end = buffer.indexOf('\r\n\r\n')
      if ((end < 0 && buffer.length > headLimit) || end > headLimit) {
        failure(new Error('HTTP head exceeds the fixture limit'))
        return
      }
      if (end < 0) return
      cleanup()
      socket.pause()
      const body = buffer.subarray(end + 4)
      if (body.length) socket.unshift(body)
      resolve(buffer.toString('latin1', 0, end))
    }
    socket.on('data', receive)
    socket.once('error', failure)
    socket.once('close', closed)
    socket.resume()
  })
}

// A bounded application byte queue. Timestamp due times when bytes arrive, so
// separate reads can be in flight together while maintaining stream order.
function relayWithDelay(source, destination, shape) {
  if (!shape.delayMs && !shape.jitterMs) {
    source.pipe(destination)
    return
  }

  let queue = []
  let offset = 0
  let queuedBytes = 0
  let blocked = false
  let ended = false
  let lastDue = 0
  let sequence = 0
  let timer

  function flush() {
    clearTimeout(timer)
    while (!blocked && offset < queue.length) {
      const { chunk, due } = queue[offset]
      const remaining = Math.ceil(due - performance.now())
      if (remaining > 0) {
        timer = setTimeout(flush, remaining)
        break
      }
      offset += 1
      queuedBytes -= chunk.length
      blocked = !destination.write(chunk)
    }
    if (offset === queue.length) {
      queue = []
      offset = 0
      if (ended && !destination.destroyed) destination.end()
    } else if (offset >= 32) {
      queue = queue.slice(offset)
      offset = 0
    }
    if (!blocked && !ended && queuedBytes < queueLimit) source.resume()
  }

  source.on('data', (chunk) => {
    const jitter = shape.jitterMs * ((sequence++ % 5) - 2) / 2
    lastDue = Math.max(lastDue, performance.now() + shape.delayMs + jitter)
    queue.push({ chunk, due: lastDue })
    queuedBytes += chunk.length
    if (queuedBytes >= queueLimit) source.pause()
    flush()
  })
  source.once('end', () => {
    ended = true
    flush()
  })
  destination.on('drain', () => {
    blocked = false
    flush()
  })
  function stop() {
    clearTimeout(timer)
    queue = []
    offset = 0
  }
  source.once('close', stop)
  destination.once('close', stop)
  source.resume()
}

// The relay is an HTTP CONNECT peer used as the kernel's actual outbound.
// A controlled source port and exit marker prove each request used that path.
async function startRelay(targetPort, expectedAuthority) {
  let shape = { delayMs: 0, jitterMs: 0 }
  let down = false
  let connections = 0
  let refused = 0
  const peers = new Set()
  const server = net.createServer({ allowHalfOpen: true }, (client) => {
    void handle(client).catch(() => client.destroy())
  })
  const sockets = trackSockets(server)

  async function handle(client) {
    if (down) {
      refused += 1
      client.destroy()
      return
    }
    const initialShape = shape
    const head = await readHead(client)
    const target = /^CONNECT ([^ ]+) HTTP\/1\.[01](?:\r\n|$)/i.exec(head)?.[1]
    if (target !== expectedAuthority) {
      client.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
      return
    }
    if (initialShape.delayMs) await delay(initialShape.delayMs * 2)
    if (client.destroyed || down) return

    const peer = net.connect({ host, port: targetPort, allowHalfOpen: true })
    peers.add(peer)
    client.setNoDelay(true)
    peer.setNoDelay(true)
    peer.on('error', () => client.destroy())
    peer.once('close', () => {
      peers.delete(peer)
      if (!peer.readableEnded) client.destroy()
    })
    client.once('close', () => peer.destroy())
    peer.once('connect', () => {
      if (client.destroyed || down) {
        peer.destroy()
        return
      }
      connections += 1
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      relayWithDelay(client, peer, initialShape)
      relayWithDelay(peer, client, initialShape)
    })
  }

  return {
    port: await listen(server),
    get counters() { return { connections, refused } },
    shape: (next) => { shape = next },
    disconnect(value) {
      down = value
      if (value) for (const client of sockets) client.destroy()
    },
    async close() {
      for (const peer of peers) peer.destroy()
      await closeServer(server, sockets)
    },
  }
}

export async function startFixture(payloadBytes) {
  const payload = Buffer.alloc(payloadBytes, 0xAD)
  const payloadSha256 = createHash('sha256').update(payload).digest('hex')
  const probeBody = Buffer.from('Billow benchmark probe\n')
  const probeSha256 = createHash('sha256').update(probeBody).digest('hex')
  const endpoint = (exit) => http.createServer((request, response) => {
    void serve(request, response, exit).catch(() => response.destroy())
  })

  async function serve(request, response, exit) {
    response.setHeader('Connection', 'close')
    response.setHeader('X-Benchmark-Exit', exit)
    if (request.method === 'POST' && request.url === '/upload') {
      let bytes = 0
      const digest = createHash('sha256')
      for await (const chunk of request) {
        bytes += chunk.length
        if (bytes > payload.length) throw new Error('upload exceeds fixture size')
        digest.update(chunk)
      }
      response.setHeader('X-Benchmark-Upload-Bytes', bytes)
      response.setHeader('X-Benchmark-Upload-Sha256', digest.digest('hex'))
      response.setHeader('Content-Length', probeBody.length)
      response.end(probeBody)
      return
    }
    const body = request.url === '/download' ? payload : probeBody
    response.setHeader('Content-Length', body.length)
    response.end(body)
  }

  const primary = endpoint('primary')
  const alternate = endpoint('alternate')
  const primarySockets = trackSockets(primary)
  const alternateSockets = trackSockets(alternate)
  let firstRelay
  let secondRelay
  const close = async () => {
    await Promise.all([firstRelay?.close(), secondRelay?.close(), closeServer(primary, primarySockets), closeServer(alternate, alternateSockets)])
  }

  try {
    const port = await listen(primary)
    const authority = `${host}:${port}`
    const alternatePort = await listen(alternate)
    firstRelay = await startRelay(port, authority)
    secondRelay = await startRelay(alternatePort, authority)
    return { authority, payload, payloadSha256, probeBody, probeSha256, primary: firstRelay, alternate: secondRelay, close }
  } catch (error) {
    await close()
    throw error
  }
}

function parseResponse(head) {
  const [start, ...lines] = head.split('\r\n')
  const status = Number(/^HTTP\/1\.[01] (\d{3})(?: |$)/.exec(start)?.[1] ?? 0)
  const headers = Object.fromEntries(lines.map((line) => {
    const boundary = line.indexOf(':')
    return [line.slice(0, boundary).toLowerCase(), line.slice(boundary + 1).trim()]
  }))
  return { status, headers }
}

export async function requestThrough(port, fixture, { kind = 'probe', wantedExit = 'primary', timeoutMs = 7000, onFirstByte } = {}) {
  const start = performance.now()
  const socket = net.connect({ host, port })
  socket.setNoDelay(true)
  let firstByteMs = null
  let lastByteMs = null
  let largestGapMs = 0
  let deliveredBytes = 0
  let exit = null
  const expired = setTimeout(() => socket.destroy(new Error(`request timed out after ${timeoutMs} ms`)), timeoutMs)
  socket.on('error', () => {})
  try {
    socket.write(`CONNECT ${fixture.authority} HTTP/1.1\r\nHost: ${fixture.authority}\r\n\r\n`)
    const connect = parseResponse(await readHead(socket))
    if (connect.status !== 200) throw new Error(`CONNECT returned HTTP ${connect.status}`)
    const upload = kind === 'upload'
    const body = upload ? fixture.payload : null
    socket.write(`${upload ? 'POST' : 'GET'} /${kind} HTTP/1.1\r\nHost: ${fixture.authority}\r\nConnection: close\r\n${body ? `Content-Length: ${body.length}\r\n` : ''}\r\n`)
    if (body) socket.write(body)
    const { status, headers } = parseResponse(await readHead(socket))
    exit = headers['x-benchmark-exit'] ?? null
    if (status !== 200) throw new Error(`origin returned HTTP ${status}`)
    if (exit !== wantedExit) throw new Error(`expected ${wantedExit} exit, received ${exit}`)
    const expectedLength = kind === 'download' ? fixture.payload.length : fixture.probeBody.length
    const expectedSha256 = kind === 'download' ? fixture.payloadSha256 : fixture.probeSha256
    if (Number(headers['content-length']) !== expectedLength) throw new Error('origin returned an unexpected content length')

    const digest = createHash('sha256')
    for await (const chunk of socket) {
      const now = performance.now() - start
      if (firstByteMs === null) {
        firstByteMs = now
        onFirstByte?.()
      } else {
        largestGapMs = Math.max(largestGapMs, now - lastByteMs)
      }
      lastByteMs = now
      deliveredBytes += chunk.length
      digest.update(chunk)
      if (deliveredBytes >= expectedLength) break
    }
    if (deliveredBytes !== expectedLength || digest.digest('hex') !== expectedSha256) throw new Error('incomplete or corrupted response body')
    if (upload) {
      deliveredBytes = Number(headers['x-benchmark-upload-bytes'])
      if (deliveredBytes !== body.length || headers['x-benchmark-upload-sha256'] !== fixture.payloadSha256) throw new Error('origin did not verify the upload')
    }
    return result(true)
  } catch (error) {
    return { ...result(false), error: error.message }
  } finally {
    clearTimeout(expired)
    socket.destroy()
  }

  function result(ok) {
    const elapsedMs = performance.now() - start
    return { ok, exit, elapsedMs, firstByteMs, largestGapMs, deliveredBytes, effectiveMbps: ok ? deliveredBytes * 8 / elapsedMs / 1000 : null }
  }
}
