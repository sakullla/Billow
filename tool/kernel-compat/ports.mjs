// Loopback port allocation for the address the fixture will bind.
import dgram from 'node:dgram'
import net from 'node:net'
import { randomInt } from 'node:crypto'

// Source address for harness connections. A fixture that expects traffic from loopback must
// declare lan-allowed-ips, because the pinned mixed inbound refuses other client ranges by
// default. KC_CLIENT_HOST overrides the address for runs on other interfaces.
export const clientHost = process.env.KC_CLIENT_HOST || '127.0.0.1'

export function reservePort(host = '127.0.0.1') {
  return new Promise((resolvePort, rejectPort) => {
    const server = net.createServer()
    server.unref()
    server.once('error', rejectPort)
    server.listen({ port: 0, host }, () => {
      const { port } = server.address()
      server.close(() => resolvePort(port))
    })
  })
}

// Mihomo's mixed inbound binds TCP and UDP on the same port. On Windows,
// availability in the TCP port pool does not imply availability in UDP.
export async function reserveMixedPort() {
  const busy = (error) => ['EACCES', 'EADDRINUSE'].includes(error.code)
  for (let attempt = 0; attempt < 50; attempt += 1) {
    const udp = dgram.createSocket('udp4')
    // Windows can exclude an entire sequential ephemeral range for just
    // one transport, so sample dedicated test ports and check both sockets.
    const candidate = process.platform === 'win32' ? randomInt(20000, 48000) : 0
    let port
    try {
      port = await new Promise((done, reject) => {
        udp.once('error', reject)
        udp.bind(candidate, '127.0.0.1', () => done(udp.address().port))
      })
    } catch (error) {
      udp.close()
      if (busy(error)) continue
      throw error
    }
    const available = await new Promise((done, reject) => {
      const tcp = net.createServer()
      tcp.once('error', (error) => {
        if (busy(error)) done(false)
        else reject(error)
      })
      tcp.listen({ port, host: '127.0.0.1' }, () => tcp.close(() => done(true)))
    }).finally(() => new Promise((done) => udp.close(done)))
    if (available) return port
  }
  throw new Error('could not allocate a loopback TCP and UDP port')
}

export async function allocatePorts({ mixed = true, controller = false } = {}) {
  const ports = {}
  const used = new Set()
  const next = async () => {
    for (let attempt = 0; attempt < 50; attempt += 1) {
      const port = await reservePort()
      if (!used.has(port)) {
        used.add(port)
        return port
      }
    }
    throw new Error('could not allocate a distinct loopback port')
  }
  if (mixed) ports.mixed = await next()
  if (controller) ports.controller = await next()
  return ports
}

// True when nothing accepts TCP connections on the loopback port.
export async function checkPortFree(port, host = '127.0.0.1', timeoutMs = 250) {
  return new Promise((resolveFree) => {
    const socket = net.connect({ port, host })
    const done = (free) => {
      socket.destroy()
      resolveFree(free)
    }
    socket.setTimeout(timeoutMs, () => done(true))
    socket.once('connect', () => done(false))
    socket.once('error', () => done(true))
  })
}
