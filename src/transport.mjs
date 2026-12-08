// One HTTP request.
//
// - Certificates are checked, also under NODE_TLS_REJECT_UNAUTHORIZED=0.
// - A redirect is an answer like any other: it is never followed.
// - At most 4 KB of the answer are read, unless the request asks for more.
// - One deadline covers the lookup, the connection, the handshake and the
//   answer.
// - A failure says whether the request had left: before that nothing was
//   posted; after it, something may have been.
// - The runner's proxy variables are honoured for every host that is not
//   this machine. A proxy variable that is set and names no http or https
//   proxy is not gone past: the request fails before anything is sent.

import http from 'node:http'
import net from 'node:net'
import tls from 'node:tls'

export const ANSWER_MAX_BYTES = 4096
/** The one name every request of the action goes out under. */
export const USER_AGENT = 'open-messaging-github-action/1'
const PROXY_HEAD_MAX_BYTES = 8192

/**
 * @typedef {object} Target
 * @property {'http:' | 'https:'} protocol
 * @property {string} hostname Lower case; an IPv6 literal without its brackets.
 * @property {number} port
 * @property {string} hostHeader
 * @property {string} path
 * @property {boolean} local
 */

/**
 * @typedef {object} HttpRequest
 * @property {'GET' | 'POST'} method
 * @property {Target} target
 * @property {Record<string, string>} headers
 * @property {Uint8Array | null} body
 * @property {number} deadlineMs
 * @property {Record<string, string | undefined>} env
 * @property {number} [maxBytes] How much of the answer is read; 4 KB when not given.
 */

/**
 * @typedef {{ kind: 'answer', status: number, retryAfter: string | undefined, body: Uint8Array, truncated: boolean }} HttpAnswer
 * @typedef {{ kind: 'failure', code: 'timeout' | 'tls_error' | 'network_error' | 'proxy_error', sent: boolean }} HttpFailure
 * @typedef {(request: HttpRequest) => Promise<HttpAnswer | HttpFailure>} Transport
 */

/** A failure while the connection is made. */
class ConnectError extends Error {
  /** @param {'tls_error' | 'network_error' | 'proxy_error'} code */
  constructor(code) {
    super(code)
    this.name = 'ConnectError'
    this.code = code
  }
}

/**
 * Read a URL into a target. Null when it is not an http(s) address of a host.
 * @param {string} text
 * @returns {Target | null}
 */
export function targetOf(text) {
  /** @type {URL} */
  let url
  try {
    url = new URL(text)
  } catch {
    return null
  }
  if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.hostname === '' || url.username !== '' || url.password !== '') return null
  const hostname = url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname
  const local = hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === '127.0.0.1' || hostname === '::1'
  return {
    protocol: url.protocol,
    hostname,
    port: url.port === '' ? (url.protocol === 'https:' ? 443 : 80) : Number(url.port),
    hostHeader: url.host,
    path: `${url.pathname}${url.search}`,
    local,
  }
}

/**
 * Does `no_proxy` take this host out of the proxy's hands? The reading is
 * that of actions/toolkit's http-client, under the MIT licence: Copyright
 * (c) GitHub, Inc.
 * @param {Target} target
 * @param {Record<string, string | undefined>} env
 * @returns {boolean}
 */
export function bypassed(target, env) {
  if (target.local) return true
  const noProxy = env['no_proxy'] || env['NO_PROXY'] || ''
  if (noProxy === '') return false
  // An IPv6 address is listed as an address holds it: in brackets.
  const host = (target.hostname.includes(':') ? `[${target.hostname}]` : target.hostname).toUpperCase()
  const hosts = [host, `${host}:${target.port}`]
  for (const item of noProxy.split(',').map((x) => x.trim().toUpperCase()).filter((x) => x !== '')) {
    if (item === '*') return true
    if (hosts.some((x) => x === item || x.endsWith(`.${item}`) || (item.startsWith('.') && x.endsWith(item)))) return true
  }
  return false
}

/**
 * The value of a proxy variable as an address. A value with no scheme is a
 * host and port, read as the runner itself and curl read it: with `http://`
 * put before it.
 * @param {string} value
 * @returns {URL | null} Null when it does not read as an address.
 */
function proxyAddress(value) {
  try {
    return new URL(value.includes('://') ? value : `http://${value}`)
  } catch {
    return null
  }
}

/**
 * The proxy a request to `target` goes through; null when it goes direct;
 * `unusable` when the variable is set and names no http or https proxy. A
 * proxy that is set is gone through or the request fails: it is never gone
 * past.
 * @param {Target} target
 * @param {Record<string, string | undefined>} env
 * @returns {URL | 'unusable' | null}
 */
export function proxyFor(target, env) {
  if (bypassed(target, env)) return null
  const [lower, upper] = target.protocol === 'https:' ? ['https_proxy', 'HTTPS_PROXY'] : ['http_proxy', 'HTTP_PROXY']
  const value = (env[lower] ?? '').trim() || (env[upper] ?? '').trim()
  if (value === '') return null
  const url = proxyAddress(value)
  return url !== null && (url.protocol === 'http:' || url.protocol === 'https:') && url.hostname !== '' ? url : 'unusable'
}

/**
 * A user name or a password of a proxy's address, as it is sent: each percent
 * escape is read as its byte, and a percent sign that starts no escape stays
 * as it is written (as curl sends it). It never throws.
 * @param {string} text As the URL parser holds it.
 * @returns {Buffer}
 */
function credentialBytes(text) {
  /** @type {Buffer[]} */
  const parts = []
  let at = 0
  for (const escape of text.matchAll(/%[0-9A-Fa-f]{2}/g)) {
    parts.push(Buffer.from(text.slice(at, escape.index), 'utf8'), Buffer.from([Number.parseInt(escape[0].slice(1), 16)]))
    at = escape.index + 3
  }
  parts.push(Buffer.from(text.slice(at), 'utf8'))
  return Buffer.concat(parts)
}

/**
 * The password in a proxy variable, as the variable writes it: what stands
 * between the first `:` of the part before the last `@` of the host's part
 * and that `@`. Empty when there is none. The value is read where an
 * address reads it, in the form `proxyAddress` hands on: an address drops
 * every tab and line break wherever it stands and the controls and blanks
 * at its ends, reads a scheme only at its start, and passes over every
 * slash behind it; the host's part ends at the next slash, backslash, `?`
 * or `#`. What is given is the text of the variable between those two
 * signs, any tab or line break in it kept.
 * @param {string} value
 * @returns {string}
 */
function writtenPassword(value) {
  const input = value.includes('://') ? value : `http://${value}`
  /** @type {number[]} */
  const from = []
  let flat = ''
  for (let i = 0; i < input.length; i += 1) {
    const ch = input.charAt(i)
    if (ch === '\t' || ch === '\n' || ch === '\r') continue
    flat += ch
    from.push(i)
  }
  let lo = 0
  let hi = flat.length
  while (lo < hi && flat.charCodeAt(lo) <= 0x20) lo += 1
  while (hi > lo && flat.charCodeAt(hi - 1) <= 0x20) hi -= 1
  const scheme = /^[A-Za-z][A-Za-z0-9+.-]*:/.exec(flat.slice(lo, hi))
  if (scheme === null) return ''
  let start = lo + scheme[0].length
  while (start < hi && (flat.charAt(start) === '/' || flat.charAt(start) === '\\')) start += 1
  const length = flat.slice(start, hi).search(/[/\\?#]/)
  const authority = flat.slice(start, length === -1 ? hi : start + length)
  const at = authority.lastIndexOf('@')
  const colon = authority.indexOf(':')
  if (at === -1 || colon === -1 || colon > at) return ''
  return input.slice((from[start + colon] ?? 0) + 1, from[start + at] ?? 0)
}

/**
 * What must never be printed of the proxy settings: a proxy's password, as
 * the variable writes it, as the address holds it, and as it is sent.
 * @param {Record<string, string | undefined>} env
 * @returns {string[]}
 */
export function proxySecrets(env) {
  /** @type {string[]} */
  const out = []
  for (const name of ['https_proxy', 'HTTPS_PROXY', 'http_proxy', 'HTTP_PROXY']) {
    const value = (env[name] ?? '').trim()
    const password = proxyAddress(value)?.password ?? ''
    if (password === '') continue
    for (const form of [writtenPassword(value), password, credentialBytes(password).toString('utf8')]) {
      if (form !== '' && !out.includes(form)) out.push(form)
    }
  }
  return out
}

/**
 * `localhost` and every name under it are this machine, whatever the
 * resolver says.
 * @param {string} _hostname
 * @param {{ all?: boolean, family?: number | string }} options
 * @param {(err: Error | null, address: string | { address: string, family: number }[], family?: number) => void} callback
 */
function loopbackLookup(_hostname, options, callback) {
  const four = { address: '127.0.0.1', family: 4 }
  const six = { address: '::1', family: 6 }
  const wanted = options.family === 6 || options.family === 'IPv6' ? [six] : options.family === 4 || options.family === 'IPv4' ? [four] : [four, six]
  if (options.all) callback(null, wanted)
  else callback(null, (wanted[0] ?? four).address, (wanted[0] ?? four).family)
}

/**
 * @param {string} hostname
 * @param {number} port
 * @param {{ destroy(): unknown }[]} open
 * @returns {Promise<net.Socket>}
 */
function tcp(hostname, port, open) {
  return new Promise((resolve, reject) => {
    /** @type {net.NetConnectOpts} */
    const options = { host: hostname, port }
    if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
      options.lookup = /** @type {net.LookupFunction} */ (/** @type {unknown} */ (loopbackLookup))
      // Node gives an address 250 ms before it tries the next: a process held up that long would give up the
      // connection 127.0.0.1 took and try ::1. A refusal still moves on to ::1 as soon as it comes.
      options.autoSelectFamilyAttemptTimeout = 5_000
    }
    const socket = net.connect(options)
    open.push(socket)
    socket.on('error', () => {}) // an error after the listeners below are gone is no exception
    const onError = () => reject(new ConnectError('network_error'))
    socket.once('error', onError)
    socket.once('connect', () => {
      socket.removeListener('error', onError)
      resolve(socket)
    })
  })
}

/**
 * @param {net.Socket | tls.TLSSocket} socket
 * @param {string} hostname
 * @param {{ destroy(): unknown }[]} open
 * @returns {Promise<tls.TLSSocket>}
 */
function secure(socket, hostname, open) {
  return new Promise((resolve, reject) => {
    const secured = tls.connect({
      socket,
      host: hostname,
      servername: net.isIP(hostname) === 0 ? hostname : undefined,
      rejectUnauthorized: true, // stated, so that no environment variable can turn it off
      ALPNProtocols: ['http/1.1'],
      minVersion: 'TLSv1.2',
    })
    open.push(secured)
    secured.on('error', () => {}) // as in tcp()
    // Node records a certificate it did not accept (the chain, or the name)
    // before it closes the connection. A handshake that fails for another
    // reason leaves that record empty: no certificate was judged.
    const onError = () => reject(new ConnectError(secured.authorizationError ? 'tls_error' : 'network_error'))
    secured.once('error', onError)
    secured.once('secureConnect', () => {
      if (!secured.authorized) {
        reject(new ConnectError('tls_error'))
        return
      }
      secured.removeListener('error', onError)
      resolve(secured)
    })
  })
}

/**
 * Open a tunnel to `target` through an HTTP proxy (CONNECT).
 * @param {URL} proxy
 * @param {Target} target
 * @param {{ destroy(): unknown }[]} open
 * @returns {Promise<net.Socket | tls.TLSSocket>}
 */
async function tunnel(proxy, target, open) {
  const proxyHost = proxy.hostname.startsWith('[') ? proxy.hostname.slice(1, -1) : proxy.hostname
  const proxyPort = proxy.port === '' ? (proxy.protocol === 'https:' ? 443 : 80) : Number(proxy.port)
  /** @type {net.Socket | tls.TLSSocket} */
  let socket = await tcp(proxyHost, proxyPort, open)
  if (proxy.protocol === 'https:') socket = await secure(socket, proxyHost, open)
  const authority = `${target.hostname.includes(':') ? `[${target.hostname}]` : target.hostname}:${target.port}`
  let head = `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n`
  if (proxy.username !== '' || proxy.password !== '') {
    const credentials = Buffer.concat([credentialBytes(proxy.username), Buffer.from(':'), credentialBytes(proxy.password)])
    head += `Proxy-Authorization: Basic ${credentials.toString('base64')}\r\n`
  }
  head += '\r\n'
  const tunnelled = socket
  return new Promise((resolve, reject) => {
    /** @type {Buffer[]} */
    const chunks = []
    let size = 0
    const giveUp = () => {
      cleanup()
      reject(new ConnectError('network_error'))
    }
    /** @param {Buffer} chunk */
    const onData = (chunk) => {
      chunks.push(chunk)
      size += chunk.length
      // Held to its size however it is cut into chunks: no byte may follow the answer, so all that came is the answer.
      if (size > PROXY_HEAD_MAX_BYTES) {
        giveUp()
        return
      }
      const text = Buffer.concat(chunks).toString('latin1')
      const end = text.indexOf('\r\n\r\n')
      if (end === -1) return
      // The client speaks first in the tunnel: bytes after the proxy's answer are not expected.
      if (!/^HTTP\/1\.[01] 200(?: |\r\n)/.test(text) || end + 4 !== text.length) {
        giveUp()
        return
      }
      cleanup()
      resolve(tunnelled)
    }
    const cleanup = () => {
      tunnelled.removeListener('data', onData)
      tunnelled.removeListener('error', giveUp)
      tunnelled.removeListener('close', giveUp)
      tunnelled.pause()
    }
    tunnelled.on('data', onData)
    tunnelled.once('error', giveUp)
    tunnelled.once('close', giveUp)
    tunnelled.write(head)
  })
}

/**
 * @param {HttpRequest} request
 * @param {{ destroy(): unknown }[]} open
 * @returns {Promise<net.Socket | tls.TLSSocket>}
 */
async function connect(request, open) {
  const { target } = request
  const proxy = proxyFor(target, request.env)
  if (proxy === 'unusable') throw new ConnectError('proxy_error')
  /** @type {net.Socket | tls.TLSSocket} */
  let socket = proxy === null ? await tcp(target.hostname, target.port, open) : await tunnel(proxy, target, open)
  if (target.protocol === 'https:') socket = await secure(socket, target.hostname, open)
  return socket
}

/**
 * Make one request and read its answer.
 * @type {Transport}
 */
export function httpRequest(request) {
  return new Promise((resolve) => {
    /** @type {{ destroy(): unknown }[]} */
    const open = []
    let settled = false
    let sent = false

    /** @param {HttpAnswer | HttpFailure} result */
    const finish = (result) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      // The outermost first: a connection that is closed under the one it carries makes Node's HTTP reader end twice.
      for (const socket of open.reverse()) socket.destroy()
      resolve(result)
    }
    /** @param {HttpFailure['code']} code */
    const fail = (code) => finish({ kind: 'failure', code, sent })
    const timer = setTimeout(() => fail('timeout'), Math.max(1, request.deadlineMs))

    connect(request, open).then(
      (socket) => {
        if (settled) {
          socket.destroy()
          return
        }
        /** @type {Record<string, string>} */
        const headers = { ...request.headers, host: request.target.hostHeader, connection: 'close' }
        if (request.body !== null) headers['content-length'] = String(request.body.length)
        const maxBytes = request.maxBytes ?? ANSWER_MAX_BYTES
        /** @type {http.ClientRequest} */
        let outgoing
        try {
          // No `agent` option: an agent, also the one `agent: false` makes,
          // opens a connection of its own and never asks `createConnection`.
          outgoing = http.request({
            method: request.method,
            path: request.target.path,
            headers,
            setHost: false,
            createConnection: () => socket,
          })
        } catch {
          // A header or a path that cannot be sent: nothing left this machine.
          fail('network_error')
          return
        }
        let answered = false
        outgoing.on('error', () => fail('network_error'))
        // An answer that switches protocols is an answer too: its status is read, and the connection is dropped.
        outgoing.once('upgrade', (incoming) => {
          answered = true
          finish({ kind: 'answer', status: incoming.statusCode ?? 0, retryAfter: undefined, body: Buffer.alloc(0), truncated: false })
        })
        // A request that closes with no answer and no error has failed all the same.
        outgoing.once('close', () => {
          if (!answered) fail('network_error')
        })
        // The request travels on the connection made above, or not at all.
        outgoing.once('socket', (used) => {
          if (used !== socket) {
            used.destroy()
            outgoing.destroy()
            fail('network_error')
            return
          }
          // A tunnel is held back until its reader is there, and Node's HTTP reader does not let it go by itself.
          used.resume()
        })
        outgoing.once('response', (incoming) => {
          answered = true
          /** @type {Buffer[]} */
          const chunks = []
          let size = 0
          const answer = (/** @type {boolean} */ truncated) => {
            const retryAfter = incoming.headers['retry-after']
            finish({
              kind: 'answer',
              status: incoming.statusCode ?? 0,
              retryAfter: typeof retryAfter === 'string' ? retryAfter : undefined,
              body: Buffer.concat(chunks),
              truncated,
            })
          }
          incoming.on('data', (/** @type {Buffer} */ chunk) => {
            const room = maxBytes - size
            if (chunk.length > room) {
              chunks.push(chunk.subarray(0, room))
              size = maxBytes
              answer(true)
              return
            }
            chunks.push(chunk)
            size += chunk.length
          })
          incoming.once('end', () => answer(false))
          incoming.on('error', () => fail('network_error'))
          incoming.once('close', () => fail('network_error'))
        })
        sent = true
        outgoing.end(request.body === null ? undefined : Buffer.from(request.body))
      },
      (error) => fail(error instanceof ConnectError ? error.code : 'network_error'),
    )
  })
}
