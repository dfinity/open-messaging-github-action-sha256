// The three addresses a post can go to, and nothing else.
//
//   a channel webhook            https://<host>/api/hooks/WH-<4..9 digits>/<64 hex>
//   a sender, with a credential  https://<host>/api/senders/SN-<4..9 digits>/<64 hex>
//   a sender, keyless            https://<canister id>.<host>/api/senders/SN-<4..9 digits>
//
// An address is checked as text, never repaired: what is not exactly one of
// the three is refused with its reason, and no request is made. Only the
// writing is evened out: blanks around the value are dropped, the scheme and
// the host are read in any letter case, and a port is read as its number.

import { crc32 } from 'node:zlib'

const WEBHOOK_PATH = /^\/api\/hooks\/(WH-[0-9]{4,9})\/([0-9a-f]{64})$/
const SENDER_PATH = /^\/api\/senders\/(SN-[0-9]{4,9})(?:\/([0-9a-f]{64}))?$/
const HOST_NAME = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/
const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567'

/**
 * @typedef {object} Address
 * @property {'webhook' | 'sender'} kind
 * @property {string} id The id that may be printed: `WH-0007`, `SN-0001`.
 * @property {boolean} keyless A sender's address without its credential.
 * @property {string | null} gatewayId The gateway's canister id, read from the host (keyless only).
 * @property {'http:' | 'https:'} protocol
 * @property {string} hostname Lower case; an IPv6 literal without its brackets.
 * @property {number} port
 * @property {string} hostHeader
 * @property {string} path
 * @property {boolean} local A loopback host: connected to on this machine, never through a proxy.
 * @property {string} href The address, normalised.
 */

/**
 * @typedef {{ address: Address, problem?: undefined } | { problem: string, address?: undefined }} AddressResult
 */

/**
 * Is `text` the text form of a principal of 1 to 29 bytes? A canister id is
 * one. Nothing in the text tells a canister id from another principal.
 * @param {string} text
 * @returns {boolean}
 */
export function isPrincipalText(text) {
  if (text.length > 63 || !/^(?:[a-z2-7]{5}-)+[a-z2-7]{1,5}$/.test(text)) return false
  const digits = text.replaceAll('-', '')
  const bytes = []
  let bits = 0
  let value = 0
  for (const c of digits) {
    value = (value << 5) | BASE32.indexOf(c)
    bits += 5
    if (bits >= 8) {
      bits -= 8
      bytes.push((value >>> bits) & 0xff)
    }
  }
  if (bits >= 5) return false // a last digit that adds no bit to a byte is not the bytes' text
  if ((value & ((1 << bits) - 1)) !== 0) return false // the unused bits of the last digit are zero
  if (bytes.length < 5 || bytes.length > 33) return false
  const body = Buffer.from(bytes.slice(4))
  return crc32(body) === Buffer.from(bytes.slice(0, 4)).readUInt32BE(0)
}

/**
 * Is `hostname` this machine?
 * @param {string} hostname
 * @returns {boolean}
 */
export function isLoopback(hostname) {
  return hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === '127.0.0.1' || hostname === '::1'
}

/**
 * A text with its percent escapes read. An escape that reads as no text stays
 * as it is written, and so does a percent sign that begins no escape; the
 * escapes beside either are read all the same.
 * @param {string} text
 * @returns {string}
 */
function unescaped(text) {
  return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    let out = ''
    let at = 0
    while (at < run.length) {
      // One character is written as one to four escapes: the shortest stretch from here that reads is that character.
      let took = 0
      for (let count = 1; count <= 4 && at + 3 * count <= run.length && took === 0; count += 1) {
        try {
          out += decodeURIComponent(run.slice(at, at + 3 * count))
          took = count
        } catch {
          // Not a character yet: one more escape, if there is one.
        }
      }
      if (took === 0) {
        out += run.slice(at, at + 3)
        took = 1
      }
      at += 3 * took
    }
    return out
  })
}

/**
 * What must be masked of an address input, valid or not: the whole value, a
 * user name and password before the host (together, and the password by
 * itself), and every long piece after the host, since a credential is a piece
 * of the path. A value that does not begin with a scheme has no host to this
 * function: all of it is cut into pieces, the host among them, and a user name
 * and password are not masked by themselves.
 *
 * No mask holds a blank or a line break: the runner masks every line of a
 * mask, however short. A value of several words is masked by its pieces, and
 * a piece ends at a blank or a line break too. A credential is also a mask
 * without what stands beside it (a quote, a full stop, a bracket), and so is
 * one written with percent escapes once they are read: the value is looked at
 * as it is written and with its escapes read.
 * @param {string} raw
 * @returns {string[]}
 */
export function maskCandidates(raw) {
  const text = raw.trim()
  /** @type {Set<string>} */
  const out = new Set()
  /** @param {string} piece */
  const add = (piece) => {
    if (piece !== '') out.add(piece)
  }
  if (!/\s/.test(text)) add(text)
  for (const form of new Set([text, unescaped(text)])) {
    const authority = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(form)
    const login = authority?.[1]?.includes('@') ? authority[1].slice(0, authority[1].lastIndexOf('@')) : ''
    for (const word of login.split(/\s+/)) {
      add(word)
      if (word.includes(':')) add(word.slice(word.indexOf(':') + 1))
    }
    const rest = authority ? form.slice(authority[0].length) : form
    for (const piece of rest.split(/[/?#&=\s]/)) if (piece.length >= 16) out.add(piece)
    for (const [run] of rest.matchAll(/[A-Za-z0-9_-]{16,}/g)) out.add(run)
  }
  return [...out]
}

/**
 * Why a path that is none of the three is refused.
 * @param {'webhook' | 'sender'} kind
 * @param {string} path
 * @returns {string}
 */
function pathProblem(kind, path) {
  if (path.startsWith('/webhooks/')) {
    return 'this is the older form of a webhook address (/webhooks/...): replace the address on the channel\'s Integrations tab, which moves the webhook to the Slack format'
  }
  if (/\/github\/?$/.test(path)) return 'this is the address of a GitHub webhook, which GitHub itself posts to: it is not a posting address'
  if (/^\/api\/senders\/[^/]+\/[^/]+\/[a-z]{1,32}\/?$/.test(path)) {
    return 'this address has a word after the credential: it asks the sender something or changes a message. The posting address ends at the sender\'s credential, or at its id'
  }
  if (/^\/api\/senders\/[^/]+\/(?:find|update|delete|events|answer)\/?$/.test(path)) {
    return 'this address has a word after the sender\'s id, and the action only posts: the posting address ends at the sender\'s credential, or at its id'
  }
  if (kind === 'webhook' && path.startsWith('/api/senders/')) return 'this is a sender\'s address: pass it as `sender`, with `channel`'
  if (kind === 'sender' && path.startsWith('/api/hooks/')) return 'this is a webhook\'s address: pass it as `webhook`'
  return kind === 'webhook'
    ? 'the path must be /api/hooks/WH-<4 to 9 digits>/<64 lower-case hex digits>, with nothing after it'
    : 'the path must be /api/senders/SN-<4 to 9 digits>, with or without /<64 lower-case hex digits> after it'
}

/**
 * Read a `webhook` or `sender` input.
 * @param {'webhook' | 'sender'} kind
 * @param {string} raw
 * @returns {AddressResult}
 */
export function parseAddress(kind, raw) {
  const text = raw.trim()
  if (text === '') return { problem: 'the address is empty' }
  // eslint-disable-next-line no-control-regex
  if (/[\s\u0000-\u001f\u007f]/.test(text)) return { problem: 'the address holds a blank or a line break' }
  if (/^["'`<(\[{]/.test(text) || /["'`>)}]$/.test(text)) return { problem: 'the address stands in quotes or brackets: store the address alone' }
  if (text.startsWith('//')) return { problem: 'the address must start with https://' }
  if (text.startsWith('/')) {
    return { problem: 'the address has no host: the install\'s gateway is not wired, and its operator is the one to ask' }
  }
  const parts = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/i.exec(text)
  if (!parts) return { problem: 'the address must start with https://' }
  const scheme = (parts[1] ?? '').toLowerCase()
  const authority = parts[2] ?? ''
  const path = parts[3] ?? ''
  if (scheme !== 'https' && scheme !== 'http') return { problem: 'the address must start with https://' }
  if (parts[4] !== undefined || parts[5] !== undefined) return { problem: 'the address holds a query or a fragment' }
  if (authority.includes('@')) return { problem: 'the address holds a user name or a password' }

  const hostPort = /^(\[[^\]]*\]|[^:]*)(?::([0-9]{1,5}))?$/.exec(authority)
  if (!hostPort) return { problem: 'the host or the port of the address is not valid' }
  const host = (hostPort[1] ?? '').toLowerCase()
  /** @type {string} */
  let hostname
  if (host.startsWith('[')) {
    if (host !== '[::1]') return { problem: 'the only IPv6 host taken is [::1]' }
    hostname = '::1'
  } else {
    if (!HOST_NAME.test(host)) return { problem: 'the host of the address is not a host name' }
    // A host whose last label is a number is read as an IPv4 address, however the rest is written.
    if (/^(?:[0-9]+|0x[0-9a-f]*)$/.test(host.split('.').at(-1) ?? '') && host !== '127.0.0.1') {
      return { problem: 'the only IPv4 host taken is 127.0.0.1' }
    }
    hostname = host
  }
  const local = isLoopback(hostname)
  if (scheme === 'http' && !local) return { problem: 'the address must start with https:// (http:// is taken for localhost only)' }
  const defaultPort = scheme === 'https' ? 443 : 80
  const port = hostPort[2] === undefined ? defaultPort : Number(hostPort[2])
  if (port < 1 || port > 65535) return { problem: 'the port of the address is not a port' }
  const labels = hostname.split('.')
  if (labels.includes('raw')) return { problem: 'the host holds a `raw` label, which is served unverified: remove `raw.` from the address' }

  const match = (kind === 'webhook' ? WEBHOOK_PATH : SENDER_PATH).exec(path)
  if (!match) return { problem: pathProblem(kind, path) }
  const id = match[1] ?? ''
  const keyless = kind === 'sender' && match[2] === undefined

  /** @type {string | null} */
  let gatewayId = null
  if (keyless) {
    const first = labels[0] ?? ''
    if (labels.length < 2 || !isPrincipalText(first)) {
      return {
        problem: 'a sender\'s address without its credential must have the gateway\'s canister id as the first label of its host (as in <canister id>.icp0.io): the identity token is asked for that canister',
      }
    }
    gatewayId = first
  }

  const hostText = hostname === '::1' ? '[::1]' : hostname
  const hostHeader = port === defaultPort ? hostText : `${hostText}:${port}`
  return {
    address: {
      kind,
      id,
      keyless,
      gatewayId,
      protocol: scheme === 'https' ? 'https:' : 'http:',
      hostname,
      port,
      hostHeader,
      path,
      local,
      href: `${scheme}://${hostHeader}${path}`,
    },
  }
}
