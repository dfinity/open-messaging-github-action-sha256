// A certificate for a test's own TLS server, made in the test: a key pair
// from node:crypto and a self-signed X.509 v3 certificate written by a small
// DER writer. No openssl binary runs, and nothing is stored in the
// repository.
//
//   import { makeCertificate } from './helpers/tls.mjs'
//
//   const certificate = makeCertificate({ names: ['localhost'], ips: ['127.0.0.1'] })
//   const door = await startDoor({ tls: certificate })           // { key, cert }, both PEM
//   // a client that trusts it:        send(url, { ca: certificate.cert })
//   // a child process that trusts it: runAction({ ..., extraCaCerts: certificate.cert })
//   // without either, the certificate is refused: it is signed by nobody a machine knows
//
// makeCertificate({ names, ips, commonName, validFrom, validTo, days })
//   names        DNS names of the subjectAltName (['localhost'])
//   ips          IP addresses of the subjectAltName (['127.0.0.1']); IPv6 in its usual text
//   commonName   the subject's and issuer's name (the first name, or the first address)
//   validFrom    a Date (yesterday)
//   validTo      a Date (`days` after today; 3)
//   -> { key, cert, der, validFrom, validTo, serial }
//      key    the private key, PKCS#8 PEM (EC, P-256)
//      cert   the certificate, PEM: version 3, signed with its own key (ECDSA with SHA-256),
//             basicConstraints critical with CA true, subjectAltName with the names and addresses
//      der    the certificate's DER bytes

import { generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import net from 'node:net'

/**
 * A DER length.
 * @param {number} n
 * @returns {Buffer}
 */
function lengthOf(n) {
  if (n < 0x80) return Buffer.from([n])
  const bytes = []
  for (let rest = n; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256)
  return Buffer.from([0x80 | bytes.length, ...bytes])
}

/**
 * One DER value: its tag, its length and its content.
 * @param {number} tag
 * @param {...Uint8Array} parts
 * @returns {Buffer}
 */
function tlv(tag, ...parts) {
  const content = Buffer.concat(parts)
  return Buffer.concat([Buffer.from([tag]), lengthOf(content.length), content])
}

/** @param {...Uint8Array} items */
const sequence = (...items) => tlv(0x30, ...items)
/** @param {...Uint8Array} items */
const set = (...items) => tlv(0x31, ...items)
/** @param {Uint8Array} bytes */
const octetString = (bytes) => tlv(0x04, bytes)
/** @param {Uint8Array} bytes */
const bitString = (bytes) => tlv(0x03, Buffer.from([0]), bytes)
/** @param {string} text */
const utf8String = (text) => tlv(0x0c, Buffer.from(text, 'utf8'))
/** @param {boolean} value */
const boolean = (value) => tlv(0x01, Buffer.from([value ? 0xff : 0x00]))
/**
 * A value under a context tag that wraps it.
 * @param {number} n
 * @param {...Uint8Array} items
 */
const explicit = (n, ...items) => tlv(0xa0 | n, ...items)
/**
 * Bytes under a context tag that replaces their own.
 * @param {number} n
 * @param {Uint8Array} bytes
 */
const implicit = (n, bytes) => tlv(0x80 | n, bytes)

/**
 * A non-negative INTEGER from its big-endian bytes.
 * @param {Uint8Array} bytes
 * @returns {Buffer}
 */
function integer(bytes) {
  let from = 0
  while (from < bytes.length - 1 && bytes[from] === 0) from += 1
  const magnitude = Buffer.from(bytes.subarray(from))
  return tlv(0x02, (magnitude[0] ?? 0) >= 0x80 ? Buffer.concat([Buffer.from([0]), magnitude]) : magnitude)
}

/**
 * An OBJECT IDENTIFIER from its dotted text.
 * @param {string} dotted
 * @returns {Buffer}
 */
function oid(dotted) {
  const arcs = dotted.split('.').map(Number)
  const bytes = [40 * (arcs[0] ?? 0) + (arcs[1] ?? 0)]
  for (const arc of arcs.slice(2)) {
    const group = [arc % 128]
    for (let rest = Math.floor(arc / 128); rest > 0; rest = Math.floor(rest / 128)) group.unshift((rest % 128) | 0x80)
    bytes.push(...group)
  }
  return tlv(0x06, Buffer.from(bytes))
}

/**
 * A time: UTCTime up to 2049, GeneralizedTime from 2050.
 * @param {Date} date
 * @returns {Buffer}
 */
function time(date) {
  /** @param {number} n */
  const two = (n) => String(n).padStart(2, '0')
  const rest = `${two(date.getUTCMonth() + 1)}${two(date.getUTCDate())}${two(date.getUTCHours())}${two(date.getUTCMinutes())}${two(date.getUTCSeconds())}Z`
  const year = date.getUTCFullYear()
  return year < 2050 ? tlv(0x17, Buffer.from(`${two(year % 100)}${rest}`, 'ascii')) : tlv(0x18, Buffer.from(`${String(year).padStart(4, '0')}${rest}`, 'ascii'))
}

/**
 * The bytes of an IP address: 4 for IPv4, 16 for IPv6.
 * @param {string} text
 * @returns {Buffer}
 */
function addressBytes(text) {
  if (net.isIPv4(text)) return Buffer.from(text.split('.').map(Number))
  if (!net.isIPv6(text) || text.includes('.') || text.includes('%')) throw new TypeError('makeCertificate: an address is IPv4, or IPv6 in hex groups')
  const halves = text.split('::')
  const left = (halves[0] ?? '') === '' ? [] : (halves[0] ?? '').split(':')
  const right = halves.length < 2 || halves[1] === '' ? [] : (halves[1] ?? '').split(':')
  const groups = halves.length < 2 ? left : [...left, ...new Array(8 - left.length - right.length).fill('0'), ...right]
  const out = Buffer.alloc(16)
  groups.forEach((group, i) => out.writeUInt16BE(parseInt(group, 16), i * 2))
  return out
}

/**
 * @param {string} label
 * @param {Buffer} der
 * @returns {string}
 */
function pem(label, der) {
  const lines = der.toString('base64').match(/.{1,64}/g) ?? []
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`
}

/**
 * Make a key and a self-signed certificate for a server of a test.
 * @param {object} [options]
 * @param {string[]} [options.names] DNS names the certificate is good for (`['localhost']`).
 * @param {string[]} [options.ips] IP addresses it is good for (`['127.0.0.1']`).
 * @param {string} [options.commonName]
 * @param {Date} [options.validFrom] Yesterday.
 * @param {Date} [options.validTo] `days` after today.
 * @param {number} [options.days] 3.
 * @returns {{ key: string, cert: string, der: Buffer, validFrom: Date, validTo: Date, serial: string }}
 */
export function makeCertificate(options = {}) {
  const names = options.names ?? ['localhost']
  const ips = options.ips ?? ['127.0.0.1']
  for (const name of names) if (!/^[A-Za-z0-9*.-]+$/.test(name)) throw new TypeError('makeCertificate: a name is letters, digits, dots and hyphens')
  const day = 24 * 60 * 60 * 1000
  const validFrom = new Date(Math.floor((options.validFrom?.getTime() ?? Date.now() - day) / 1000) * 1000)
  const validTo = new Date(Math.floor((options.validTo?.getTime() ?? Date.now() + (options.days ?? 3) * day) / 1000) * 1000)
  const commonName = options.commonName ?? names[0] ?? ips[0] ?? 'a test certificate'

  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const serial = randomBytes(16)
  serial[0] = ((serial[0] ?? 0) & 0x7f) | 0x40

  const ecdsaWithSha256 = sequence(oid('1.2.840.10045.4.3.2'))
  const name = sequence(set(sequence(oid('2.5.4.3'), utf8String(commonName))))
  /** @type {Buffer[]} */
  const extensions = [sequence(oid('2.5.29.19'), boolean(true), octetString(sequence(boolean(true))))]
  if (names.length + ips.length > 0) {
    const alternatives = [...names.map((entry) => implicit(2, Buffer.from(entry, 'ascii'))), ...ips.map((entry) => implicit(7, addressBytes(entry)))]
    extensions.push(sequence(oid('2.5.29.17'), octetString(sequence(...alternatives))))
  }
  const toBeSigned = sequence(
    explicit(0, integer(Buffer.from([2]))),
    integer(serial),
    ecdsaWithSha256,
    name,
    sequence(time(validFrom), time(validTo)),
    name,
    /** @type {Buffer} */ (publicKey.export({ type: 'spki', format: 'der' })),
    explicit(3, sequence(...extensions)),
  )
  const der = sequence(toBeSigned, ecdsaWithSha256, bitString(sign('sha256', toBeSigned, privateKey)))
  return {
    key: /** @type {string} */ (privateKey.export({ type: 'pkcs8', format: 'pem' })),
    cert: pem('CERTIFICATE', der),
    der,
    validFrom,
    validTo,
    serial: serial.toString('hex').toUpperCase(),
  }
}
