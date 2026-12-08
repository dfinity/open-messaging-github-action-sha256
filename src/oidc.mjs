// The run's identity token: how a sender is proved without a credential.
//
// - The audience is built here and nowhere else. It is made of the
//   gateway's canister id, the sender's id and the digest of the very
//   bytes of the body: a token asked for one post serves no other.
// - The token is asked of the runner's ID-token service, and the runner's
//   request token goes to that service only.
// - A token is checked before it is sent, so that a failure reads as its
//   cause. Nothing here judges the clock: that is the door's.

import { createHash } from 'node:crypto'
import { USER_AGENT, targetOf } from './transport.mjs'

/** The one issuer the door accepts. */
export const ISSUER = 'https://token.actions.githubusercontent.com'
/** The longest token the door reads, in characters. */
export const TOKEN_MAX_CHARS = 8192
/** The longest a token may live, in seconds. */
export const LIFE_MAX_S = 600
/** How much of the ID-token service's answer is read. */
export const TOKEN_ANSWER_MAX_BYTES = 32_768
/** How much of one claim the log prints, in characters. */
export const FACT_MAX_CHARS = 200
/** Where an Open Messaging administrator adds a trust rule. */
export const RULES_PLACE = "Settings, Enterprise-wide, Governance, Senders, the sender's GitHub Actions line"

/**
 * @typedef {'format' | 'signing' | 'audience' | 'issuer' | 'enterprise_issuer' | 'lifetime' | 'jti' | 'ids'} Check
 */

/**
 * @typedef {{ kind: 'token', token: string, claims: Record<string, unknown> }
 *   | { kind: 'none', reason: 'no_variables' | 'bad_address' }
 *   | { kind: 'unverified' }
 *   | { kind: 'no_route' }
 *   | { kind: 'retry', retryAfter?: string }
 *   | { kind: 'bad', check: Check }} TokenResult
 */

/**
 * @typedef {object} RunFacts What a trust rule names of a run.
 * @property {string} ownerId
 * @property {string} repositoryId
 * @property {string} workflow
 * @property {string} event
 * @property {string} environment
 */

/**
 * The audience a token must be issued for.
 * @param {string} gatewayId The gateway's canister id.
 * @param {string} senderId
 * @param {Uint8Array} body The body, byte for byte as it is sent.
 * @returns {string}
 */
export function audienceFor(gatewayId, senderId, body) {
  return `open-messaging:${gatewayId}:${senderId}:${createHash('sha256').update(body).digest('hex')}`
}

/**
 * Is `part` the base64url writing of some bytes: the URL alphabet, no
 * padding, and no bit or character more than the bytes need?
 * @param {string} part
 * @returns {boolean}
 */
function isBase64Url(part) {
  return /^[A-Za-z0-9_-]+$/.test(part) && Buffer.from(part, 'base64url').toString('base64url') === part
}

/**
 * @param {string} part One part of a token.
 * @returns {Record<string, unknown> | null}
 */
function decodePart(part) {
  try {
    const parsed = /** @type {unknown} */ (JSON.parse(Buffer.from(part, 'base64url').toString('utf8')))
    return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) ? /** @type {Record<string, unknown>} */ (parsed) : null
  } catch {
    return null
  }
}

/**
 * Is `value` an id as a token carries one: a string of digits, or an integer
 * of zero or more? An integer too large to be read exactly is refused: it
 * could not be printed as the id it is. The issuer writes both ids as
 * strings.
 * @param {unknown} value
 * @returns {boolean}
 */
function isNumericId(value) {
  if (typeof value === 'string') return /^[0-9]+$/.test(value)
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

/**
 * Check a token before it is sent, so that a failure reads as its cause:
 * - `format`: three base64url parts, at most TOKEN_MAX_CHARS characters, a
 *   header and a payload that are JSON objects;
 * - `signing`: RS256, no `crit`, a key id, and a `typ` that is absent or
 *   `JWT`;
 * - `audience`: the one that was asked for;
 * - `issuer`, or `enterprise_issuer` for an enterprise's own;
 * - `lifetime`: whole seconds, at most LIFE_MAX_S of them;
 * - `jti` and `ids`: an id of its own, and the two numeric ids.
 * The door asks more of a token than this, and judges the signature and the
 * clock; what passes here can still be refused there.
 * @param {string} token
 * @param {string} audience The audience that was asked for.
 * @returns {{ ok: true, claims: Record<string, unknown> } | { ok: false, check: Check }}
 */
export function checkToken(token, audience) {
  /** @param {Check} check */
  const bad = (check) => /** @type {const} */ ({ ok: false, check })
  if (token.length === 0 || token.length > TOKEN_MAX_CHARS) return bad('format')
  const parts = token.split('.')
  if (parts.length !== 3 || parts.some((part) => !isBase64Url(part))) return bad('format')
  const header = decodePart(parts[0] ?? '')
  const claims = decodePart(parts[1] ?? '')
  if (header === null || claims === null) return bad('format')

  const type = header['typ']
  if (header['alg'] !== 'RS256' || Object.hasOwn(header, 'crit')) return bad('signing')
  if (type !== undefined && type !== 'JWT') return bad('signing')
  if (typeof header['kid'] !== 'string' || header['kid'] === '') return bad('signing')

  if (claims['aud'] !== audience) return bad('audience')
  const issuer = claims['iss']
  if (issuer !== ISSUER) {
    const named = typeof issuer === 'string' && issuer.startsWith(`${ISSUER}/`) && /^[A-Za-z0-9-]+$/.test(issuer.slice(ISSUER.length + 1))
    return bad(named ? 'enterprise_issuer' : 'issuer')
  }

  const issued = claims['iat']
  const expires = claims['exp']
  if (typeof issued !== 'number' || typeof expires !== 'number' || !Number.isSafeInteger(issued) || !Number.isSafeInteger(expires)) {
    return bad('lifetime')
  }
  if (expires <= issued || expires - issued > LIFE_MAX_S) return bad('lifetime')

  const id = claims['jti']
  if (typeof id !== 'string' || id === '') return bad('jti')
  if (!isNumericId(claims['repository_owner_id']) || !isNumericId(claims['repository_id'])) return bad('ids')
  return { ok: true, claims }
}

/**
 * The sentence the log prints for a failed check. Fixed text.
 * @param {Check} check
 * @returns {string}
 */
export function explainCheck(check) {
  switch (check) {
    case 'format':
      return "the runner's answer is not a token of three parts, or it is over 8 192 characters"
    case 'signing':
      return 'the token is not signed the way the door takes: RS256, with a key id'
    case 'audience':
      return 'the token was issued for another audience than the one asked for'
    case 'enterprise_issuer':
      return `the token's issuer is an enterprise's own (${ISSUER}/<enterprise>): Open Messaging accepts the plain issuer only`
    case 'issuer':
      return `the token's issuer is not ${ISSUER}`
    case 'lifetime':
      return `the token does not state a life of at most ${LIFE_MAX_S} seconds`
    case 'jti':
      return 'the token carries no id (`jti`)'
    case 'ids':
      return 'the token does not carry the two numbers `repository_owner_id` and `repository_id`'
  }
}

/**
 * Ask the runner's ID-token service for a token of this audience.
 * @param {object} options
 * @param {Record<string, string | undefined>} options.env
 * @param {import('./transport.mjs').Transport} options.transport
 * @param {string} options.audience
 * @param {number} options.deadlineMs
 * @param {(token: string) => void} options.onToken Called with the token the moment it arrives, before anything else reads it.
 * @returns {Promise<TokenResult>}
 */
export async function requestToken({ env, transport, audience, deadlineMs, onToken }) {
  const address = env['ACTIONS_ID_TOKEN_REQUEST_URL'] ?? ''
  const bearer = env['ACTIONS_ID_TOKEN_REQUEST_TOKEN'] ?? ''
  if (address === '' || bearer === '') return { kind: 'none', reason: 'no_variables' }
  // The address carries a query already: the audience is added at its end,
  // and before a fragment, which would otherwise swallow it.
  const base = address.split('#', 1)[0] ?? ''
  const target = targetOf(`${base}${base.includes('?') ? '&' : '?'}audience=${encodeURIComponent(audience)}`)
  if (target === null || (target.protocol !== 'https:' && !target.local)) return { kind: 'none', reason: 'bad_address' }

  const answer = await transport({
    method: 'GET',
    target,
    headers: { accept: 'application/json', authorization: `Bearer ${bearer}`, 'user-agent': USER_AGENT },
    body: null,
    deadlineMs,
    env,
    maxBytes: TOKEN_ANSWER_MAX_BYTES,
  })
  // A certificate that does not hold is not one that holds a moment later, and neither is a proxy that cannot be gone through.
  if (answer.kind === 'failure' && answer.code === 'tls_error') return { kind: 'unverified' }
  if (answer.kind === 'failure' && answer.code === 'proxy_error') return { kind: 'no_route' }
  if (answer.kind !== 'answer') return { kind: 'retry' }
  // The service says how long to wait, when it says so: with an error, and with an answer that holds no token.
  /** @type {{ kind: 'retry', retryAfter?: string }} */
  const again = answer.retryAfter === undefined ? { kind: 'retry' } : { kind: 'retry', retryAfter: answer.retryAfter }
  if (answer.status !== 200 || answer.truncated) return again
  /** @type {unknown} */
  let token
  try {
    const parsed = /** @type {unknown} */ (JSON.parse(Buffer.from(answer.body).toString('utf8')))
    token = parsed !== null && typeof parsed === 'object' ? /** @type {Record<string, unknown>} */ (parsed)['value'] : undefined
  } catch {
    return again
  }
  if (typeof token !== 'string' || token === '') return again
  onToken(token)
  const checked = checkToken(token, audience)
  return checked.ok ? { kind: 'token', token, claims: checked.claims } : { kind: 'bad', check: checked.check }
}

/**
 * The workflow file a token states: the part of `workflow_ref` between its
 * second `/` and its last `@`.
 * @param {unknown} ref
 * @returns {string} Empty when the claim is absent or has no such part.
 */
export function workflowFileOf(ref) {
  if (typeof ref !== 'string') return ''
  const first = ref.indexOf('/')
  const second = first === -1 ? -1 : ref.indexOf('/', first + 1)
  const at = ref.lastIndexOf('@')
  if (second === -1 || at <= second + 1) return ''
  return ref.slice(second + 1, at)
}

/**
 * A claim as one printable line. One of more than `max` characters is cut there, and the line says so.
 * @param {unknown} value
 * @param {number} max
 * @returns {string}
 */
function printable(value, max) {
  if (typeof value === 'number' && Number.isSafeInteger(value)) return String(value)
  if (typeof value !== 'string') return ''
  const points = Array.from(value)
  const shown = points
    .slice(0, max)
    .join('')
    .replace(/[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}]/gu, '?')
  // A trust rule names the whole of a value: one typed from a line that was cut would never match.
  return points.length > max ? `${shown}... (cut: ${points.length} characters in all, and a trust rule names all of them)` : shown
}

/**
 * What a trust rule would name for the run a token was issued to.
 * @param {Record<string, unknown>} claims
 * @returns {RunFacts}
 */
export function runFacts(claims) {
  return {
    ownerId: printable(claims['repository_owner_id'], FACT_MAX_CHARS),
    repositoryId: printable(claims['repository_id'], FACT_MAX_CHARS),
    workflow: printable(workflowFileOf(claims['workflow_ref']), FACT_MAX_CHARS),
    event: printable(claims['event_name'], FACT_MAX_CHARS),
    environment: printable(claims['environment'], FACT_MAX_CHARS),
  }
}
