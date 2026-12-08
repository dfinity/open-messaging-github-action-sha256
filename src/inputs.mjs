// Reading and checking the inputs. Everything that can be refused without a
// request is refused here, in words that never repeat an input's value.

import { parseAddress } from './address.mjs'

/** A local refusal of an input. Its message is safe to print. */
export class InputError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message)
    this.name = 'InputError'
  }
}

export const MENTION_MODES = /** @type {const} */ (['none', 'users', 'all'])
export const RETRIES_DEFAULT = 3
export const RETRIES_MAX = 5
export const TIMEOUT_DEFAULT_S = 60
export const TIMEOUT_MIN_S = 15
export const TIMEOUT_MAX_S = 180
export const THREAD_MAX = 40
export const CHANNEL_MAX = 200
export const ESCAPE_ENV_MAX = 50

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/
const TRUE_VALUES = ['true', 'True', 'TRUE']
/** The spellings of `false` an input may have. */
export const FALSE_VALUES = Object.freeze(['false', 'False', 'FALSE'])

/**
 * @typedef {{ kind: 'message', text: string } | { kind: 'payload', json: string }} Content
 */

/**
 * @typedef {object} Config
 * @property {import('./address.mjs').Address} address
 * @property {string | null} channel
 * @property {Content} content
 * @property {string | null} thread
 * @property {string[]} escapeEnv
 * @property {'none' | 'users' | 'all'} allowMentions
 * @property {number} retries
 * @property {number} timeoutMs
 */

/**
 * May `${env:NAME}` name this variable? The runner's own credentials and the
 * action's own inputs never go into a message.
 * @param {string} name
 * @returns {boolean}
 */
export function expandable(name) {
  const upper = name.toUpperCase()
  return ENV_NAME.test(name) && !upper.startsWith('INPUT_') && !upper.startsWith('ACTIONS_') && upper !== 'GITHUB_TOKEN'
}

/**
 * Is this the name of an environment variable, as a placeholder writes one?
 * @param {string} name
 * @returns {boolean}
 */
export function isEnvName(name) {
  return ENV_NAME.test(name)
}

/**
 * `fail-on-error`, read before everything else so that a refusal of another
 * input is reported the way the workflow asked. Null when it is not a boolean.
 * @param {import('./core.mjs').Core} core
 * @returns {boolean | null}
 */
export function readFailOnError(core) {
  const value = core.input('fail-on-error')
  if (value === '' || TRUE_VALUES.includes(value)) return true
  if (FALSE_VALUES.includes(value)) return false
  return null
}

/**
 * @param {string} value
 * @param {string} name
 * @param {number} min
 * @param {number} max
 * @param {number} fallback
 * @returns {number}
 */
function integer(value, name, min, max, fallback) {
  if (value === '') return fallback
  if (!/^[0-9]{1,4}$/.test(value)) throw new InputError(`\`${name}\` must be a whole number from ${min} to ${max}`)
  const n = Number(value)
  if (n < min || n > max) throw new InputError(`\`${name}\` must be a whole number from ${min} to ${max}`)
  return n
}

/**
 * The address the step was given, when exactly one is set and it reads as
 * one. It names the step in every line that follows, also where another
 * input is refused.
 * @param {import('./core.mjs').Core} core
 * @returns {import('./address.mjs').Address | null}
 */
export function namedAddress(core) {
  const webhook = core.input('webhook')
  const sender = core.input('sender')
  if ((webhook === '') === (sender === '')) return null
  return parseAddress(webhook !== '' ? 'webhook' : 'sender', webhook !== '' ? webhook : sender).address ?? null
}

/**
 * @param {import('./core.mjs').Core} core
 * @returns {Config}
 */
export function readInputs(core) {
  if (readFailOnError(core) === null) throw new InputError('`fail-on-error` must be `true` or `false`')

  const webhook = core.input('webhook')
  const sender = core.input('sender')
  if (webhook === '' && sender === '') {
    throw new InputError('neither `webhook` nor `sender` is set (a secret that this run may not read arrives empty)')
  }
  if (webhook !== '' && sender !== '') throw new InputError('set one of `webhook` and `sender`, not both')
  const kind = webhook !== '' ? 'webhook' : 'sender'
  const parsed = parseAddress(kind, webhook !== '' ? webhook : sender)
  if (parsed.problem !== undefined) throw new InputError(`\`${kind}\`: ${parsed.problem}`)
  const address = parsed.address

  const channelInput = core.input('channel')
  /** @type {string | null} */
  let channel = null
  if (kind === 'webhook') {
    if (channelInput !== '') throw new InputError('`channel` goes with `sender`: a webhook\'s address fixes its channel')
  } else {
    if (channelInput === '') throw new InputError('`channel` is required with `sender`: the conversation to post in, by `CH-` id or by name')
    if (channelInput.length > CHANNEL_MAX || /[\p{Cc}\p{Zl}\p{Zp}]/u.test(channelInput)) {
      throw new InputError(`\`channel\` must be one line of at most ${CHANNEL_MAX} characters, with no control character`)
    }
    channel = channelInput
  }

  const message = core.input('message')
  const payload = core.input('payload')
  if (message === '' && payload === '') throw new InputError('neither `message` nor `payload` is set')
  if (message !== '' && payload !== '') throw new InputError('set one of `message` and `payload`, not both')
  /** @type {Content} */
  const content = message !== '' ? { kind: 'message', text: message } : { kind: 'payload', json: payload }

  const threadInput = core.input('thread')
  if (threadInput !== '' && (threadInput.length > THREAD_MAX || !/^MSG-[0-9]+$/.test(threadInput))) {
    throw new InputError(`\`thread\` must be the id of a message: MSG- and digits, at most ${THREAD_MAX} characters`)
  }

  const escapeEnv = [...new Set(core.input('escape-env').split(/[\s,]+/).filter((name) => name !== ''))]
  if (escapeEnv.length > ESCAPE_ENV_MAX) throw new InputError(`\`escape-env\` names at most ${ESCAPE_ENV_MAX} variables`)
  for (const name of escapeEnv) {
    if (!ENV_NAME.test(name)) throw new InputError('`escape-env` holds a word that is not the name of an environment variable')
    if (!expandable(name)) {
      throw new InputError('`escape-env` names a variable that is never put into a message (INPUT_*, ACTIONS_* and GITHUB_TOKEN)')
    }
  }

  const mentions = core.input('allow-mentions') || 'none'
  if (mentions !== 'none' && mentions !== 'users' && mentions !== 'all') {
    throw new InputError('`allow-mentions` must be `none`, `users` or `all`')
  }

  const retries = integer(core.input('retries'), 'retries', 0, RETRIES_MAX, RETRIES_DEFAULT)
  const timeoutS = integer(core.input('timeout'), 'timeout', TIMEOUT_MIN_S, TIMEOUT_MAX_S, TIMEOUT_DEFAULT_S)

  return {
    address,
    channel,
    content,
    thread: threadInput === '' ? null : threadInput,
    escapeEnv,
    allowMentions: mentions,
    retries,
    timeoutMs: timeoutS * 1000,
  }
}
