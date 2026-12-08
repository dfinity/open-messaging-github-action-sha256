// The time budget of one step, and how long to wait before a repeat.
//
// One budget bounds every attempt and every wait of the step. A wait that
// does not fit in what is left is never started: the step ends instead.

/** The longest one post may take. */
export const ATTEMPT_MAX_MS = 15_000
/**
 * The longest one request to the runner's ID-token service may take. It
 * comes before the post of a keyless attempt and has a time of its own: a
 * slow token does not shorten the time the door is given to answer.
 */
export const TOKEN_REQUEST_MAX_MS = 10_000
/** Below this, no new attempt is started. */
export const ATTEMPT_MIN_MS = 1_000
/** How many answers of status 429 one step waits out. */
export const MAX_429_WAITS = 10
/** The wait before the one repeat of a keyless `404 no_service`. */
export const KEYLESS_404_WAIT_MS = 15_000
/** The waits before a repeat when the door named none: about 2, 4 and 8 s. */
export const BACKOFF_MS = Object.freeze([2_000, 4_000, 8_000])
/** The longest wait a `Retry-After` is read as, in seconds. A longer one is read as this: no step lasts a day. */
export const RETRY_AFTER_MAX_S = 86_400

/**
 * @typedef {object} Budget
 * @property {() => number} remaining Milliseconds left of the step.
 * @property {() => number} elapsed
 */

/**
 * @param {number} totalMs
 * @param {() => number} now A clock in milliseconds that never runs backwards.
 * @param {number} [start] When the step began, on that clock; now, when not given.
 * @returns {Budget}
 */
export function createBudget(totalMs, now, start = now()) {
  const elapsed = () => Math.max(0, now() - start)
  return {
    remaining: () => Math.max(0, totalMs - elapsed()),
    elapsed,
  }
}

/**
 * `Retry-After`, read as whole seconds only: digits, with blanks or tabs
 * around them. A date, a fraction or a sign is no value. However many
 * seconds are asked for, the answer is at most a day: asking for more never
 * brings the repeat sooner.
 * @param {string | undefined} value
 * @returns {number | null}
 */
export function parseRetryAfter(value) {
  if (value === undefined) return null
  const digits = /^[ \t]*([0-9]+)[ \t]*$/.exec(value)?.[1]
  if (digits === undefined) return null
  return Math.min(Number(digits), RETRY_AFTER_MAX_S)
}

/**
 * The wait before repeat number `n` (from 0) when the door named none.
 * @param {number} n
 * @param {() => number} random In [0, 1).
 * @returns {number}
 */
export function backoffMs(n, random) {
  const base = BACKOFF_MS[Math.min(Math.max(0, n), BACKOFF_MS.length - 1)] ?? 8_000
  return Math.round(base * (0.75 + random() * 0.5))
}

/**
 * The wait after an answer of status 429: what the door asked for, and 1 to
 * 5 s more, drawn at random, so that posts refused together do not come back
 * together.
 * @param {number | null} retryAfterS
 * @param {number} n How many 429s this step has waited out already.
 * @param {() => number} random In [0, 1).
 * @returns {number}
 */
export function wait429Ms(retryAfterS, n, random) {
  const base = retryAfterS !== null ? retryAfterS * 1000 : backoffMs(n, random)
  return base + 1000 + Math.round(random() * 4000)
}

/**
 * The wait before the one repeat of a keyless `404 no_service`.
 * @param {() => number} random In [0, 1).
 * @returns {number}
 */
export function keyless404WaitMs(random) {
  return KEYLESS_404_WAIT_MS + Math.round(random() * 2000)
}
