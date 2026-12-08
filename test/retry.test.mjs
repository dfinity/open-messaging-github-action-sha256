// The time budget of one step, and how long the action waits before a repeat.
//
// The expected values are written out here from the rules the action keeps:
// one budget for the whole step, Retry-After read as whole seconds only,
// waits of about 2, 4 and 8 s with jitter, Retry-After and 1 to 5 s more
// after a 429, and about 15 s before the one repeat of a keyless 404. A wait
// with a drawn part is a whole number of milliseconds: the nearest one.

import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  ATTEMPT_MAX_MS,
  ATTEMPT_MIN_MS,
  BACKOFF_MS,
  KEYLESS_404_WAIT_MS,
  MAX_429_WAITS,
  RETRY_AFTER_MAX_S,
  TOKEN_REQUEST_MAX_MS,
  backoffMs,
  createBudget,
  keyless404WaitMs,
  parseRetryAfter,
  wait429Ms,
} from '../src/retry.mjs'

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** The largest number below 1: the highest draw a source in [0, 1) gives. */
const ALMOST_ONE = 1 - 2 ** -53

/**
 * The draws every wait is tried with.
 * @type {ReadonlyArray<readonly [string, number]>}
 */
const DRAWS = [
  ['the lowest draw', 0],
  ['a middle draw', 0.5],
  ['the highest draw', ALMOST_ONE],
]

/** More draws, for the tests that sweep. */
const MANY_DRAWS = [0, 2 ** -53, 0.001, 0.1, 0.25, 1 / 3, 0.5, 2 / 3, 0.75, 0.9, 0.999, ALMOST_ONE]

/** The three waits the rules name, in milliseconds, by the number of the repeat. */
const STEPS = [
  [0, 2_000],
  [1, 4_000],
  [2, 8_000],
]

/** The shortest, the default and the longest `timeout`, in milliseconds. */
const TIMEOUTS = [15_000, 60_000, 180_000]

/**
 * A source that always gives the same draw.
 * @param {number} value
 * @returns {() => number}
 */
function always(value) {
  return () => value
}

/**
 * A source that gives the listed draws in turn and then starts over.
 * @param {...number} values
 * @returns {() => number}
 */
function inTurn(...values) {
  let i = 0
  return () => {
    const value = /** @type {number} */ (values[i % values.length])
    i += 1
    return value
  }
}

/**
 * A source that counts how often it is asked.
 * @param {number} value
 */
function counting(value) {
  const source = () => {
    source.calls += 1
    return value
  }
  source.calls = 0
  return source
}

/**
 * "About x" is within a third of x. Read so, about 2 s, about 4 s and
 * about 8 s do not overlap.
 * @param {unknown} actual
 * @param {number} nominalMs
 * @param {string} label
 */
function assertAbout(actual, nominalMs, label) {
  assert.equal(typeof actual, 'number', `${label}: a number`)
  const ms = /** @type {number} */ (actual)
  assert.ok(Number.isFinite(ms), `${label}: ${ms} is no length of time`)
  assert.ok(Math.abs(ms - nominalMs) <= nominalMs / 3, `${label}: ${ms} ms is not about ${nominalMs} ms`)
}

/**
 * @param {unknown} actual
 * @param {number} low
 * @param {number} high
 * @param {string} label
 */
function assertBetween(actual, low, high, label) {
  assert.equal(typeof actual, 'number', `${label}: a number`)
  const ms = /** @type {number} */ (actual)
  assert.ok(Number.isFinite(ms), `${label}: ${ms} is no length of time`)
  assert.ok(ms >= low && ms <= high, `${label}: ${ms} ms is not from ${low} to ${high} ms`)
}

/**
 * A clock that a test moves by hand.
 * @param {number} start
 */
function clockAt(start) {
  let t = start
  return {
    now: () => t,
    /** @param {number} ms */
    pass(ms) {
      t += ms
    },
    /** @param {number} value */
    set(value) {
      t = value
    },
  }
}

// ---------------------------------------------------------------------------
// The budget
// ---------------------------------------------------------------------------

describe('the time budget of a step', () => {
  for (const total of TIMEOUTS) {
    it(`a budget of ${total / 1000} s starts with all of it`, () => {
      const clock = clockAt(0)
      const budget = createBudget(total, clock.now)
      assert.equal(budget.remaining(), total)
      assert.equal(budget.elapsed(), 0)
    })
  }

  it('time that passes is taken off what is left', () => {
    const clock = clockAt(0)
    const budget = createBudget(60_000, clock.now)
    clock.pass(1)
    assert.equal(budget.remaining(), 59_999)
    clock.pass(9_999)
    assert.equal(budget.remaining(), 50_000)
    clock.pass(49_999)
    assert.equal(budget.remaining(), 1)
  })

  it('what has passed is counted from the start', () => {
    const clock = clockAt(0)
    const budget = createBudget(60_000, clock.now)
    clock.pass(1)
    assert.equal(budget.elapsed(), 1)
    clock.pass(9_999)
    assert.equal(budget.elapsed(), 10_000)
    clock.pass(49_999)
    assert.equal(budget.elapsed(), 59_999)
  })

  it('what has passed and what is left make the whole, until the end', () => {
    const clock = clockAt(500)
    const budget = createBudget(60_000, clock.now)
    for (const step of [0, 1, 999, 14_000, 15_000, 30_000]) {
      clock.pass(step)
      assert.equal(budget.elapsed() + budget.remaining(), 60_000, `after ${budget.elapsed()} ms`)
    }
    assert.equal(budget.remaining(), 0)
  })

  it('at the end nothing is left', () => {
    for (const total of TIMEOUTS) {
      const clock = clockAt(0)
      const budget = createBudget(total, clock.now)
      clock.pass(total - 1)
      assert.equal(budget.remaining(), 1)
      clock.pass(1)
      assert.equal(budget.remaining(), 0)
    }
  })

  it('past the end nothing is left, and never less than nothing', () => {
    const clock = clockAt(0)
    const budget = createBudget(15_000, clock.now)
    for (const step of [15_001, 1, 1_000, 60_000, 3_600_000]) {
      clock.pass(step)
      assert.equal(budget.remaining(), 0, `after ${clock.now()} ms`)
    }
  })

  it('the time that passed goes on counting past the end', () => {
    const clock = clockAt(0)
    const budget = createBudget(15_000, clock.now)
    clock.pass(15_000)
    assert.equal(budget.elapsed(), 15_000)
    clock.pass(5_000)
    assert.equal(budget.elapsed(), 20_000)
  })

  it('the budget runs from the moment it is made, not from its first reading', () => {
    const clock = clockAt(1_000)
    const budget = createBudget(60_000, clock.now)
    clock.pass(500)
    assert.equal(budget.remaining(), 59_500)
    assert.equal(budget.elapsed(), 500)
  })

  for (const start of [0, 1, 123_456, 1_800_000_000_000, -40_000, Number.MAX_SAFE_INTEGER - 100_000]) {
    it(`a clock that stands at ${start} when the budget is made counts the same`, () => {
      const clock = clockAt(start)
      const budget = createBudget(60_000, clock.now)
      assert.equal(budget.remaining(), 60_000)
      clock.pass(12_345)
      assert.equal(budget.elapsed(), 12_345)
      assert.equal(budget.remaining(), 47_655)
      clock.pass(47_655)
      assert.equal(budget.remaining(), 0)
    })
  }

  it('a clock that counts parts of a millisecond', () => {
    const clock = clockAt(0.25)
    const budget = createBudget(60_000, clock.now)
    clock.set(100.75)
    assert.equal(budget.elapsed(), 100.5)
    assert.equal(budget.remaining(), 59_899.5)
  })

  it('a clock that jumps ahead by a day leaves nothing', () => {
    for (const total of TIMEOUTS) {
      const clock = clockAt(5_000)
      const budget = createBudget(total, clock.now)
      clock.pass(86_400_000)
      assert.equal(budget.remaining(), 0)
      assert.equal(budget.elapsed(), 86_400_000)
    }
  })

  it('a clock that jumps ahead in the middle of the step leaves nothing from then on', () => {
    const clock = clockAt(0)
    const budget = createBudget(180_000, clock.now)
    clock.pass(2_000)
    assert.equal(budget.remaining(), 178_000)
    clock.pass(10 * 365 * 86_400_000)
    assert.equal(budget.remaining(), 0)
    clock.pass(1)
    assert.equal(budget.remaining(), 0)
  })

  it('a clock that jumps back gives no more than the whole budget', () => {
    for (const back of [1, 1_000, 86_400_000, 1e12]) {
      const clock = clockAt(1e12)
      const budget = createBudget(60_000, clock.now)
      clock.pass(10_000)
      clock.pass(-10_000 - back)
      assert.ok(budget.remaining() <= 60_000, `${back} ms back: ${budget.remaining()} ms left of 60000`)
      assert.ok(budget.remaining() >= 0, `${back} ms back: less than nothing left`)
    }
  })

  it('a clock that jumps back counts no time as less than none', () => {
    for (const back of [1, 1_000, 86_400_000, 1e12]) {
      const clock = clockAt(1e12)
      const budget = createBudget(60_000, clock.now)
      clock.pass(-back)
      assert.ok(budget.elapsed() >= 0, `${back} ms back: ${budget.elapsed()} ms passed`)
    }
  })

  it('a budget of nothing has nothing left', () => {
    const clock = clockAt(0)
    const budget = createBudget(0, clock.now)
    assert.equal(budget.remaining(), 0)
    clock.pass(1_000)
    assert.equal(budget.remaining(), 0)
  })

  it('two budgets keep their own time', () => {
    const first = clockAt(0)
    const second = clockAt(700_000)
    const short = createBudget(15_000, first.now)
    const long = createBudget(180_000, second.now)
    first.pass(14_000)
    assert.equal(short.remaining(), 1_000)
    assert.equal(long.remaining(), 180_000)
    second.pass(60_000)
    assert.equal(short.remaining(), 1_000)
    assert.equal(long.remaining(), 120_000)
  })

  it('two budgets on one clock run from their own starts', () => {
    const clock = clockAt(0)
    const early = createBudget(60_000, clock.now)
    clock.pass(20_000)
    const late = createBudget(60_000, clock.now)
    clock.pass(10_000)
    assert.equal(early.remaining(), 30_000)
    assert.equal(late.remaining(), 50_000)
  })

  it('every reading asks the clock: nothing is kept from the reading before', () => {
    const clock = clockAt(0)
    const budget = createBudget(60_000, clock.now)
    assert.equal(budget.remaining(), 60_000)
    assert.equal(budget.remaining(), 60_000)
    clock.pass(250)
    assert.equal(budget.remaining(), 59_750)
    assert.equal(budget.elapsed(), 250)
    assert.equal(budget.remaining(), 59_750)
  })

  it('an attempt of 10 s and a wait of 30 s leave 20 s of the default budget', () => {
    const clock = clockAt(0)
    const budget = createBudget(60_000, clock.now)
    clock.pass(10_000)
    clock.pass(30_000)
    assert.equal(budget.remaining(), 20_000)
  })
})

// A step notes the time at its first line and makes its budget later, once
// its inputs are read: the budget is handed that first moment as its start.

describe('a budget that is given its start', () => {
  it('counts from the start it is given, not from the moment it is made', () => {
    const clock = clockAt(5_000)
    const started = clock.now()
    clock.pass(2_500)
    const budget = createBudget(60_000, clock.now, started)
    assert.equal(budget.elapsed(), 2_500)
    assert.equal(budget.remaining(), 57_500)
  })

  it('a budget made at the same moment with no start has all of its time', () => {
    const clock = clockAt(5_000)
    const started = clock.now()
    clock.pass(2_500)
    const given = createBudget(60_000, clock.now, started)
    const none = createBudget(60_000, clock.now)
    assert.equal(none.elapsed(), 0)
    assert.equal(none.remaining(), 60_000)
    assert.equal(given.remaining(), none.remaining() - 2_500)
  })

  it('a start that is undefined is no start: the time is counted from the call', () => {
    const clock = clockAt(5_000)
    clock.pass(2_500)
    const budget = createBudget(60_000, clock.now, undefined)
    assert.equal(budget.elapsed(), 0)
    assert.equal(budget.remaining(), 60_000)
    clock.pass(250)
    assert.equal(budget.elapsed(), 250)
    assert.equal(budget.remaining(), 59_750)
  })

  it('time that passes after the budget is made is taken off as well', () => {
    const clock = clockAt(5_000)
    const started = clock.now()
    clock.pass(2_500)
    const budget = createBudget(60_000, clock.now, started)
    clock.pass(1)
    assert.equal(budget.remaining(), 57_499)
    clock.pass(9_999)
    assert.equal(budget.elapsed(), 12_500)
    assert.equal(budget.remaining(), 47_500)
    clock.pass(47_499)
    assert.equal(budget.remaining(), 1)
    clock.pass(1)
    assert.equal(budget.remaining(), 0)
  })

  it('two budgets of one start read the same, whenever each was made', () => {
    const clock = clockAt(1_800_000_000_000)
    const started = clock.now()
    const early = createBudget(60_000, clock.now, started)
    clock.pass(20_000)
    const late = createBudget(60_000, clock.now, started)
    for (const step of [0, 1, 9_999, 20_000, 10_000, 1]) {
      clock.pass(step)
      assert.equal(late.elapsed(), early.elapsed(), `after ${early.elapsed()} ms`)
      assert.equal(late.remaining(), early.remaining(), `after ${early.elapsed()} ms`)
    }
    assert.equal(late.remaining(), 0)
  })

  for (const total of TIMEOUTS) {
    it(`of ${total / 1000} s: what the step took before the budget was made is taken off it`, () => {
      const clock = clockAt(700)
      const started = clock.now()
      clock.pass(1_300)
      const budget = createBudget(total, clock.now, started)
      assert.equal(budget.remaining(), total - 1_300)
      assert.equal(budget.elapsed() + budget.remaining(), total)
    })
  }

  it('a start of 0 is a start, not the lack of one', () => {
    const clock = clockAt(40_000)
    const budget = createBudget(60_000, clock.now, 0)
    assert.equal(budget.elapsed(), 40_000)
    assert.equal(budget.remaining(), 20_000)
  })

  it('a start before the first moment of the clock is counted from all the same', () => {
    const clock = clockAt(0)
    const budget = createBudget(60_000, clock.now, -500)
    assert.equal(budget.elapsed(), 500)
    assert.equal(budget.remaining(), 59_500)
  })

  it('a start that counts parts of a millisecond', () => {
    const clock = clockAt(100.75)
    const budget = createBudget(60_000, clock.now, 0.25)
    assert.equal(budget.elapsed(), 100.5)
    assert.equal(budget.remaining(), 59_899.5)
  })

  it('a step that used up its whole time before the budget was made has nothing left', () => {
    for (const total of TIMEOUTS) {
      const clock = clockAt(1_000)
      const started = clock.now()
      clock.pass(total)
      const budget = createBudget(total, clock.now, started)
      assert.equal(budget.remaining(), 0)
      assert.equal(budget.elapsed(), total)
    }
  })

  it('a start long past leaves nothing, and never less than nothing', () => {
    const clock = clockAt(10 * 365 * 86_400_000)
    const budget = createBudget(15_000, clock.now, 0)
    assert.equal(budget.remaining(), 0)
    assert.equal(budget.elapsed(), 10 * 365 * 86_400_000)
    for (const step of [1, 1_000, 86_400_000]) {
      clock.pass(step)
      assert.equal(budget.remaining(), 0, `after ${clock.now()} ms`)
    }
  })

  it('a start the clock has not reached yet gives the whole budget, and no more', () => {
    const clock = clockAt(1_000)
    const budget = createBudget(60_000, clock.now, 5_000)
    assert.equal(budget.elapsed(), 0)
    assert.equal(budget.remaining(), 60_000)
    clock.pass(4_000)
    assert.equal(budget.elapsed(), 0)
    assert.equal(budget.remaining(), 60_000)
    clock.pass(1)
    assert.equal(budget.elapsed(), 1)
    assert.equal(budget.remaining(), 59_999)
  })

  it('a clock that stands still leaves what is left unchanged, however often it is read', () => {
    const clock = clockAt(9_000)
    const given = createBudget(60_000, clock.now, 6_000)
    const none = createBudget(60_000, clock.now)
    for (let reading = 0; reading < 5; reading += 1) {
      assert.equal(given.remaining(), 57_000, `reading ${reading}`)
      assert.equal(given.elapsed(), 3_000, `reading ${reading}`)
      assert.equal(none.remaining(), 60_000, `reading ${reading}`)
      assert.equal(none.elapsed(), 0, `reading ${reading}`)
    }
  })

  it('a clock that stands still past the end leaves nothing, at every reading', () => {
    const clock = clockAt(100_000)
    const budget = createBudget(15_000, clock.now, 0)
    for (let reading = 0; reading < 5; reading += 1) {
      assert.equal(budget.remaining(), 0, `reading ${reading}`)
      assert.equal(budget.elapsed(), 100_000, `reading ${reading}`)
    }
  })

  it('what has passed and what is left make the whole, from the start given until the end', () => {
    const clock = clockAt(500)
    const started = clock.now()
    clock.pass(4_500)
    const budget = createBudget(60_000, clock.now, started)
    for (const step of [0, 1, 999, 14_000, 15_000, 25_500]) {
      clock.pass(step)
      assert.equal(budget.elapsed() + budget.remaining(), 60_000, `after ${budget.elapsed()} ms`)
    }
    assert.equal(budget.remaining(), 0)
  })

  it('with less than a second left of a budget that was given its start, no attempt would start', () => {
    const clock = clockAt(0)
    const started = clock.now()
    clock.pass(59_001)
    const budget = createBudget(60_000, clock.now, started)
    assert.equal(budget.remaining(), 999)
    assert.ok(budget.remaining() < ATTEMPT_MIN_MS)
    assert.equal(createBudget(60_000, clock.now).remaining(), 60_000)
  })
})

// A real clock moves between two readings of it. The clocks of this group
// give the listed moments in turn, one at each reading: a budget that read
// its clock once more, or once less, would answer with another moment.

describe('a budget on a clock that moves between two readings', () => {
  it('made with no start, a budget reads the clock once, and counts from that reading', () => {
    const budget = createBudget(60_000, inTurn(1_000, 5_000, 5_010, 70_000))
    assert.equal(budget.elapsed(), 4_000)
    assert.equal(budget.remaining(), 55_990)
    assert.equal(budget.remaining(), 0)
  })

  it('given its start, a budget does not read the clock when it is made: its first reading is the first moment the clock gives', () => {
    const budget = createBudget(60_000, inTurn(1_000, 5_000, 70_000), 400)
    assert.equal(budget.elapsed(), 600)
    assert.equal(budget.remaining(), 55_400)
    assert.equal(budget.remaining(), 0)
  })

  it('what is left is one reading of the clock: never less than nothing, also when the end falls between two readings', () => {
    // A millisecond is left at the first reading, and the end is a millisecond past at the second.
    const budget = createBudget(60_000, inTurn(59_999, 60_001, 60_002, 60_003), 0)
    assert.equal(budget.remaining(), 1)
    assert.equal(budget.remaining(), 0)
    assert.equal(budget.elapsed(), 60_002)
    assert.equal(budget.remaining(), 0)
  })
})

// ---------------------------------------------------------------------------
// Retry-After
// ---------------------------------------------------------------------------

/** Values that are no whole number of seconds: a name for the test, and the header's value. */
const NO_VALUE = [
  ['an empty value', ''],
  ['one blank', ' '],
  ['blanks only', '   '],
  ['a tab only', '\t'],
  ['digits with a blank between them', '3 0'],
  ['two numbers', '30 60'],
  ['a list of numbers', '30, 60'],
  ['an HTTP date', 'Wed, 09 Dec 2026 10:15:00 GMT'],
  ['an HTTP date of the older form', 'Wednesday, 09-Dec-26 10:15:00 GMT'],
  ['a date in the ISO form', '2026-12-09T10:15:00Z'],
  ['a day alone', '2026-12-09'],
  ['a fraction', '1.5'],
  ['a whole number written as a fraction', '30.0'],
  ['a fraction without its whole part', '.5'],
  ['a number that ends in a point', '5.'],
  ['a fraction with a comma', '1,5'],
  ['a number with an exponent', '1e3'],
  ['a number with a capital exponent', '1E3'],
  ['a number in hex', '0x1e'],
  ['a number in binary', '0b11'],
  ['a number in octal', '0o17'],
  ['a number with a separator', '1_000'],
  ['a number with its thousands marked', '1,000'],
  ['a plus sign', '+30'],
  ['a minus sign', '-30'],
  ['minus zero', '-0'],
  ['plus zero', '+0'],
  ['a sign apart from its number', '- 30'],
  ['a sign after the number', '30-'],
  ['Infinity', 'Infinity'],
  ['NaN', 'NaN'],
  ['the word null', 'null'],
  ['the word undefined', 'undefined'],
  ['the word true', 'true'],
  ['a number in words', 'thirty'],
  ['a number with its unit', '30s'],
  ['a number with a word after it', '30 seconds'],
  ['a letter before the number', 's30'],
  ['a parameter after the number', '30;q=1'],
  ['a number in quotes', '"30"'],
  ['digits of another script', String.fromCharCode(0x0663, 0x0660)],
  ['wide digits', String.fromCharCode(0xff13, 0xff10)],
  ['a command to the runner', '::error::x'],
]

describe('Retry-After, read as whole seconds only', () => {
  describe('digits', () => {
    for (const [text, seconds] of [
      ['0', 0],
      ['1', 1],
      ['5', 5],
      ['30', 30],
      ['120', 120],
      ['600', 600],
      ['660', 660],
      ['3600', 3_600],
      ['86400', 86_400],
    ]) {
      it(`${text} is ${seconds} s`, () => {
        assert.equal(parseRetryAfter(/** @type {string} */ (text)), seconds)
      })
    }

    it('0 is a value, not the lack of one', () => {
      assert.equal(parseRetryAfter('0'), 0)
      assert.notEqual(parseRetryAfter('0'), null)
    })

    it('every whole number of seconds from 0 to a day is read as itself', () => {
      for (let seconds = 0; seconds <= 86_400; seconds += 1) {
        const value = parseRetryAfter(String(seconds))
        if (value !== seconds) assert.equal(value, seconds, `the value ${seconds}`)
      }
    })

    it('zeros in front do not change the number, which is read in tens', () => {
      assert.equal(parseRetryAfter('007'), 7)
      assert.equal(parseRetryAfter('030'), 30)
      assert.equal(parseRetryAfter('010'), 10)
      assert.equal(parseRetryAfter('00'), 0)
    })

    it('a value that is read is a whole number, and seconds, not milliseconds', () => {
      const value = parseRetryAfter('30')
      assert.equal(typeof value, 'number')
      assert.ok(Number.isInteger(value))
      assert.equal(value, 30)
    })
  })

  describe('blanks', () => {
    for (const [name, text, seconds] of [
      ['a blank before the digits', ' 30', 30],
      ['a blank after the digits', '30 ', 30],
      ['blanks around the digits', '  30  ', 30],
      ['tabs around the digits', '\t30\t', 30],
      ['a blank and a tab around the digits', ' \t7\t ', 7],
    ]) {
      it(`${name}: the digits are read`, () => {
        assert.equal(parseRetryAfter(/** @type {string} */ (text)), seconds)
      })
    }
  })

  describe('what is no value', () => {
    it('no header', () => {
      assert.equal(parseRetryAfter(undefined), null)
    })

    for (const [name, text] of NO_VALUE) {
      it(name, () => {
        assert.equal(parseRetryAfter(text), null)
      })
    }

  })

  // Asking for more never brings the repeat sooner: a value over a day is
  // read as a day, which fits in no step, and never as no value.
  describe('more than a day', () => {
    for (const [name, text] of [
      ['one second over a day', '86401'],
      ['a day and an hour', '90000'],
      ['five nines', '99999'],
      ['six digits', '100000'],
      ['six nines', '999999'],
      ['seven digits', '1000000'],
      ['twenty digits', '9'.repeat(20)],
      ['four hundred digits', '9'.repeat(400)],
    ]) {
      it(`${name} is read as a day`, () => {
        assert.equal(parseRetryAfter(/** @type {string} */ (text)), RETRY_AFTER_MAX_S)
      })
    }

    it('every number of seconds from a day and a second to a million is read as a day', () => {
      for (let seconds = 86_401; seconds <= 1_000_000; seconds += 1) {
        const value = parseRetryAfter(String(seconds))
        if (value !== RETRY_AFTER_MAX_S) assert.equal(value, RETRY_AFTER_MAX_S, `the value ${seconds}`)
      }
    })

    it('zeros in front of a number within a day do not make it more', () => {
      assert.equal(parseRetryAfter('000030'), 30)
      assert.equal(parseRetryAfter('00000000030'), 30)
      assert.equal(parseRetryAfter('0000086400'), RETRY_AFTER_MAX_S)
    })
  })

  it('a day is the longest wait a value is read as', () => {
    assert.equal(RETRY_AFTER_MAX_S, 86_400)
    assert.equal(parseRetryAfter(String(RETRY_AFTER_MAX_S)), RETRY_AFTER_MAX_S)
    assert.equal(parseRetryAfter(String(RETRY_AFTER_MAX_S + 1)), RETRY_AFTER_MAX_S)
  })

  it('whatever the header holds, the answer is a whole number from 0 to a day, or no value', () => {
    const values = [...NO_VALUE.map(([, text]) => text), '0', '1', '30', ' 30 ', '86400', '86401', '000030', '00000000030', '0000086400']
    for (const text of values) {
      const value = parseRetryAfter(text)
      assert.ok(value === null || (Number.isInteger(value) && value >= 0 && value <= 86_400), `the answer ${String(value)}`)
    }
  })
})

// ---------------------------------------------------------------------------
// The backoff
// ---------------------------------------------------------------------------

describe('the wait before a repeat when the door named none', () => {
  for (const [n, nominal] of STEPS) {
    for (const [drawName, draw] of DRAWS) {
      it(`repeat ${n}, with ${drawName}: about ${nominal / 1000} s`, () => {
        assertAbout(backoffMs(n, always(draw)), nominal, `repeat ${n}`)
      })
    }
  }

  it('with any draw the three waits are about 2, 4 and 8 s', () => {
    for (const draw of MANY_DRAWS) {
      for (const [n, nominal] of STEPS) assertAbout(backoffMs(n, always(draw)), nominal, `repeat ${n}, draw ${draw}`)
    }
  })

  it('draw for draw, the wait grows from the first repeat to the third', () => {
    for (const draw of MANY_DRAWS) {
      const waits = STEPS.map(([n]) => backoffMs(n, always(draw)))
      assert.ok(waits[0] < waits[1] && waits[1] < waits[2], `draw ${draw}: ${waits.join(', ')}`)
    }
  })

  it('the draw moves the wait: there is jitter at every repeat', () => {
    for (const [n] of STEPS) {
      assert.notEqual(backoffMs(n, always(0)), backoffMs(n, always(ALMOST_ONE)), `repeat ${n}`)
    }
  })

  it('the same draw gives the same wait', () => {
    for (const draw of MANY_DRAWS) {
      for (const [n] of STEPS) assert.equal(backoffMs(n, always(draw)), backoffMs(n, always(draw)), `repeat ${n}, draw ${draw}`)
    }
  })

  it('the draw is taken from the source that is handed in, and from no other', (t) => {
    const builtIn = t.mock.method(Math, 'random')
    for (const [n] of STEPS) {
      const source = counting(0.5)
      backoffMs(n, source)
      assert.ok(source.calls >= 1, `repeat ${n}: the source was not asked`)
    }
    assert.equal(builtIn.mock.callCount(), 0, 'the built-in source was asked')
  })

  for (const [drawName, draw] of DRAWS) {
    it(`a repeat far past the third (n = 9), with ${drawName}: about 8 s`, () => {
      assertAbout(backoffMs(9, always(draw)), 8_000, 'repeat 9')
    })
  }

  it('no later repeat waits longer than the third does', () => {
    for (const draw of MANY_DRAWS) {
      for (const n of [3, 4, 5, 6, 10, 50, 1_000, 1e9]) assertAbout(backoffMs(n, always(draw)), 8_000, `repeat ${n}, draw ${draw}`)
    }
  })

  for (const [drawName, draw] of DRAWS) {
    it(`a negative repeat number, with ${drawName}: about 2 s`, () => {
      for (const n of [-1, -2, -9, -1_000]) assertAbout(backoffMs(n, always(draw)), 2_000, `repeat ${n}`)
    })
  }

  it('a repeat number that is no whole number still gives a wait of the three', () => {
    for (const draw of MANY_DRAWS) {
      for (const n of [Number.NaN, 0.5, 1.5, 2.5, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
        assertBetween(backoffMs(n, always(draw)), (2_000 * 2) / 3, (8_000 * 4) / 3, `repeat ${n}, draw ${draw}`)
      }
    }
  })

  it('the three waits are set at 2, 4 and 8 s, and the list cannot be changed', () => {
    assert.deepEqual([...BACKOFF_MS], [2_000, 4_000, 8_000])
    assert.ok(Object.isFrozen(BACKOFF_MS))
  })

  describe('a wait is a whole number of milliseconds: the nearest one, not the one below', () => {
    // A wait is its nominal length times three quarters and half of the draw.
    // Each draw here is a fraction of a power of two, so that the product is
    // exact and its fraction is the one its row names.
    /** @type {ReadonlyArray<readonly [number, number, string, number]>} The repeat, the draw, the product, the wait. */
    const ROUNDED = [
      [0, 1 / 16, '1 562.5', 1_563],
      [0, 3 / 32, '1 593.75', 1_594],
      [0, 1 / 32, '1 531.25', 1_531],
      [1, 1 / 32, '3 062.5', 3_063],
      [1, 3 / 64, '3 093.75', 3_094],
      [1, 1 / 64, '3 031.25', 3_031],
      [2, 1 / 64, '6 062.5', 6_063],
      [2, 3 / 128, '6 093.75', 6_094],
      [2, 1 / 128, '6 031.25', 6_031],
    ]

    for (const [n, draw, product, wait] of ROUNDED) {
      it(`repeat ${n}, with a draw that gives ${product} ms: ${wait} ms`, () => {
        assert.equal(backoffMs(n, always(draw)), wait)
      })
    }

    it('the lowest draw gives three quarters of each wait, and the highest a quarter more than it', () => {
      assert.deepEqual(
        STEPS.map(([n]) => backoffMs(n, always(0))),
        [1_500, 3_000, 6_000],
      )
      assert.deepEqual(
        STEPS.map(([n]) => backoffMs(n, always(ALMOST_ONE))),
        [2_500, 5_000, 10_000],
      )
    })

    it('with any draw the wait is a whole number', () => {
      for (const draw of [...MANY_DRAWS, 1 / 7, 0.123456789, Math.SQRT1_2]) {
        for (const [n] of STEPS) assert.ok(Number.isInteger(backoffMs(n, always(draw))), `repeat ${n}, draw ${draw}`)
      }
    })
  })
})

// ---------------------------------------------------------------------------
// The wait after a 429
// ---------------------------------------------------------------------------

describe('the wait after an answer of status 429', () => {
  describe('with Retry-After', () => {
    for (const seconds of [0, 1, 2, 30, 120, 660]) {
      for (const [drawName, draw] of DRAWS) {
        it(`Retry-After ${seconds}, with ${drawName}: ${seconds} s and 1 to 5 s more`, () => {
          assertBetween(wait429Ms(seconds, 0, always(draw)), seconds * 1000 + 1_000, seconds * 1000 + 5_000, `Retry-After ${seconds}`)
        })
      }
    }

    it('with any draw the wait is Retry-After and 1 to 5 s more', () => {
      for (const draw of MANY_DRAWS) {
        for (const seconds of [0, 1, 7, 30, 59, 600, 660, 3_600, 86_400]) {
          assertBetween(wait429Ms(seconds, 0, always(draw)), seconds * 1000 + 1_000, seconds * 1000 + 5_000, `Retry-After ${seconds}, draw ${draw}`)
        }
      }
    })

    it('Retry-After 0 still waits, 1 to 5 s', () => {
      for (const draw of MANY_DRAWS) assertBetween(wait429Ms(0, 0, always(draw)), 1_000, 5_000, `draw ${draw}`)
    })

    it('the 1 to 5 s are drawn: the lowest and the highest draw lie near 1 s and near 5 s', () => {
      for (const seconds of [0, 1, 30]) {
        const extras = [wait429Ms(seconds, 0, always(0)), wait429Ms(seconds, 0, always(ALMOST_ONE))].map((ms) => ms - seconds * 1000)
        assert.ok(Math.min(...extras) <= 1_100, `Retry-After ${seconds}: the least was ${Math.min(...extras)} ms`)
        assert.ok(Math.max(...extras) >= 4_900, `Retry-After ${seconds}: the most was ${Math.max(...extras)} ms`)
      }
    })

    it('two posts refused together, with two draws, do not come back together', () => {
      assert.notEqual(wait429Ms(1, 0, always(0.2)), wait429Ms(1, 0, always(0.8)))
    })

    it('how many 429s were waited out before changes nothing', () => {
      for (const draw of MANY_DRAWS) {
        const first = wait429Ms(5, 0, always(draw))
        for (const n of [1, 2, 3, 9]) assert.equal(wait429Ms(5, n, always(draw)), first, `${n} waited out before, draw ${draw}`)
      }
    })

    it('a 429 that asks for minutes asks for more than the longest step has', () => {
      for (const draw of MANY_DRAWS) {
        for (const seconds of [180, 300, 600, 660]) {
          assert.ok(wait429Ms(seconds, 0, always(draw)) > 180_000, `Retry-After ${seconds}, draw ${draw}`)
        }
      }
    })
  })

  describe('without Retry-After', () => {
    for (const [n, nominal] of [...STEPS, [9, 8_000]]) {
      for (const [drawName, draw] of DRAWS) {
        it(`${n} waited out before, with ${drawName}: about ${nominal / 1000} s and 1 to 5 s more`, () => {
          assertBetween(wait429Ms(null, n, always(draw)), (nominal * 2) / 3 + 1_000, (nominal * 4) / 3 + 5_000, `${n} waited out before`)
        })
      }
    }

    it('draw for draw, the wait grows with each 429 waited out, up to the third', () => {
      for (const draw of MANY_DRAWS) {
        const waits = [0, 1, 2].map((n) => wait429Ms(null, n, always(draw)))
        assert.ok(waits[0] < waits[1] && waits[1] < waits[2], `draw ${draw}: ${waits.join(', ')}`)
      }
    })

    it('it is not Retry-After 0: the backoff is waited as well', () => {
      for (const draw of MANY_DRAWS) {
        const least = (2_000 * 2) / 3
        assert.ok(wait429Ms(null, 0, always(draw)) >= wait429Ms(0, 0, always(draw)) + least, `draw ${draw}`)
      }
    })

    it('each of the ten 429s a step waits out has a wait inside the bounds', () => {
      assert.equal(MAX_429_WAITS, 10)
      for (const draw of MANY_DRAWS) {
        for (let n = 0; n < 10; n += 1) {
          const nominal = n === 0 ? 2_000 : n === 1 ? 4_000 : 8_000
          assertBetween(wait429Ms(null, n, always(draw)), (nominal * 2) / 3 + 1_000, (nominal * 4) / 3 + 5_000, `${n} waited out before, draw ${draw}`)
        }
      }
    })
  })

  it('a source that gives another draw each time keeps the wait inside its bounds', () => {
    const turns = [
      [0, ALMOST_ONE],
      [ALMOST_ONE, 0],
      [0.5, 0, ALMOST_ONE],
      [ALMOST_ONE, ALMOST_ONE, 0],
      [0, 0, ALMOST_ONE],
    ]
    for (const turn of turns) {
      assertBetween(wait429Ms(1, 0, inTurn(...turn)), 2_000, 6_000, 'Retry-After 1')
      assertBetween(wait429Ms(30, 3, inTurn(...turn)), 31_000, 35_000, 'Retry-After 30')
      for (const [n, nominal] of STEPS) {
        assertBetween(wait429Ms(null, n, inTurn(...turn)), (nominal * 2) / 3 + 1_000, (nominal * 4) / 3 + 5_000, `no Retry-After, ${n} waited out before`)
      }
    }
  })

  it('the same draws give the same wait', () => {
    for (const draw of MANY_DRAWS) {
      assert.equal(wait429Ms(1, 0, always(draw)), wait429Ms(1, 0, always(draw)), `Retry-After 1, draw ${draw}`)
      assert.equal(wait429Ms(null, 1, always(draw)), wait429Ms(null, 1, always(draw)), `no Retry-After, draw ${draw}`)
    }
  })

  it('the draw is taken from the source that is handed in, and from no other', (t) => {
    const builtIn = t.mock.method(Math, 'random')
    const withValue = counting(0.5)
    wait429Ms(1, 0, withValue)
    assert.ok(withValue.calls >= 1, 'with Retry-After the source was not asked')
    const without = counting(0.5)
    wait429Ms(null, 0, without)
    assert.ok(without.calls >= 1, 'without Retry-After the source was not asked')
    assert.equal(builtIn.mock.callCount(), 0, 'the built-in source was asked')
  })

  it('a header goes in as seconds and the wait comes out as milliseconds', () => {
    for (const draw of MANY_DRAWS) {
      assertBetween(wait429Ms(parseRetryAfter('1'), 0, always(draw)), 2_000, 6_000, 'the header 1')
      assertBetween(wait429Ms(parseRetryAfter('0'), 0, always(draw)), 1_000, 5_000, 'the header 0')
      assertBetween(wait429Ms(parseRetryAfter(' 30 '), 0, always(draw)), 31_000, 35_000, 'the header 30 between blanks')
    }
  })

  it('a header that is no value is waited out as no header is', () => {
    for (const draw of MANY_DRAWS) {
      const none = wait429Ms(parseRetryAfter(undefined), 0, always(draw))
      for (const text of ['', 'Wed, 09 Dec 2026 10:15:00 GMT', '1.5', '-1', '+1']) {
        assert.equal(wait429Ms(parseRetryAfter(text), 0, always(draw)), none, `the header ${JSON.stringify(text)}, draw ${draw}`)
      }
    }
  })

  describe('the seconds more are a whole number of milliseconds: the nearest one, not the one below', () => {
    // What is added to the wait is 1 s and the draw times 4 s. Each draw here
    // is a fraction of a power of two, so that the product is exact.
    /** @type {ReadonlyArray<readonly [number, string, number]>} The draw, the product, what is added. */
    const ROUNDED = [
      [1 / 64, '62.5', 1_063],
      [3 / 128, '93.75', 1_094],
      [1 / 128, '31.25', 1_031],
    ]

    for (const [draw, product, more] of ROUNDED) {
      it(`with Retry-After, a draw that gives ${product} ms adds ${more} ms`, () => {
        assert.equal(wait429Ms(0, 0, always(draw)), more, 'Retry-After 0')
        assert.equal(wait429Ms(1, 0, always(draw)), 1_000 + more, 'Retry-After 1')
        assert.equal(wait429Ms(30, 4, always(draw)), 30_000 + more, 'Retry-After 30')
      })
    }

    it('the lowest draw adds 1 s exactly, and the highest 5 s exactly', () => {
      assert.equal(wait429Ms(0, 0, always(0)), 1_000)
      assert.equal(wait429Ms(0, 0, always(ALMOST_ONE)), 5_000)
      assert.equal(wait429Ms(30, 0, always(0)), 31_000)
      assert.equal(wait429Ms(30, 0, always(ALMOST_ONE)), 35_000)
    })

    it('without Retry-After both parts are rounded, the wait before a repeat and the seconds more, each by itself', () => {
      // One draw for both parts, so that the order of the draws does not matter.
      // 1/64: repeat 0 is 1 515.625 ms and the seconds more are 1 s and 62.5 ms. Both go up.
      assert.equal(wait429Ms(null, 0, always(1 / 64)), 1_516 + 1_063)
      // 3/128: repeat 1 is 3 046.875 ms and the seconds more are 1 s and 93.75 ms. Both go up.
      assert.equal(wait429Ms(null, 1, always(3 / 128)), 3_047 + 1_094)
      // 1/64: repeat 2 is 6 062.5 ms and the seconds more are 1 s and 62.5 ms. Both go up.
      assert.equal(wait429Ms(null, 2, always(1 / 64)), 6_063 + 1_063)
      // 1/128: repeat 0 is 1 507.8125 ms, which goes up, and the seconds more are 1 s and 31.25 ms, which go down.
      assert.equal(wait429Ms(null, 0, always(1 / 128)), 1_508 + 1_031)
      // 1/128: repeat 2 is 6 031.25 ms and the seconds more are 1 s and 31.25 ms. Both go down.
      assert.equal(wait429Ms(null, 2, always(1 / 128)), 6_031 + 1_031)
    })

    it('without Retry-After the lowest draw gives three quarters of the wait and 1 s, and the highest a quarter more than the wait and 5 s', () => {
      assert.deepEqual(
        STEPS.map(([n]) => wait429Ms(null, n, always(0))),
        [1_500 + 1_000, 3_000 + 1_000, 6_000 + 1_000],
      )
      assert.deepEqual(
        STEPS.map(([n]) => wait429Ms(null, n, always(ALMOST_ONE))),
        [2_500 + 5_000, 5_000 + 5_000, 10_000 + 5_000],
      )
    })

    it('with any draw the wait is a whole number', () => {
      for (const draw of [...MANY_DRAWS, 1 / 7, 0.123456789, Math.SQRT1_2]) {
        assert.ok(Number.isInteger(wait429Ms(7, 0, always(draw))), `Retry-After 7, draw ${draw}`)
        for (const [n] of STEPS) assert.ok(Number.isInteger(wait429Ms(null, n, always(draw))), `no Retry-After, ${n} waited out before, draw ${draw}`)
      }
    })
  })
})

// ---------------------------------------------------------------------------
// The wait before the one repeat of a keyless 404
// ---------------------------------------------------------------------------

describe('the wait before the one repeat of a keyless 404', () => {
  for (const [drawName, draw] of DRAWS) {
    it(`with ${drawName}: about 15 s`, () => {
      assertAbout(keyless404WaitMs(always(draw)), 15_000, drawName)
    })
  }

  it('with any draw it is about 15 s', () => {
    for (const draw of MANY_DRAWS) assertAbout(keyless404WaitMs(always(draw)), 15_000, `draw ${draw}`)
  })

  it('with a source that gives another draw each time it is about 15 s', () => {
    const source = inTurn(0, ALMOST_ONE, 0.5)
    for (let i = 0; i < 6; i += 1) assertAbout(keyless404WaitMs(source), 15_000, `call ${i}`)
  })

  it('the same draw gives the same wait', () => {
    for (const draw of MANY_DRAWS) assert.equal(keyless404WaitMs(always(draw)), keyless404WaitMs(always(draw)), `draw ${draw}`)
  })

  it('no draw is taken from the built-in source', (t) => {
    const builtIn = t.mock.method(Math, 'random')
    keyless404WaitMs(always(0.5))
    assert.equal(builtIn.mock.callCount(), 0)
  })

  describe('it is a whole number of milliseconds: the nearest one, not the one below', () => {
    // The wait is 15 s and the draw times 2 s. Each draw here is a fraction of
    // a power of two, so that the product is exact.
    /** @type {ReadonlyArray<readonly [number, string, number]>} The draw, the product, the wait. */
    const ROUNDED = [
      [1 / 32, '62.5', 15_063],
      [3 / 64, '93.75', 15_094],
      [1 / 64, '31.25', 15_031],
    ]

    for (const [draw, product, wait] of ROUNDED) {
      it(`a draw that gives ${product} ms more than 15 s: ${wait} ms`, () => {
        assert.equal(keyless404WaitMs(always(draw)), wait)
      })
    }

    it('the lowest draw gives 15 s exactly, and the highest 17 s exactly', () => {
      assert.equal(keyless404WaitMs(always(0)), 15_000)
      assert.equal(keyless404WaitMs(always(ALMOST_ONE)), 17_000)
    })

    it('with any draw the wait is a whole number from 15 s to 17 s', () => {
      for (const draw of [...MANY_DRAWS, 1 / 7, 0.123456789, Math.SQRT1_2]) {
        const wait = keyless404WaitMs(always(draw))
        assert.ok(Number.isInteger(wait), `draw ${draw}`)
        assertBetween(wait, 15_000, 17_000, `draw ${draw}`)
      }
    })
  })
})

// ---------------------------------------------------------------------------
// The figures
// ---------------------------------------------------------------------------

describe('the figures of the rules', () => {
  it('the highest draw of these tests is below 1', () => {
    assert.ok(ALMOST_ONE < 1)
    assert.ok(ALMOST_ONE > 0.999999)
  })

  it('an attempt takes at most 15 s', () => {
    assert.equal(ATTEMPT_MAX_MS, 15_000)
  })

  it('a step waits out at most ten answers of status 429', () => {
    assert.equal(MAX_429_WAITS, 10)
  })

  it('the wait before the keyless repeat is set at 15 s', () => {
    assert.equal(KEYLESS_404_WAIT_MS, 15_000)
  })

  it('the least time an attempt is started with is a length of time below the longest an attempt takes', () => {
    assert.ok(Number.isFinite(ATTEMPT_MIN_MS) && ATTEMPT_MIN_MS > 0)
    assert.ok(ATTEMPT_MIN_MS < ATTEMPT_MAX_MS)
  })

  it('the longest a request for a token takes is a length of time', () => {
    assert.ok(Number.isFinite(TOKEN_REQUEST_MAX_MS) && TOKEN_REQUEST_MAX_MS > 0)
  })

  it('no attempt starts with less than a second left', () => {
    assert.equal(ATTEMPT_MIN_MS, 1_000)
  })

  it('a request for a token takes at most 10 s, a time of its own beside the 15 s of a post', () => {
    assert.equal(TOKEN_REQUEST_MAX_MS, 10_000)
    assert.ok(TOKEN_REQUEST_MAX_MS < ATTEMPT_MAX_MS)
  })
})
