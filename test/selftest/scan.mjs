// The last word of the self-test: no log of the run holds one of the run's
// secrets, an identity token, or a line the hostile door answered.
//
//   node test/selftest/scan.mjs <folder of logs> [--legs N] [--also <folder>]
//
// The folder holds one file for each job of the run, as GitHub serves a
// job's log. `--legs N` asks that at least N of them hold the line that
// closes a check of the whole table of the job `post` in this run
// (`closingLine` of scenarios.mjs; a job that an earlier attempt of the run
// finished closed its check under that attempt). The number counts those
// logs and nothing else. The closing line of the job `keyless` is not that
// line, nor is the line of another run, and an empty log or a log cut
// before its check holds none: so an empty folder, the logs of other jobs,
// and logs that were written under other secrets than the ones looked for
// here do not pass for a clean result.
//
// `--also` names a second folder: the logs of the jobs of earlier attempts
// of the run. A job that a re-run ran again is in no later attempt's list,
// and GitHub still serves its earlier log. Those logs are searched as the
// others are, and never counted.
//
// How a log is searched. The stamps (the time GitHub puts before a line),
// the colour sequences, the blanks and the line ends are taken out of it,
// and then every character that is no letter and no digit, and what is left
// is read in small letters: what was printed over several lines, with a
// mark between its characters or in capitals is one text again. In that
// text a secret is looked for in six writings (as it is, backwards, as the
// hex of its characters, and in base64 from each of the three places a text
// can start at), and of each writing any 16 consecutive characters: a
// secret that was cut short is a finding too. An identity token is looked
// for by its form, whole or broken over lines: as its first two parts with
// the dot between them (a token that was cut short behind them is a finding
// too), and as its second part with the signature behind it (the first part
// is the same in every token that one key signs: without it the rest is
// still the token). The second part alone states the run and opens nothing,
// and is no finding.
//
// What the scan cannot find: a secret that a step printed whole. The doors
// and the action register every address as a mask, and the action the
// run's identity token, and a runner writes `***` wherever a registered
// text stands whole in a line. That the action prints no address, and that
// it registers its masks before its first line, is held by
// test/run.test.mjs and test/contract.test.mjs; that it prints no identity
// token, and registers one as a mask before the next line it writes, by
// test/run.test.mjs and test/keyless.test.mjs. ci.yml runs the three on
// Linux, macOS and Windows; test/selftest.test.mjs plays the steps of this
// very workflow there, with no runner to mask anything. This scan holds the
// writings that a runner does not mask. Of those it does not find a secret
// in a writing other than the six, nor one that was broken into parts of
// fewer than 16 characters with letters or digits between them.
//
// A finding names the file, the secret and the form it was found in, and
// never the text that was found.

import { readFileSync, readdirSync } from 'node:fs'
import path from 'node:path'

import { HOSTILE_MARK, SECRET_OUTPUTS, closingLine, isMain, runName, secretOf } from './scenarios.mjs'

/**
 * So many consecutive characters of one writing of a secret are a finding.
 * Not more: a dump (`od -c`, `xxd`) writes 16 characters to a line. Not
 * fewer: a writing is made of the 64 digits of the secret and of nothing
 * else (not of the address before it, its port or its path), so a clean log
 * holds a part of one by chance alone, and of 16 characters the chance is
 * none to speak of. The writing that says least, the hex of the characters,
 * still spends 8 digits of the secret on 16 characters: a given text is
 * such a part once in 16 to the 8th.
 */
export const WINDOW = 16

/** The stamp GitHub puts before a line of a served log. The first line has a byte order mark before it. */
const STAMP = /^\u{feff}?[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z /gmu

/** A colour or cursor sequence of a terminal: ESC, `[`, its numbers, a letter. A runner writes one before and after each line of a script. */
const SEQUENCE = /\u{1b}\[[0-?]*[ -/]*[@-~]/gu

/**
 * The form of an identity token: parts of base64url with a dot between
 * them. Either its first two, each beginning as a JSON object does, or its
 * second with a signature behind it. The second way has one such beginning
 * to go by, and words read like it once their blanks are out (a line that
 * ends in `key` before one that begins with `Job`): so it asks for lengths
 * that the parts of a token always have, and that words with no mark
 * between them do not come to. The claims of a run are more than a
 * thousand characters, and a signature is 86 or more.
 */
const TOKEN = /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}|eyJ[A-Za-z0-9_-]{100,}\.[A-Za-z0-9_-]{80,}/

/**
 * A text as the search reads it: its letters and digits alone, the letters small.
 * @param {string} text
 * @returns {string}
 */
const bare = (text) => text.replace(/[^A-Za-z0-9]+/g, '').toLowerCase()

/**
 * The writings of a secret that a log is searched for, each as the search
 * reads a text. Base64 as an address spells it (`-` and `_` for `+` and
 * `/`) differs from base64 in those marks only, so it reads the same here.
 * @param {string} secret
 * @returns {{ form: string, needle: string }[]}
 */
export function formsOf(secret) {
  /** @type {{ form: string, needle: string }[]} */
  const forms = [
    { form: 'as it is', needle: secret },
    { form: 'backwards', needle: Array.from(secret).reverse().join('') },
    { form: 'as the hex of its characters', needle: Buffer.from(secret, 'utf8').toString('hex') },
  ]
  // In base64 a text reads differently by where it starts in its group of
  // three bytes. Of each reading, the characters that also depend on the
  // neighbours are left out.
  for (const shift of [0, 1, 2]) {
    const bytes = Buffer.concat([Buffer.alloc(shift), Buffer.from(secret, 'utf8')])
    const whole = bytes.toString('base64').replace(/=+$/, '')
    const from = shift === 0 ? 0 : 4
    const to = bytes.length % 3 === 0 ? whole.length : whole.length - (whole.length % 4 || 4)
    forms.push({ form: `in base64 (shift ${shift})`, needle: whole.slice(from, to) })
  }
  return forms.map((entry) => ({ ...entry, needle: bare(entry.needle) }))
}

/**
 * @typedef {object} Log A log as the search reads it.
 * @property {string} raw As it was served.
 * @property {string} joined Without its stamps, colour sequences, blanks and line ends: a text that was broken over lines is one text.
 * @property {string} bare Of that, the letters and digits alone, the letters small.
 */

/**
 * @param {string} text A job's log, or what a step wrote.
 * @returns {Log}
 */
function flatten(text) {
  const joined = text.replace(STAMP, '').replace(SEQUENCE, '').replace(/\s+/gu, '')
  return { raw: text, joined, bare: bare(joined) }
}

/**
 * How much of a writing a text holds.
 * @param {string} needle
 * @param {string} text
 * @returns {'the secret' | 'a part of the secret' | null}
 */
function shows(needle, text) {
  if (text.includes(needle)) return 'the secret'
  for (let at = 0; at + WINDOW <= needle.length; at += 1) {
    if (text.includes(needle.slice(at, at + WINDOW))) return 'a part of the secret'
  }
  return null
}

/**
 * @param {Log} log
 * @param {string} run The run's name, as `runName` gives it.
 * @returns {string[]} One sentence for each finding.
 */
function findingsIn(log, run) {
  /** @type {string[]} */
  const found = []
  for (const name of SECRET_OUTPUTS) {
    for (const { form, needle } of formsOf(secretOf(run, name))) {
      const what = shows(needle, log.bare)
      if (what !== null) found.push(`holds ${what} of the address "${name}", ${form}`)
    }
  }
  if (TOKEN.test(log.raw) || TOKEN.test(log.joined)) found.push('holds a text of the form of an identity token')
  if (log.raw.includes(HOSTILE_MARK) || log.joined.includes(HOSTILE_MARK)) found.push('holds a line that the hostile door answered')
  return found
}

/**
 * What a log must not hold, and holds.
 * @param {string} text A job's log, or what a step wrote.
 * @param {string} run The run's name, as `runName` gives it.
 * @returns {string[]} One sentence for each finding.
 */
export function scanText(text, run) {
  return findingsIn(flatten(text), run)
}

/**
 * @param {string[]} argv
 * @param {Record<string, string | undefined>} env
 * @returns {number} The exit code.
 */
function main(argv, env) {
  const args = [...argv]
  const at = args.indexOf('--legs')
  const legs = at === -1 ? 1 : Number(args.splice(at, 2)[1])
  const alsoAt = args.indexOf('--also')
  const also = alsoAt === -1 ? null : (args.splice(alsoAt, 2)[1] ?? '')
  // One folder, and nothing else: an argument the scan does not know is not
  // passed over, or `--legs=6` would ask for one leg, not for six.
  const [folder] = args
  if (args.length !== 1 || folder === undefined || folder.startsWith('--') || also === '' || also?.startsWith('--') || !Number.isInteger(legs) || legs < 1) {
    console.log('usage: scan.mjs <folder of logs> [--legs N] [--also <folder>]')
    return 2
  }
  /** @type {string[]} */
  let files
  /** @type {string[]} */
  let earlier
  try {
    files = readdirSync(folder).sort()
    earlier = also === null ? [] : readdirSync(also).sort()
  } catch {
    console.log('selftest scan: the folder of logs cannot be read')
    return 1
  }
  // A job that an earlier attempt of the run finished keeps its log, and that
  // log was written under the secrets of its own attempt.
  const attempt = Math.max(1, Math.min(100, Number(env['GITHUB_RUN_ATTEMPT']) || 1))
  const runs = Array.from({ length: attempt }, (_, n) => runName({ ...env, GITHUB_RUN_ATTEMPT: String(n + 1) }))
  const closings = runs.map((run) => closingLine('post', run))
  let failed = 0
  let closed = 0
  for (const file of files) {
    const text = readFileSync(path.join(folder, file), 'utf8')
    if (closings.some((line) => text.includes(line))) closed += 1
    const log = flatten(text)
    for (const finding of new Set(runs.flatMap((run) => findingsIn(log, run)))) {
      failed += 1
      console.log(`FAIL  ${file}: ${finding}`)
    }
  }
  for (const file of earlier) {
    const log = flatten(readFileSync(path.join(String(also), file), 'utf8'))
    for (const finding of new Set(runs.flatMap((run) => findingsIn(log, run)))) {
      failed += 1
      console.log(`FAIL  ${file} of an earlier attempt: ${finding}`)
    }
  }
  const more = also === null ? '' : `, and ${earlier.length} log(s) of earlier attempts`
  console.log(`selftest scan: ${files.length} log(s) read, ${closed} of them close a check of the job post in this run${more}`)
  if (closed < legs) {
    failed += 1
    console.log(`FAIL  ${closed} log(s) close a check of the job post in this run, and --legs asks for ${legs}`)
  }
  if (failed === 0) console.log('selftest scan: no log holds a secret of the run')
  return failed === 0 ? 0 : 1
}

if (isMain(import.meta.url)) process.exit(main(process.argv.slice(2), process.env))
