// The entry point the runner starts. It runs the step, sets the exit code,
// and makes sure that nothing the step did not mean to print is printed.

import { appendText, createCore, inputVariable } from './core.mjs'
import { FALSE_VALUES } from './inputs.mjs'
import { run } from './run.mjs'

/** The step's own budget ends at 180 s at most; this is the last line of defence. */
const WATCHDOG_MS = 190_000
/** After the step is done, what is still open may hold the process this long. */
const LINGER_MS = 2_000

// Read here too, and not only by the step: what is said when the step itself broke follows the same input.
const soft = FALSE_VALUES.includes((process.env[inputVariable('fail-on-error')] ?? '').trim())

// A log that nobody reads any more is no error of the step. Without a
// listener a write that fails is an exception, and to tell of it is to
// write again.
process.stdout.on('error', () => {})

let wrote = false // an output of the step is in the runner's file
let stopped = false

/**
 * End the step where it should not have ended: say so in one line and stop.
 * When no output was written, `ok` is left as `false`, so that a later step
 * that reads it does not find it empty. From then on the step prints nothing
 * and writes no output, also while the process is still there: what was said
 * here stands.
 * @param {string} text Fixed text of the action's own.
 */
function stop(text) {
  if (stopped) return
  stopped = true
  const code = soft ? 0 : 1
  process.exitCode = code
  if (!wrote) {
    try {
      createCore({ env: process.env, write: () => {} }).output('ok', 'false')
    } catch {
      // The file cannot be written either: the line below is all that is left to say.
    }
  }
  const end = () => process.exit(code)
  setTimeout(end, LINGER_MS)
  try {
    process.stdout.write(`::${soft ? 'warning' : 'error'} title=Open Messaging::${text}\n`, end)
  } catch {
    end()
  }
}

/**
 * Say that the step stopped where it should not have. Only the error's name
 * and code are printed, never the error itself: its text may quote an input.
 * @param {unknown} error
 */
function lastResort(error) {
  let name = 'error'
  let code = ''
  try {
    // Each is read once: what was looked at is what is printed.
    const named = error instanceof Error ? error.name : undefined
    if (typeof named === 'string') name = named.replace(/[^A-Za-z0-9_]/g, '').slice(0, 40) || 'error'
    const coded = error !== null && typeof error === 'object' && 'code' in error ? error.code : undefined
    if (typeof coded === 'string') code = coded.replace(/[^A-Za-z0-9_]/g, '').slice(0, 40)
  } catch {
    // An error that cannot be asked for its name or code: the fixed words below are all there is to say.
  }
  stop(`the action stopped on an error of its own (${name}${code === '' ? '' : ` ${code}`}); nothing can be said about the post`)
}

process.on('uncaughtException', lastResort)
process.on('unhandledRejection', lastResort)

// Not unref'd: a step that never ends, with nothing left that would wake it, ends here and not without a word.
const watchdog = setTimeout(() => stop('the action did not end in time and was stopped'), WATCHDOG_MS)

try {
  const { exitCode } = await run({
    env: process.env,
    write: (text) => {
      if (!stopped) process.stdout.write(text)
    },
    appendFile: (path, text) => {
      if (!stopped) appendText(path, text)
    },
    onOutput: () => {
      wrote = true
    },
  })
  if (!stopped) process.exitCode = exitCode
} catch (error) {
  lastResort(error)
}

clearTimeout(watchdog)
// The process ends by itself once nothing is open. If something still is, it
// is not waited for: by then the output above has long been written.
setTimeout(() => process.exit(), LINGER_MS).unref()
