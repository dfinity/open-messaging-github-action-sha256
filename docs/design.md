# Design

This note says what the action promises, who it defends against, and where
each promise is kept in the code. The README says how to use it.

## What it is

One JavaScript action on `node24`, with no runtime dependency and no build
step. `runs.main` is `src/main.mjs`: plain ESM on `node:` built-ins. What
is committed is what runs, and a release tag points at a commit on `main`.

The action does one thing: it posts one message into one conversation of an
Open Messaging install, and reports what became of it as a closed code.

## Who is involved

```
the workflow's author --writes--> the step's inputs (address, message, template)
an outsider ----------chooses---> text of the run (a title, a branch name), handed over as environment variables
the runner ------------runs-----> the step, reads its output as commands, holds the secrets

the step --HTTPS--> an HTTP gateway (TLS ends here) --> the install's gateway canister --> its backend
the step --HTTPS--> the runner's ID-token service (keyless only)
```

What the action protects:

- **The address** of a webhook or of a sender with its credential. Whoever
  holds it can post, and whoever holds a sender's credential can also find,
  change and delete that sender's messages and receive its events.
- **The runner's request token** (`ACTIONS_ID_TOKEN_REQUEST_TOKEN`), which
  can ask for an identity token of any audience, and each identity token.
- **The channel:** what is shown in it, who is notified, where its links
  lead.
- **The run:** the runner reads a step's output as commands, so text that
  reaches the output raw can set outputs, add masks or stop command
  processing.

Who it defends against:

- **An outsider who chooses text** that a workflow puts into a message.
  They must not be able to notify people, draw a link that hides where it
  leads, change where a post goes, read a runner variable into the channel,
  or reach the runner's command channel.
- **Whoever answers the request:** the install, a gateway in front of it, a
  proxy, or a host the address was pointed at by mistake. An answer must not
  be able to print into the log, set an output, or make the step run on
  without end.
- **Whoever relays the request.** A relay sees what it relays. Keyless, what
  it sees must be good for this one message only.

What it does not defend against:

- **Code that ran earlier in the same job.** It can read the secret from the
  runner, ask for identity tokens of its own, or rewrite the action's files
  on disk. Hence the job of its own (rule 10).
- **GitHub**, which runs the step and signs the tokens.
- **The workflow's author**, who chooses the address and the template.
- **A reader's attention.** Text an outsider chose is shown, made inert as
  far as rule 7 says, and the README lists what stays live.

## The rules

### 1. Mask first, and say little

Before anything can log, the step registers a mask for the whole address
input and for every long piece of its path, valid or not. No mask of the
address holds a blank, and no mask at all holds a line break (the runner
masks every line of a mask, however short): an input of several words is
masked by its pieces, and a piece ends at a blank or a line break too. A
credential is also a mask without what stands beside it, such as a quote or
a bracket, and with its percent escapes read; a percent sign that begins no
escape stays as written, and so does an escape that reads as no text. Where
the input begins with a scheme (`https://`),
a password in front of the host is a mask by itself as well. No mask has
fewer than 8 characters, a password included: the runner would blank so
short a text wherever the job's log holds it. Keyless, the step also masks
the runner's request token, and each identity token the moment it arrives,
before any check reads it. A token of several lines is given to the runner
line by line, and a line of fewer than 8 characters not at all.

No log line, annotation, error or output carries an address, a host, a
token or the message. A line names the webhook or sender by its id
(`WH-0007`, `SN-0001`) and a code. The logger redacts every registered
secret itself, so a secret stays out of the log even where the runner's own
masking does not reach:

- a secret of several lines is registered whole and line by line, each line
  as written and without the blanks at its ends;
- secrets are taken out before the line breaks of a text are, and once more
  after, since a blank in a line break's place can put a secret together;
- where two secrets overlap or touch in a text, the whole stretch is one
  mark, as the runner writes it;
- a piece of fewer than 8 characters is no mask: it would blank out
  ordinary words all over the log. Such a piece is not looked for in a
  body either (rule 4).

Code: `src/run.mjs` (the first lines of `run`), `src/core.mjs`,
`src/address.mjs` (`maskCandidates`).

### 2. Addresses are checked as text

An address is never repaired. Only its writing is evened out: blanks around
the value are dropped, the scheme and the host are read in any letter case,
and a port is read as its number. It is `https` (plain `http` for
`localhost`, names under `.localhost`, `127.0.0.1` and `[::1]` only), with
no query, fragment or user-info, no `raw` label in its host, and a path that
is exactly one of three:

```
/api/hooks/WH-<4..9 digits>/<64 lower-case hex>      a channel webhook
/api/senders/SN-<4..9 digits>/<64 lower-case hex>    a sender, with its credential
/api/senders/SN-<4..9 digits>                        a sender, keyless
```

- Keyless, the first label of the host must be a canister id (the text form
  of a principal, checksum included): the audience is built from it.
- A host is a name. The one IPv4 host taken is `127.0.0.1` and the one IPv6
  host `[::1]`; a name whose last label is a number, which a reader of
  addresses takes for an IPv4 address, is refused.
- A name under `.localhost` is connected to loopback by the action itself,
  whatever the resolver says.
- Every refusal of an input ends with `invalid_input` and makes no request.

Code: `src/address.mjs`, `src/inputs.mjs`.

### 3. One request per attempt

A `POST` with `content-type: application/json`, `accept: application/json`,
a fixed `user-agent` and an `idempotency-key`; keyless, also
`authorization: Bearer <token>`.

- Certificate checks are stated in the code, so that no environment variable
  turns them off. A certificate failure is what Node recorded as one: the
  chain or the name was not accepted. A handshake that fails for another
  reason judged no certificate: it is a failure before the request left.
  Under `NODE_TLS_REJECT_UNAUTHORIZED=0` Node still writes its own warning
  about that variable to stderr: the line is Node's, and says nothing of
  this step.
- A redirect is an answer like any other, and it is an error. It is never
  followed. So is an answer that switches protocols.
- At most 4 KB of the body of the door's answer are read, and at most 32 KB
  of that of the runner's ID-token service, which holds a token. The head
  of an answer is Node's to bound.
- One deadline covers the lookup, the connection, the handshake and the
  answer: the smaller of 15 seconds and what is left of the step. Keyless,
  the request for the token has a deadline of its own, the smaller of 10
  seconds and what is left: a slow token does not shorten the time the door
  is given to answer.
- The runner's proxy variables are honoured for every host that is not this
  machine. A value with no scheme is read as `http://` and that value. A
  proxy that is set is gone through or the request fails before anything is
  sent: it is never gone past, also when the variable names a proxy that is
  neither http nor https. A step only ever asks `https:` addresses and this
  machine, so `http_proxy` is never used by one. `src/transport.mjs` would
  go through it for a plain `http:` address of another host, and its
  password is hidden like the others.
- There is no other network call, except, keyless, one request per attempt
  to the runner's ID-token service. No telemetry.

An answer is read as a status and one of three bodies:

| Body | Read as |
|---|---|
| A JSON object with a boolean `ok` | the door's answer. `id` is taken only if it is `MSG-` and at most 36 digits, so that it can be given back as `thread`; `error` only if it is a word the action knows, with the status that word comes with. Anything else falls to the third row. Where that is a refusal (a 4xx that is no 405 and no 429) with a word the action does not know, the last line of the log says so; the word itself is never printed. |
| Plain text that is one known word, or `not_trusted` with the lines that come with it | the door's answer, from a gateway that does not answer in JSON |
| Any other body, whatever its type | an answer the door did not write. Its code follows the status alone. |

Code: `src/transport.mjs`, `src/answers.mjs`.

### 4. What is sent

- **The body.** `message` becomes `{"text": ...}`. A `payload` is parsed,
  reduced to the six keys that carry content, expanded (rule 7) and written
  out again. The caller's bytes never travel: a value cannot add a key,
  close a string or reach a field that is not text. One of the six keys
  that is `null` is read as absent; one of another wrong type is refused.
- **Routing comes from inputs only:** `channel` from `channel`, `thread_ts`
  from `thread`. A templated payload cannot redirect a post. A `channel`
  that holds a mention token is refused, not escaped: escaped, it would name
  another conversation. One that holds half of a surrogate pair is refused
  too.
- **A payload that carries `reference` is refused.** A sender's door posts
  an item with a reference it knows once. The action does not send that
  key, and the payload sent without it would post the item again.
- **Nothing of the action's own goes into the body** but what marks a cut,
  and one blank. A value that was cut ends with an ellipsis. A message that
  was cut ends with a note, behind the backticks that close a code span or
  a fenced block the cut fell in. An empty value that stands directly
  beside a backtick leaves as one blank.
- **A body that holds one of the step's secrets is refused.** The step's
  secrets are an address that carries a credential, that credential by
  itself, and the runner's request token. A keyless sender's address is no
  secret: it is masked in the log like every address, and a message may
  name it. The body is looked at before anything is cut, and so is each
  value before it is cut: a secret that a cut would part is a secret all
  the same. Each string is looked at as it is written and as a reader shows
  it, with its entities read: the action's own escapes do not hide a secret
  from the action's own check.
- **The bytes** are UTF-8 JSON that starts with `{`, with every `&` written
  as its JSON escape.
- **The key.** Each post carries an `Idempotency-Key`: a random UUID, made
  once per run of the step and sent unchanged on every repeat. It is never
  derived from the run's ids, so a re-run of a job is a new post.
- **Size.** A `message` is clipped so that the written body fits 16,384
  bytes, and leaves a visible note. The cut falls between two characters,
  outside an entity and outside what any reader takes for a token; a code
  span or a fenced block the cut falls in is closed again, so that what is
  left of it stays code and the note does not become code. The clipped text
  is held to rules 7 and 8 like any other. A `payload` over the size has
  its inserted values cut further; over the size without them, it is
  refused.

Code: `src/message.mjs`, `src/run.mjs`.

### 5. Answers fall into four classes

| Class | Answers | What the action does |
|---|---|---|
| Posted | `200` with `ok` or `{"ok":true,...}`, also the answer to a repeat of a post that landed | success; `message-id` is the answer's `id` |
| Not posted, repeat after a wait | `429 rate_limited`; a 429 the door did not write; `503 try_again_later`; a failure before the request left; keyless, the runner's ID-token service did not answer or answered an error | waits `Retry-After` when there is one, else backs off with jitter; stops when the wait does not fit in what is left. A 429 that answers a post does not count against `retries`, whoever wrote it; at most ten are waited out. Everything else in this row counts. |
| Delivery unknown | any other 5xx; a timeout or a lost connection after the request left | repeats within `retries`, with the same key, after about 2, 4 and 8 seconds. A step that ends without a posted answer after such an attempt says `not known to be posted`, never `not posted`. |
| Final | `400 invalid_payload`, `no_text`, `content_blocked`, the six words about buttons and the nine about the forms that buttons carry; `403 forbidden`, `not_trusted`; `404 no_service`, `channel_not_found`, `thread_not_found`; `410 channel_is_archived`; a refusal the door did not write (400, 404, 405); a redirect; a certificate failure; anything else | fails at once, naming the cause |

Six details:

- **Waiting out a 429.** The action waits `Retry-After` plus a random 1 to 5
  seconds, and waits out at most ten in one step, so that posts refused
  together do not come back together. Keyless, every repeat costs a token.
- **A keyless `404 no_service` is repeated once,** after about 15 seconds,
  with a fresh token and the same key, and is final after that. The repeat
  is made also with `retries: 0`, and only when its wait fits in what is
  left. It covers a signing key that the install fetches in the meantime.
- **The runner's ID-token service** is asked again like a door that did not
  answer, after the wait it names when it names one, with an error and with
  an answer that holds no token alike. Every such repeat counts against
  `retries`, a 429 of the service too. Two failures end the step at once,
  as `no_token`: a certificate of that service that does not hold, and a
  proxy that cannot be gone through.
- **What is not known is not called "not posted".** Once a request left the
  runner and nothing tells what became of it, no later answer short of a
  posted one settles it: the door gives some answers before it looks at the
  key. The step's closing line then reads `not known to be posted`. A 2xx
  answer that is not the door's is final and counts as such an attempt.
- **Nothing was asked of anyone** when the proxy variable names a proxy
  that cannot be gone through: the step ends at once with `network_error`,
  keyless with `no_token`, and `attempts` is `0`. A keyless step that
  reaches its token service past the proxy (`no_proxy`) and not the door
  ends with `network_error` after its one attempt: the token it was given is
  not sent.
- **`Retry-After` is read as whole seconds only.** A value of more than a
  day is read as a day, which fits in no step.

Code: `src/answers.mjs`, `src/retry.mjs`, the loop in `src/run.mjs`.

### 6. One time budget

`timeout` (60 seconds by default, 15 to 180) bounds the whole step, from
its first line: the reading of the inputs and the building of the body,
every attempt and every wait. Each listed variable is read once, however
many placeholders name it and however often the body is built, so the work
before the first request grows with what is sent and not with placeholders
times the length of a value. A wait that does not fit in what is left is
never started, and no attempt starts with less than a second left. Keyless, a
token that arrives with less than a second left is not sent. A step that
runs under `failure() || cancelled()` therefore ends inside the runner's
cancellation grace, whatever the setting. The entry point adds a watchdog at
190 seconds.

Code: `src/retry.mjs`, `src/main.mjs`.

### 7. Untrusted text

`${env:NAME}` is replaced by the value of a listed environment variable,
made safe in this order: line endings and tabs to blanks (a carriage return
with its line feed is one line ending); control, format, private-use and
surrogate characters removed; cut to 1,000 code points, the mark of the cut
among them; `&`, `<`, `>` to entities; a backtick to `'`.

- Only listed names are expanded, never `INPUT_*`, `ACTIONS_*` or
  `GITHUB_TOKEN`, in whatever letter case: `escape-env` refuses such a name,
  and so does a placeholder. What stands between `${env:` and the next `}`
  must be a name; a `${env:` that no `}` follows stays text.
- In a button's label a value is shortened further, so that the label keeps
  to 75 code points. A label that is longer without its values goes out as
  it is written: no value made it so, and nothing of a template is cut.
- A value that is empty, or cut to nothing, directly beside a backtick of
  the template is written as one blank: two backticks with nothing between
  them are no code span, and would un-pair the backticks after them. The
  blank counts where sizes are compared: a label of 75 code points of its
  own with such a placeholder is "longer without its values".
- Expansion is one pass. A value is never read again, so text an outsider
  controls cannot name a variable and pull its value into the message.
- A placeholder may stand only in a field that is read as text wherever it
  is drawn (the README lists them). In a name, an address, a type, a colour
  or a key it is refused.
- A placeholder is refused where a reader would take it as part of a token:
  between a `<` of the template and the next `>`. Each string is scanned
  twice: as it stands, and with code fences and code spans taken out first,
  since readers differ in which they do. With the code taken out, a `<` in
  front of a fenced block pairs with a `>` behind it. A placeholder in a code
  span of its own is refused too where that span stands inside a token. It
  is refused as well when the word it stands in holds `http://`, `https://`,
  `<` or `>`: the word is read without its placeholders, so `ht${env:X}tp://`
  is such a word.
- The order is fixed. The mention tokens of a template are escaped (rule 8)
  before a value stands in it. The placeholders are looked at as the
  template is written, and once more after that escape, which can change
  what a reader pairs. A value holds nothing a token or a code span is made
  of, so the text with its values reads as the template did; all the same,
  the finished text is held once more to both promises (no mention token
  that `allow-mentions` does not admit, no value inside a token) and refused
  if it breaks one.

Code: `src/message.mjs` (`escapeValue`, `checkPositions`, `expand`,
`keepsPromises`, and the walkers `content`, `attachment`, `block`).

### 8. Mentions are off by default

Unless `allow-mentions` admits them, mention tokens are entity-escaped, with
a warning, in every string of the body at any depth, keys included. A token
runs from a `<` to the next `>` and is read by what stands before its first
`|`. The action's reading is wider than the door's: the head is trimmed and
compared without regard to case, Slack's group tokens (`<!group>` and
`<!subteam^...>`) count, and a token whose `@` is followed by `!`, with or
without blanks between the two, counts as a whole-channel token, not as a
person's. No other token that begins `<!` is a mention token. It covers
more fields than the door reads, so a field the door starts to read later
is covered already. The runs of a `rich_text` block are escaped one by one
and then read together once more: the runs under one `elements`, at any
depth, as one line, and all the lines as one text, with a line break
between them and with nothing between them. A token that any of these shows
is one parted over the runs, and the payload is refused. That holds
wherever such a block, or a part of one, stands in the payload: among the
`blocks` of an attachment as at the top.

Readers differ in what they pair, so a text is given three readings: as it
stands; with code fences and code spans blanked out; and stretch by stretch
between the code fences, where a `<` before a fence is never closed by a
`>` behind it. When a token is escaped, every `<` inside it is escaped too.
An escape can change what another reading pairs, so the search runs again
until no reading finds a token; a text for which that does not end is
refused. Two keys of a payload that would be sent as one are refused too
(the escape of a token, or the replacement of half a surrogate pair, can
make two keys equal): neither value is dropped without a word.

Code: `src/message.mjs` (`tokensOf`, `tokensByStretch`, `mentionClass`,
`escapeMentions`).

### 9. Nothing untrusted reaches the runner raw

The runner reads `::name::` at a line's start, after any blanks, and
`##[name]` anywhere in a line. So one logger writes to stdout only, redacts
every registered secret, takes line breaks and both command forms out of
every line, and prints the server's words only as a known code. Outputs go
to the `$GITHUB_OUTPUT` file with a random delimiter. If that file cannot
be written, the step says so in a warning and ends as the post decided.

A last-resort handler prints an error's name and code, never the error
itself: an error's text may quote an input. It acts once: it leaves `ok` as
`false` when no output was written, and ends the process. From that line on
the step prints nothing and writes no output, also if the process lives a
moment longer: what was said stands. An annotation's title is redacted like
its text. A log that nobody reads any more (a closed stdout) is no error of
the step: the step goes on and ends as the post decides.

Code: `src/core.mjs`, `src/main.mjs`.

### 10. A job of its own

The supported layout is a notify job on a GitHub-hosted runner with no
checkout and `permissions: {}`, or `id-token: write` alone. The action
cannot enforce this; the README asks for it.

### 11. The keyless request

- **The audience** is built by the action:
  `open-messaging:<gateway canister id>:<sender id>:<SHA-256 of the body, lower-case hex>`.
  There is no audience input, so the action cannot be made to ask for a
  token meant for another party, or for anything but a post: the door takes
  a token to find, change or delete only when its audience names that
  method, and this one names none. Neither id can hold a colon (rule 2), so
  no address makes it name one.
- **The token** comes from the runner's ID-token service: a `GET` to
  `ACTIONS_ID_TOKEN_REQUEST_URL` with the audience added to its query, and
  `ACTIONS_ID_TOKEN_REQUEST_TOKEN` as its bearer. That address must be
  `https` or loopback, and the request token goes nowhere else.
- **It is checked before it is sent:** three base64url parts, at most
  8,192 characters in all; signed with RS256 under a key id, with no `crit`
  and a `typ` that is absent or `JWT`; the audience asked for; the issuer
  `https://token.actions.githubusercontent.com` (an enterprise's own issuer
  is named as such); a life of at most 600 seconds; a `jti`; the two numeric
  ids. A token that fails a check is not sent: the step ends with
  `bad_token`, and the log names the check. The door asks more of a token
  and judges the signature and the clock; what passes here can still be
  refused there.
- **One token per attempt.** Every repeat asks for a new one, for the same
  bytes, and carries the same `Idempotency-Key`.
- **On a refusal** (`403 not_trusted`, or a final `404 no_service`) the
  action prints what a trust rule names, read from its own token and never
  from the server's text: the owner's id, the repository's id, the workflow
  file, the event and the environment. A claim of more than 200 characters
  is printed cut, and its line says so. The other refusals come after the
  token proved the sender, or from in front of the door: there a trust rule
  is not the cause, and the facts are not printed.
- **`attempts`** counts a keyless attempt from its token request. It is `0`
  when nothing was asked of anyone: the run has no identity token to ask
  for. A token service whose certificate does not hold was tried, and
  counts as the attempt it was, though no token was asked of it.

Code: `src/oidc.mjs`, the loop in `src/run.mjs`.

### 12. A pinning check

The action warns when `GITHUB_ACTION_REF` is neither a full commit SHA (40
or 64 hex digits, in small letters) nor a released version (`vX.Y.Z`). An
empty reference gives no warning: a step that runs the repository's own
files (`uses: ./`) has none.

Code: `src/run.mjs` (`pinned`).

## The modules

| File | Holds |
|---|---|
| `src/main.mjs` | the entry point: the last-resort handlers, the exit code, the watchdog |
| `src/run.mjs` | the step, with everything it touches handed in: the environment, the clock, the transport |
| `src/core.mjs` | the runner's protocol: inputs, masks, annotations, the outputs file, redaction |
| `src/inputs.mjs` | reading and checking the inputs |
| `src/address.mjs` | the three address forms, the gateway's id, what to mask |
| `src/message.mjs` | from `message` or `payload` to the bytes of the body |
| `src/oidc.mjs` | the identity token: the audience, the request, the checks, the run's facts |
| `src/transport.mjs` | one HTTP request |
| `src/answers.mjs` | the answers as data: words, classes, the sentence the log prints |
| `src/retry.mjs` | the time budget and the waits |

`src/` imports `node:` modules and its own files only, and `package.json`
has no `dependencies`. A test holds both.

## The tests

- **Unit tests** for every module. The runner's protocol is pinned by
  vectors generated from `actions/toolkit`.
- **Properties**, over generated inputs: no error contains its input; with
  mentions off the body holds no live mention token, and a placeholder
  inside a token is refused; a value is never expanded again and never
  changes a payload's structure; a placeholder is expanded in each field
  where rule 7 lets it stand, and refused in every other; no body holds a
  raw `&`, and every body starts with `{`. The key is held by the step's own
  tests instead: every repeat of one step carries the same key (checked in
  every scenario they play), and two steps never share one.
- **Contract tests:** the action runs as a child process against a mock of
  the door, written from the door's contract. Every scenario asserts that
  the secret appears on stdout only in `::add-mask::` lines. Hostile
  answers must leave `ok` false.
- **Keyless tests:** a stand-in for the runner's ID-token service signs
  tokens with a test key, and the mock door checks them before it takes the
  post.
- **The self-test workflow** (`.github/workflows/selftest.yml`, with its
  doors, its check and its scan in `test/selftest/`) runs the action with
  `uses: ./` on six kinds of runner against mock doors started in the job,
  and holds every step's outcome and outputs and every request to the
  table of its job. One job runs the keyless route with a real token of
  the run, where the run has one to ask for. A last job scans the logs of
  the run for the test's secrets in the writings that a runner does not
  mask; that the action prints no secret whole is held by the tests that
  `ci.yml` runs. `test/selftest.test.mjs` plays both tables locally and
  holds the workflow file to them.
