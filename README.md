# Open Messaging notification

A GitHub Action that posts a notification from a workflow into an
[Open Messaging](#what-open-messaging-is) channel.

No release exists yet. `v1.0.0` in the examples below is the first one to
come, and until then there is no released commit to pin. On 9 December 2026
the action first posted to a real install: once keyless, with an identity
token that GitHub issued, and once to a webhook address (see "What the
bring-up showed" in [docs/releasing.md](docs/releasing.md)).

```yaml
jobs:
  notify:
    runs-on: ubuntu-latest
    permissions: {}
    steps:
      - uses: dfinity/open-messaging-github-action@<full commit SHA> # v1.0.0
        with:
          webhook: ${{ secrets.OPEN_MESSAGING_WEBHOOK }}
          message: 'The nightly build failed: <${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}|run ${{ github.run_number }}>'
```

What it does beyond one HTTP request:

- It keeps the address and every token out of the log. The log shows a
  closed result code, never the server's text.
- It repeats a failed post inside one time budget, with a key that keeps a
  repeat from posting twice.
- It inserts text an outsider chose (a pull request's title, a branch name)
  escaped, and leaves mentions off unless you allow them.
- It can post without any stored secret: the run's GitHub identity token
  proves who is posting.
- It has no runtime dependency and no build step. The files under `src/` are
  what runs.

Contents: [the words used here](#the-words-used-here) -
[three ways in](#three-ways-in) - [inputs](#inputs) - [outputs](#outputs) -
[text an outsider chose](#text-an-outsider-chose) -
[mentions](#mentions) - [payloads](#payloads) - [threads](#threads) -
[repeats and time](#repeats-and-time) - [the job](#the-job) -
[keyless set-up](#keyless-set-up) -
[for a security review](#for-a-security-review) -
[pinning and checking a release](#pinning-and-checking-a-release) -
[coming from Slack's action](#coming-from-slacks-action)

## The words used here

- An **install** is one deployment of Open Messaging. Its **door** is the
  HTTP interface that takes posts.
- A request reaches the door through an **HTTP gateway**, which serves the
  host of the address and is where TLS ends, then the install's **gateway
  canister**, then its **backend**. **The platform** is what stands in
  front of the door and can answer in its place: the HTTP gateway and the
  network that runs the canisters.
- A **webhook** belongs to one channel and posts there. A **sender** is a
  posting identity that an administrator creates for the whole install:
  each post names its conversation, and a conversation takes a sender's
  posts only after it accepted that sender.

## Three ways in

The address decides which.

| | A channel webhook | A sender, with its credential | A sender, keyless |
|---|---|---|---|
| Input | `webhook` | `sender` and `channel` | `sender` and `channel` |
| Address | `https://<host>/api/hooks/WH-<id>/<64 hex>` | `https://<host>/api/senders/SN-<id>/<64 hex>` | `https://<gateway canister id>.<domain>/api/senders/SN-<id>` |
| What you keep secret | the address | the address | nothing |
| Destination | the channel the webhook belongs to | the channel given in `channel`, if its managers accepted the sender | the same |
| Who sets it up in Open Messaging | the channel's managers, on its Integrations tab | an administrator creates the sender; each channel's managers accept it | the same, and an administrator adds a trust rule for your repository |
| What the job needs | nothing | nothing | `permissions: id-token: write` |

A sender with its credential:

```yaml
      - uses: dfinity/open-messaging-github-action@<full commit SHA> # v1.0.0
        with:
          sender: ${{ secrets.OPEN_MESSAGING_SENDER }}
          channel: ci-alerts
          message: 'Deploy of `${{ github.sha }}` finished.'
```

A keyless sender:

```yaml
jobs:
  notify:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - uses: dfinity/open-messaging-github-action@<full commit SHA> # v1.0.0
        with:
          sender: https://<gateway canister id>.icp0.io/api/senders/SN-0001
          channel: ci-alerts
          message: 'Deploy of `${{ github.sha }}` finished.'
```

The keyless address is the one the sender's GitHub Actions line in Open
Messaging shows. Its host begins with the canister id of the install's
gateway, as in `<canister id>.icp0.io`: the identity token is asked for
that canister. Another address of the install with the credential cut off
is refused.

An address is checked as text before anything is sent. It must be `https`
(plain `http` is taken for `localhost`, names under `.localhost`,
`127.0.0.1` and `[::1]` only), with no query, fragment, user name or
password, and its path must be exactly one of the three above. Other
addresses of an install are refused with the reason: the older
`/webhooks/...` form, a GitHub webhook's address (`.../github`), a sender's
address with a word after its credential or after its id, a host with a
`raw` label. The host is a name: no IP address is taken other than the two
above, and a name whose last label is a number, which reads as an IP
address, is refused too.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `webhook` | | A channel webhook's secret address, as the channel's Integrations tab showed it once. Pass it from a secret. |
| `sender` | | A sender's address. With its credential it is a secret. The keyless address, with no credential, is not: the run's GitHub identity token proves the sender, and the job needs `permissions: id-token: write`. |
| `channel` | | With `sender`: the conversation to post in, by `CH-` id or by name, on one line of at most 200 characters (one outside the basic plane counts as two), with no tab or other control character and no half of a surrogate pair. Refused with `webhook`, whose address fixes the channel. |
| `message` | | The text to post, in Slack's mrkdwn. |
| `payload` | | A Slack-format JSON object to post, instead of `message`. See [payloads](#payloads). |
| `thread` | | The id of a message (`MSG-` and digits, at most 40 characters): post as a reply in its thread. An empty value is no `thread`. See [threads](#threads). |
| `escape-env` | | Names of environment variables, separated by blanks, commas or line breaks, that `message` or a text field of `payload` may reference as `${env:NAME}`, at most 50 of them. See [text an outsider chose](#text-an-outsider-chose). |
| `allow-mentions` | `none` | Which mention tokens are left as written: `none`, `users` (`<@...>`), or `all` (`<!channel>`, `<!here>` and `<!everyone>` too). |
| `fail-on-error` | `true` | `false`: a failed post is a warning, not a failed step, and so is a refused input. |
| `retries` | `3` | Repeats of a failed attempt, 0 to 5. Waiting out a rate limit (a 429 that answers a post), and the one repeat of a keyless `no_service`, do not count. |
| `timeout` | `60` | The longest the step may take, in seconds (15 to 180), every attempt and every wait included. |

Exactly one of `webhook` and `sender` is set, and exactly one of `message`
and `payload`. An input that is refused makes no request: the step ends
with the result `invalid_input`, and the log says which rule it broke
without repeating the value. With `fail-on-error: false` that is a warning
too: a mistyped input, broken JSON or a secret that the run may not read
then leaves a green job and nothing posted.

A channel's name is read in any letter case, with or without a `#` in
front. In YAML, quote a value that begins with `#`: unquoted, it is a
comment and the input is empty.

## Outputs

| Output | Meaning |
|---|---|
| `ok` | `true` when the message was posted, else `false`: not posted, or not known to be posted. The log says which. |
| `status` | The HTTP status of the last answer to a post, or empty when there was none. A later attempt that got no answer leaves it as it was. |
| `attempts` | How many times the action tried to post. Keyless, an attempt begins when the run's identity token is asked for. `0` when nothing was asked of anyone. |
| `result` | A closed code for what happened (below). |
| `message-id` | The id of the posted message (`MSG-...`). Empty when the install does not report one. |

When the action stops on an error of its own, or is stopped because it did
not end in time, it says so in one line and prints nothing after it. If it
had not written its outputs yet, `ok` is `false` and the other four are
empty.

The codes of `result`:

| Code | What happened | Repeated? |
|---|---|---|
| `ok` | The message was posted. | |
| `invalid_payload`, `no_text` | The door could not read the payload, or it holds nothing to show. | no |
| `content_blocked` | A data-loss rule of the install blocked the text. | no |
| `button_text_too_long`, `action_id_too_long`, `button_value_too_long`, `confirm_too_long`, `too_many_buttons`, `duplicate_action_id` | The buttons of a sender's payload break the rule the code names. | no |
| `invalid_view`, `view_title_missing`, `view_text_too_long`, `view_inputs_not_allowed`, `input_label_missing`, `input_text_too_long`, `invalid_length`, `invalid_options`, `duplicate_block_id` | The form that a button of a sender's payload carries breaks the rule the code names. | no |
| `forbidden` | The install is wired wrongly: its backend does not take its gateway canister for its own. Its operator is the one to ask. | no |
| `not_trusted` | Keyless: no trust rule of the sender matches this run. | no |
| `no_service` | No webhook or sender answers at this address: it was deleted, its address was replaced, or the secret is wrong. Keyless: the sender did not accept the identity token. | keyless: once |
| `channel_not_found` | The channel's name or id is wrong, or its managers have not accepted the sender. | no |
| `thread_not_found` | `thread` is not a message of that conversation. | no |
| `channel_is_archived` | The channel is archived. | no |
| `rate_limited`, `platform_429` | Over the rate: the wait did not fit in the time left, or ten waits were not enough. | waited out, up to ten times |
| `try_again_later` | The install was away (an update, most likely) and did not come back within the repeats and the time the step has. | yes |
| `platform_<status>` | The platform in front of the door answered with an error of its own, such as `platform_503`. | yes |
| `refused` | The request was refused before it reached a webhook or a sender, by the install's gateway canister or by the platform in front of it. | no |
| `unexpected` | The answer is not one the door gives: the address may lead somewhere else. | no |
| `redirect` | The address answered with a redirect. A redirect is never followed. | no |
| `tls_error` | The server's certificate was not accepted. | no |
| `network_error`, `timeout` | The request could not be delivered, the connection was lost, or no answer came in time. | yes; not when a proxy variable names a proxy that cannot be gone through |
| `no_token` | Keyless: the run has no identity token to ask for (the job lacks `id-token: write`, or the run is of a pull request from a fork), or the runner's ID-token service gave none. | when the token service did not answer or answered an error; not when its certificate was not accepted |
| `bad_token` | Keyless: the identity token failed a check before it was sent. The log names the check. | no |
| `invalid_input` | An input was refused. Nothing was sent. | no |

An install can be newer than the action. When the door refuses a post with
a word that this version of the action does not know, the code is
`refused` (the status is 400 or 404) or `unexpected` (another status of
the 400s, but 405 and 429). Where that answer is the door's JSON, the last
line of the log says that the reason is not known to this version, and a
newer version of the action may name it. Where it is plain text, as from a
gateway that does not answer in JSON, the log says what the table above
says of that code.

## Text an outsider chose

A pull request's title, a branch name, a commit message and an issue's title
are written by whoever opened them. Never put such text straight into
`message` or `payload` with `${{ }}`: hand it to the step as an environment
variable, list the variable in `escape-env`, and write `${env:NAME}` where
its value belongs.

```yaml
      - uses: dfinity/open-messaging-github-action@<full commit SHA> # v1.0.0
        env:
          TITLE: ${{ github.event.pull_request.title }}
        with:
          webhook: ${{ secrets.OPEN_MESSAGING_WEBHOOK }}
          message: 'Review requested: <${{ github.event.pull_request.html_url }}|#${{ github.event.pull_request.number }}> ${env:TITLE}'
          escape-env: TITLE
```

Each value is made safe in this order:

1. Line breaks, tabs and the other line-ending characters each become one
   blank. A carriage return with the line feed behind it is one line break.
2. Control characters, format characters (the bidirectional and zero-width
   ones among them), private-use characters and surrogates are removed. This
   parts an emoji that is joined from several into its pieces.
3. A value of more than 1,000 characters is cut to 1,000: 999 of its own
   and an ellipsis character that marks the cut.
4. `&`, `<` and `>` are written as `&amp;`, `&lt;` and `&gt;`, so the value
   cannot open a link or a mention.
5. A backtick becomes `'`, so the value cannot close a code span.

A value that is empty, where the placeholder stands directly beside a
backtick of the template, is written as one blank: a code span around a
placeholder stays a code span.

The rules of a placeholder:

- Only names listed in `escape-env` are expanded. A placeholder with another
  name, or with what is no name between its braces, is refused. `INPUT_*`,
  `ACTIONS_*` and `GITHUB_TOKEN`, in any letter case, cannot be listed. A
  listed variable that is not set expands to nothing (beside a backtick: to
  the one blank above). A `${env:` that no `}` follows stays text.
- Expansion is one pass. What a value holds is never read again, so a title
  that reads `${env:SOMETHING}` stays that text.
- A placeholder is refused between a `<` and the next `>`, where its value
  would become part of a link or a mention. It is refused too when the
  word it stands in holds an address (`http://` or `https://`), a `<` or a
  `>`, an arrow such as `->` and a comparison such as `>=` included: leave
  a blank between them, or write the character as `&lt;` or `&gt;`. Code
  makes no exception: a placeholder in a code span that stands between a
  `<` and a `>` is refused as well. Write `<url|#123> ${env:TITLE}`, not
  `<url|${env:TITLE}>`.
- In a `payload`, a placeholder may stand in these fields only:
  - the top-level `text`;
  - an attachment's `pretext`, `title`, `text`, `author_name`, `footer` and
    `fallback`, and its fields' `title` and `value`;
  - a section's `text` and `fields`, a header's `text`, and a context
    block's `mrkdwn` and `plain_text` elements;
  - an image block's `title` and `alt_text`;
  - the label of a button in an actions block. A value is shortened there so
    that the label keeps to 75 characters. A label that is longer without
    its values goes out as it is written: a sender's door refuses it by name
    (`button_text_too_long`).

  Anywhere else in what is sent it is refused: in `username`, `icon_emoji`
  and `icon_url`, in a field that holds an address (`title_link`,
  `author_link`, `image_url`, `thumb_url`, `url`), in `type` and `color`,
  in a `rich_text` block, and in a key. A top-level key that is dropped is
  not read: a placeholder in it goes with it.

### What stays live in a value

Escaping keeps a value from becoming a link, a mention or code. It does not
make the value plain text everywhere. On a current install a value can
still do this:

- A bare `http://` or `https://` address is drawn as a link to exactly that
  address and shown as typed, `https://github.com@evil.example/x` included.
- Slack's marks (`*bold*`, `_italic_`, `~struck~`) and an emoji name
  (`:name:`) are drawn.
- A value that starts a line makes that line a quote when it begins with
  `>`.
- A word that a member has set as a notification keyword notifies that
  member.
- Text that a data-loss rule of the install blocks (a card number, the shape
  of a secret, a listed word) gets the whole post refused with
  `content_blocked`. An outsider's title can keep a notification out of the
  channel that way.
- Words that read as an address or a domain, in an attachment's `title`
  beside a `title_link`, an `author_name` beside an `author_link`, or a
  button's label beside its `url`: the app shows the link's real address in
  their place. A button with no `url` is no link: where a sender's message
  shows one as a button to press, such words stay on it as typed.
- The words `@channel`, `@here` and `@everyone` in a value notify nobody,
  but some lists that show a post's text draw them as a chip when the post
  itself notified its channel.

To show a value with no marks, links or emoji drawn, write the placeholder
in a code span: `` `${env:TITLE}` ``. That holds in a field read as mrkdwn.
More precisely:

- An attachment's `title` and `author_name`, an image block's `title` and a
  button's label are drawn as plain words in the conversation: marks, bare
  addresses and emoji names are not live there, with or without a code span.
  The same holds where the app repeats a button's label to confirm a press.
- A header, and a `plain_text` object that is a section's `text` or a
  context element, have no code spans: a bare address and an emoji name stay
  live there, whatever stands around the placeholder.
- Lists that show a post's text outside the conversation (Activity, Saved
  and others) read every line of it as mrkdwn, whichever field it came from.
- An install that still draws webhook text with the app's own markup reads
  that markup in a value too. Ask the install's operator whether it draws
  Slack's formatting only.

## Mentions

Mention tokens are escaped, with a warning, unless `allow-mentions` admits
them: `<@...>`, `<!channel>`, `<!here>`, `<!everyone>`, and Slack's group
tokens `<!group>` and `<!subteam^...>`. This holds for every string of the
body, at any depth, its keys included, and for a token that stands in a
code span or a code fence. A value cannot make a token. A `channel` that
holds one is refused: escaped, it would name another conversation. A token
that is parted over the runs of a `rich_text` block is refused too,
wherever the block stands (among the `blocks` of an attachment as well):
the runs are also read together, those that stand side by side and all of
them as one text.

- `none` (the default) escapes them all. The channel shows the token's
  characters, such as `<!channel>`, and nobody is notified.
- `users` leaves `<@...>` as written, except a token whose `@` is followed
  by `!` (`<@!channel>`), with or without blanks between the two: that one
  counts as a whole-channel token and is escaped.
- `all` leaves every token as written.

The bare words `@channel`, `@here` and `@everyone` notify nobody at this
door and are left alone.

Open Messaging has its own switch for whole-channel mentions, per webhook
and per channel that accepted a sender. A person mention has no such switch.

## Payloads

`payload` takes Slack's incoming-webhook JSON.

```yaml
      - uses: dfinity/open-messaging-github-action@<full commit SHA> # v1.0.0
        env:
          BRANCH: ${{ github.ref_name }}
        with:
          webhook: ${{ secrets.OPEN_MESSAGING_WEBHOOK }}
          escape-env: BRANCH
          payload: |
            {
              "attachments": [{
                "color": "#d73a49",
                "title": "Tests failed on ${env:BRANCH}",
                "title_link": "${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}",
                "text": ${{ toJSON(github.workflow) }}
              }]
            }
```

- The payload is parsed, reduced to the six keys that carry content (`text`,
  `attachments`, `blocks`, `username`, `icon_url`, `icon_emoji`) and written
  out again. Your bytes never travel. Other top-level keys are dropped with
  a warning. One of the six that is `null` is read as absent; one of another
  wrong type is refused (`text`, `username`, `icon_url` and `icon_emoji` are
  strings, `attachments` and `blocks` lists).
- The `payload` input holds at most 1,048,576 characters (one outside the
  basic plane counts as two), and what is sent of it is nested at most 32
  deep. The runner hands each input to the action in an environment
  variable, and the system bounds that sooner: on Linux one variable holds
  at most 128 KiB, its name included, and on macOS all of a step's
  variables together a little under 1 MiB; Microsoft gives 32,767
  characters as the most a variable of Windows holds. A `message` or a
  `payload` over that bound can fail the step before the action runs, and
  then `fail-on-error` does not apply.
- Where a post goes comes from the inputs alone: `channel` and `thread_ts`
  in a payload are not sent.
- A payload that carries `reference` is refused. A sender's door reads that
  key as the sender's own name for the item a post is about, and posts an
  item once. The action does not send the key, and the payload sent
  without it would post the item again.
- A trusted value of the run can be written as
  `"text": ${{ toJSON(github.workflow) }}`, with no quotes around it:
  `toJSON()` writes them. That guards the JSON only. A bare `${{ }}` inside
  a JSON string is not escaped at all: a `"` in the value breaks the payload
  or adds keys. For text an outsider chose, use `${env:NAME}`.
- The body is UTF-8 JSON of at most 16,384 bytes, in which every `&` is
  written as its JSON escape (`\u0026`). A `message` over the size is
  shortened, with a visible note. The cut falls outside a link, a mention
  and an entity, and a code span or a fenced block of code the cut falls in
  is closed again. In a `payload` over the size the inserted values are cut
  further; if it is over the size without them, it is refused.
- A body that holds a secret of the step is refused: an address that
  carries a credential, that credential by itself, or the runner's request
  token. It is looked at before anything is shortened, and as a reader shows
  it: a secret that would leave written with entities is refused too. The
  address of a keyless sender is no secret, and a message may name it.

## Threads

`thread` takes the id of a message and posts a reply in its thread. The id
of a post is the output `message-id`; a later job reads it as a job output:

```yaml
jobs:
  started:
    runs-on: ubuntu-latest
    permissions: {}
    outputs:
      message-id: ${{ steps.post.outputs.message-id }}
    steps:
      - id: post
        uses: dfinity/open-messaging-github-action@<full commit SHA> # v1.0.0
        with:
          webhook: ${{ secrets.OPEN_MESSAGING_WEBHOOK }}
          message: 'Deploy started.'

  deploy:
    needs: started
    runs-on: ubuntu-latest
    steps:
      - run: ./deploy.sh

  finished:
    needs: [started, deploy]
    runs-on: ubuntu-latest
    permissions: {}
    steps:
      - uses: dfinity/open-messaging-github-action@<full commit SHA> # v1.0.0
        with:
          webhook: ${{ secrets.OPEN_MESSAGING_WEBHOOK }}
          thread: ${{ needs.started.outputs.message-id }}
          message: 'Deploy finished.'
```

The deploy runs in a job that holds no secret of the chat
([the job](#the-job)). With the default `fail-on-error: true` a first post
that fails ends its job, and the deploy that needs it does not start: set
`fail-on-error: false` on the first post if a chat that is down must not
hold up the deploy.

The id is Open Messaging's own (`MSG-` and digits), not Slack's timestamp.
An install that does not report message ids yet leaves `message-id` empty,
and so does a first post that failed. An empty `thread` is no `thread`: the
reply then goes into the channel as a message of its own, with no warning,
since the action cannot tell an empty input from one that was not written.
Where a `thread` is given and the install does not read threads yet, the
reply goes into the channel too: there the action warns when the answer
shows that, or when it cannot tell.

## Repeats and time

- `timeout` bounds the whole step, from its first line: every attempt and
  every wait. The default is 60 seconds, the most 180. One post takes 15
  seconds at most (keyless, the request for the identity token before it 10
  at most), and no attempt starts with less than a second left.
- Every post carries an `Idempotency-Key`, made once per run of the step and
  sent unchanged with every repeat. The door answers a repeat of a post that
  landed without posting again.
- An answer that says "not now" is waited out when the wait fits in the
  time left, and the post is made again. A rate limit (a 429 that answers a
  post, the door's or the platform's) does not count against `retries`; at
  most ten are waited out. An install that is away counts against `retries`
  like any other repeat: by default it is asked again up to three times, as
  far as the time allows, and with `retries: 0` not at all.
- A failure whose outcome is unknown (a timeout, a lost connection, an error
  of the platform) is repeated within `retries`, after about 2, 4 and 8
  seconds.
- A final answer ends the step at once.
- When a request left the runner and nothing tells what became of it (a
  timeout, a lost connection, an error of the platform in front of the
  door), the step's closing line reads `not known to be posted`, not
  `not posted`. Look in the channel before the job is run again.
- A post is lost when the answer is final, or when the repeats or the time
  run out first. With `fail-on-error: false` that is a warning in a green
  job.
- A post that landed appears a second time when its job is run again,
  whatever the first run reported: a re-run is a new run of the step, with a
  new key.

## The job

Give the post a job of its own, on a GitHub-hosted runner, with no checkout
and `permissions: {}` (keyless: `id-token: write` alone).

In a job that also builds or tests, code that ran earlier can read the
secret, or rewrite the action's files on disk after they were downloaded: a
SHA pin does not protect files on disk. With `id-token: write` such code
could also ask for identity tokens of its own.

The step needs no `GITHUB_TOKEN`. It makes one HTTPS request to one host per
attempt (keyless: also one request to the runner's ID-token service), starts
no process and sends no telemetry. Certificates are checked, also under
`NODE_TLS_REJECT_UNAUTHORIZED=0`. Node prints its own warning about that
variable into the log all the same; the action does not follow the
variable.

The runner's proxy variables are honoured: `https_proxy` and `no_proxy`, in
lower or upper case. A value with no scheme is read as `http://` and that
value. A proxy that is set is gone through or the step fails: it is never
gone past, also when the variable names a proxy that is neither http nor
https. The local hosts are never reached through a proxy, and plain `http:`
is taken for them alone, so `http_proxy` is not used.

If the runner's outputs file cannot be written, the step says so in a
warning and ends as the post decided.

It runs on a runner that runs `node24` actions: every GitHub-hosted runner,
and a self-hosted runner of version 2.327.0 or later.

## Keyless set-up

1. In Open Messaging, an administrator creates a sender (Settings,
   Enterprise-wide, Governance, Senders). Nobody needs to keep its
   credential. The managers of each channel that is to receive posts then
   accept the sender.
2. The administrator adds a trust rule on the sender's GitHub Actions line.
   A trust rule identifies the repository by two numeric ids, the owner's
   and the repository's. Read them with
   `gh api repos/<owner>/<repo> --jq '{owner: .owner.id, repository: .id}'`
   and type them in.
3. A rule can also name a workflow file (the full path, for example
   `.github/workflows/notify.yml`), an event and an environment. Whatever it
   names must match the run exactly.
4. The job gets `permissions: id-token: write` and passes the sender's
   keyless address, as the sender's GitHub Actions line shows it:
   `https://<gateway canister id>.<domain>/api/senders/SN-<id>`.

What to know before you write a rule:

- **No limit names a branch.** For an event that always runs the default
  branch's file (`schedule`, `workflow_run`, `pull_request_target`), a rule
  that names the file and the event is enough. A run started by hand, by a
  push or by a pull request runs the file of its own branch: there, only an
  environment kept to chosen branches, named in the job and in the rule,
  binds the rule to reviewed code.
- **Create the environment before a rule names it.** A workflow that names
  an environment that does not exist creates it, with no protection.
- **The workflow file of a rule is the calling file.** When the post is made
  in a reusable workflow, the token names the workflow that called it.
- **Every job of a matching run that holds `id-token: write` can post, and
  change and delete the sender's messages.** That holds in every
  conversation that still accepts the sender, for the messages posted with
  its credential too. A rule cannot tell one job of a run from another, and
  cannot keep a run to posting. Grant `id-token: write` to the notify job
  alone, never to the whole workflow.

Each attempt asks for a new token. A token covers a single message to a
single sender on a single install: its audience names the install's gateway
canister, the sender and the SHA-256 of the body. The action builds the
audience itself; there is no input for it. The token is checked before it
is sent (its audience, its issuer, its life of at most ten minutes, the ids
it must carry), so that a failure reads as its cause.

When the sender refuses the run (`not_trusted`, or a final `no_service`),
the log states what a trust rule would have to name, read from the run's own
token:

```
What a trust rule of the sender names, for this run:
  repository owner id: 1234567
  repository id: 7654321
  workflow file: .github/workflows/notify.yml
  event: schedule
  environment: (none: the job names no environment)
```

A value of more than 200 characters is printed cut, and its line says so: a
rule names the whole of it.

Open Messaging accepts tokens of the issuer
`https://token.actions.githubusercontent.com` only. An enterprise that
issues its tokens under its own issuer address is told so by the action
(`bad_token`).

## For a security review

What each party can do, by the way in:

| Who | A secret address (a webhook, or a sender with its credential) | A keyless sender |
|---|---|---|
| The HTTP gateway in front of the install, and its logs (TLS ends there) | sees the whole address and body; can post with it until it is replaced, and with a sender's credential also find, change and delete that sender's messages and receive its events; can drop a post and answer `ok` | sees a token good for one message it cannot alter, once, for minutes; can drop or delay a post and answer `ok`, and by removing the key make a repeat post twice |
| The nodes that run the install | see the address | see the token before it is spent: they can do what the HTTP gateway can, no more |
| A copy of the install's stored state | holds the SHA-256 of the secret: nothing that posts | the same, with the trust rules and the ids of used tokens: nothing that posts |
| GitHub, as runner and issuer | holds the secret and runs the step | signs the tokens: whoever holds its signing keys posts as any trusted repository, and so changes and deletes the messages of every sender that trusts one |
| A workflow in the repository | any branch can use a repository secret, and so can a workflow that the organisation requires of the repository; an environment secret is open to the branches its environment admits | any job that holds `id-token: write` in a run that a trust rule matches, in every conversation that accepted the sender, where such a job also changes and deletes the sender's messages, those posted with its credential too |
| An administrator of the repository, an owner of the organisation | can run any workflow with the secret | can change an environment's branch rule, the default branch or its protection, or require a workflow of any path; the audit log shows it |
| Anyone with a GitHub account | can cause the posts that the default branch's workflows make for a fork's pull request; cannot read the secret | the same; cannot name a channel or write a text, beyond what those workflows put into a message |

Also worth knowing:

- **What a relay cannot do, keyless.** It cannot change or delete the
  message, or use the token for another message. What it can do is in the
  table.
- **What a keyless post tells the install.** The identity token carries the
  run's claims as GitHub writes them: the names and ids of the repository
  and its owner, the account that started the run, the branch and the
  commit, the workflow's name and file, the run's id and the repository's
  visibility. The HTTP gateway and the nodes see them with the token. A
  post to a secret address carries none of them.
- **Rotation.** For a webhook: add a second one, switch the secret to it,
  then delete the first. "Replace address" ends the old address at once. A
  sender has one credential: replacing it ends the old one at once, and a
  workflow that holds it ends with `no_service` until its secret holds the
  new address. A sender that is used keylessly still has a credential,
  which nobody kept; replacing it makes a new one if that is ever in doubt.
- **Stopping it.** Deleting a webhook, or removing a sender's trust rules,
  stops its posts at once; removing the rules also stops a run's changes
  and deletes.
- **The log.** It names the webhook or sender by its id (`WH-0007`,
  `SN-0001`) and a result code. It never shows an address, a host, a token,
  the message or the server's text.
- **Reporting a vulnerability:** see [SECURITY.md](SECURITY.md).

The design, the threat model and the table of answers are in
[docs/design.md](docs/design.md).

## Pinning and checking a release

Pin the action by the full SHA of a released commit, with the version as a
comment, and let Dependabot propose updates. This repository uses SHA-256,
so a full SHA here has 64 hexadecimal characters, not 40. The action warns
when it is referenced by a branch or a moving tag. There is no floating
`v1` tag.

A repository that keeps a workflow lockfile (`.github/workflows/actions.lock`)
can reference the release tag instead: the lockfile records the commit, and
this repository and its owner by their ids.

A release is a signed tag on a commit of `main`, published as an immutable
release after a second maintainer approved it. GitHub does not hold all of
that by itself: a tag exists, and Dependabot proposes it, from the moment a
maintainer pushes it. What GitHub does hold is that a commit reaches `main`
only through a pull request that a code owner approved who did not open it.
That code owner may have pushed to the pull request last, and an approval
stays through later pushes: a commit on `main` need not have been read by a
second person. So take a new SHA only after these checks (GitHub CLI 2.81.0
or later); the fourth shows that the commit is on `main`:

```sh
# The release is immutable and attested.
gh release verify v1.0.0 -R dfinity/open-messaging-github-action

# "tag <sha>": an annotated tag object. This is not the SHA to pin.
gh api repos/dfinity/open-messaging-github-action/git/ref/tags/v1.0.0 --jq '.object | .type + " " + .sha'

# The commit to pin, and whether the tag's signature is verified.
gh api repos/dfinity/open-messaging-github-action/git/tags/<tag sha> --jq '{commit: .object.sha, signed: .verification.verified}'

# "ahead" or "identical": the commit is on main, not a fork's.
gh api repos/dfinity/open-messaging-github-action/compare/<commit sha>...main --jq .status

# true: the commit is signed.
gh api repos/dfinity/open-messaging-github-action/commits/<commit sha> --jq .commit.verification.verified
```

## Coming from Slack's action

What `slackapi/slack-github-action` takes, and what stands in its place
here:

| Slack's action | Here |
|---|---|
| `channel-id` (version 1), or `channel` in the payload of a `method` call | the input `channel`, with `sender`. A webhook's address fixes its channel. |
| `slack-message` (version 1) | `message` |
| `payload` as JSON | `payload`. Six of its top-level keys are sent, and `channel` and `thread_ts` in it are not ([payloads](#payloads)). |
| `payload` as YAML, `payload-file-path`, `payload-templated`, `payload-delimiter` | not there |
| `update-ts` (version 1), a `method` other than posting a message | not there: the action posts one message |
| a bot token (`SLACK_BOT_TOKEN`, or `token`) | `sender` |
| an incoming webhook's address (`SLACK_WEBHOOK_URL`, or `webhook`) | `webhook` |
| the kind of webhook (`SLACK_WEBHOOK_TYPE`, or `webhook-type`) | not there: leave it out. The address says which way in it is. |
| the outputs `ts` and `thread_ts` | `message-id`, which the input `thread` takes |
| the outputs `ok`, `time` and `channel_id` | `ok`; the other two are not there |
| the output `response` | not there: the server's text is never an output. `result` is a closed code. |
| `errors` (off by default) | `fail-on-error` (on by default) |
| `retries`, `proxy`, `api` | `retries` and `timeout`; the runner's proxy variables; no input for another address |

What does not carry over as it is:

- A line that an earlier step composed and hands over whole. Written into
  `message` with `${{ }}`, text an outsider chose inside it is not escaped;
  handed over as `${env:NAME}`, its links are escaped with everything else.
  Write the template in `message`, and hand over each part an outsider
  chose as a variable of its own.
- A person's mention. `<@...>` holds that person's integration id, which
  Open Messaging shows them. A Slack member id names nobody here.
- A custom emoji of a Slack workspace. Its name is drawn only when Open
  Messaging knows an emoji of that name.

An attachment's `color` is read as in Slack: `good`, `warning`, `danger` or
`#rrggbb`.

## What Open Messaging is

Open Messaging is the team-chat application of the Open SaaS suite, a set of
business applications that run as canisters on the Internet Computer. Its
incoming door takes Slack-format payloads, so a message written for a Slack
incoming webhook reads the same here.

What an install must serve for each way in: the Slack-format webhook door
(`/api/hooks/...`) for `webhook`; senders (`/api/senders/...`) for `sender`;
and the keyless route for a sender without its credential. The install's
operator knows which build it runs.

## Out of scope

- Slack's Web API methods, file uploads and YAML payloads.
- A payload read from a file.
- A map of channels to addresses held in one secret: GitHub masks the whole
  value, not each address in it.
- Finding, changing and deleting a sender's messages, and receiving its
  events. The action notifies; it is not a bot. Where an install shows a
  sender's button with no `url` as a button to press, the press goes to the
  sender: the action neither receives nor answers it.

## Development

```sh
npm ci            # typescript and @types/node, for the type check only
npm run typecheck
npm test          # node --test, no dependency needed
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and
[docs/releasing.md](docs/releasing.md).

## Licence

[Apache-2.0](LICENSE).
