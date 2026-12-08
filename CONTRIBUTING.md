# Contributing

## Outside contributions

This repository does not accept code contributions from outside the DFINITY
organisation yet. A pull request from a fork is closed automatically by the
organisation's workflow.

What is welcome:

- **A bug report or a request**, as an issue. Leave out anything secret: no
  webhook address, no sender address with its credential, no token, and no
  log line you would not post in public.
- **A vulnerability report**, by e-mail as [SECURITY.md](SECURITY.md)
  says, or with the repository's "Report a vulnerability" button, never as
  an issue.

## Working on the action

The action is plain ESM JavaScript on `node:` built-ins. It has no runtime
dependency and no build step: the files under `src/` are what a runner
executes. Keep it that way. Use Node 24, which is what a runner executes
the action with; CI runs the tests on 24.4.0 and on the current 24.

```sh
npm ci            # typescript and @types/node, for the type check only
npm run typecheck # tsc --noEmit --checkJs over src/
npm test          # node --test "test/*.test.mjs"; needs no install
```

Rules of the code, each held by a test or by CI:

- `src/` imports `node:` modules and its own files only, and `package.json`
  has no `dependencies`.
- The inputs and outputs of `action.yml` are the ones `src/` reads and
  writes.
- Nothing in `src/` names the repository's owner.
- No message of an error, a warning or the log repeats an input, an address,
  a token or the server's text. A new failure gets a code from the closed
  list in `src/answers.mjs` and a fixed sentence.
- Source files are ASCII. A character outside it is written as an escape.
- Every workflow has `permissions: {}` at the top and grants per job, pins
  every action by its full commit SHA, and sets
  `persist-credentials: false` on a checkout.

A change of behaviour changes [README.md](README.md),
[docs/design.md](docs/design.md) and [CHANGELOG.md](CHANGELOG.md) in the
same pull request.

## Pull requests

- Every commit is signed. Pull requests are merged by squash.
- A pull request needs the approval of a code owner who did not open it. An
  approval stays through later pushes.
- The checks `ci` and `selftest` must pass.

Releasing is described in [docs/releasing.md](docs/releasing.md).
