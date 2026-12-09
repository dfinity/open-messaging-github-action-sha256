# Releasing, and the repository's settings

A release is made by two maintainers, with no stored credential. The first
part of this note is the procedure, and what GitHub holds of it. The second
is every setting the repository relies on, as a checklist: each is set in
the repository itself, also where the organisation sets the same, so that
the list still holds if the repository moves.

## Cutting a release

1. **Prepare it in a pull request.** Set `version` in `package.json`, and in
   `CHANGELOG.md` turn `## [Unreleased]` into `## [X.Y.Z] - YYYY-MM-DD` with
   a new empty `## [Unreleased]` above it. For the first release, take out
   the README's paragraph that says no release exists. Merge by squash.
2. **Wait for `main` to be green** on the merge commit: the runs of `ci.yml`
   and `selftest.yml` that the merge started. Then start the canary by hand
   from `main` and wait until both of its jobs have succeeded. Its last
   daily run is of an earlier commit, and a skipped job shows nothing.
3. **One maintainer tags the commit,** with a signed, annotated tag, and
   pushes it:

   ```sh
   git fetch origin main
   git tag -s vX.Y.Z -m vX.Y.Z <the merge commit's full SHA>
   git push origin vX.Y.Z
   ```

4. **`release.yml` checks the tag,** in its job `check`: that it is an
   annotated tag whose signature GitHub verifies; that its commit is on
   `main`, is signed, and has green runs of `ci.yml` and `selftest.yml` from
   its push to `main`; and that `package.json` and `CHANGELOG.md` state the
   version. A tag that fails a check is not published.
5. **A second maintainer approves** the job `release`, which waits in the
   `release` environment once `check` has passed. Whoever pushed the tag
   cannot approve it. Before approving, the second maintainer looks at the
   run: its commit is the merge commit of step 1, its job `check` is green,
   and the tag was made by the maintainer who pushed it
   (`git show --no-patch vX.Y.Z` shows the tagger). The job then reads the
   changelog's section of the tagged commit and publishes the release with
   it as its notes. The release is immutable from that moment.
6. **Check it from a clean machine,** with the commands in the README under
   "Pinning and checking a release".

There is no floating `v1` tag. Consumers pin a commit's full SHA and let
Dependabot propose the next one. A tag that was pushed cannot be moved or
deleted (the rulesets below); a release that went wrong is followed by a
new patch release, never replaced.

`release.yml` installs nothing and runs nothing of the repository: it reads
two files of the tagged commit through the API. Only the job that waits for
the approval has `contents: write`, for the one call that publishes. That
job reads the changelog itself and takes no notes from the job before it: a
job's output is not handed over when the runner takes it for a secret.

### What GitHub holds of this

Held by a setting below, with no bypass:

- A commit reaches `main` only through a pull request that a code owner
  approved who did not open it. The approval stays through later pushes.
- Only a maintainer can create a `v*` tag, and nobody can move or delete
  one.
- The job that publishes waits for a second maintainer.

Not held by any setting:

- That a second person read a change before it reached `main`. A change
  pushed after an approval can be merged without another review, and the
  code owner who approved may be the one who pushed to the pull request
  last: one maintainer can push to a pull request that someone else opened,
  Dependabot's included, approve it and merge it.
- That a `v*` tag is signed, on `main` and green. `release.yml` checks all
  three, but the tag is public from the moment it is pushed, and it stays
  when a check fails: a `uses:` line resolves it, and Dependabot proposes
  it, before anything was checked or approved.
- That a release is published by `release.yml`. Whoever can push to the
  repository can publish a release for a tag that exists, and GitHub
  attests it like any other.
- That the workflow file a tag starts is the one of `main`: a tag starts
  the `release.yml` of its own commit.
- Whose signature a tag carries. GitHub verifies a signature made with the
  key of any account, so `release.yml` cannot tell a maintainer's from
  another's. That a maintainer pushed the tag is held by the tag ruleset.

So one maintainer alone can put a tag, and a release, on a commit, and can
bring onto `main` a change that nobody else read. A commit that reaches
`main` has a pull request, its required checks and a code owner's approval;
a commit elsewhere need not have them. That is why the README tells a
consumer to check that a tagged commit is on `main` before taking its SHA,
and why a tag that failed a check, or that nobody approved, is never used:
the next patch release takes its place, and `CHANGELOG.md` says under it
that the earlier tag is no release.

## The settings

### General

- [ ] Public. Wiki off. Projects off.
- [ ] Pull requests: squash merging only; head branches deleted after a
      merge.
- [ ] Immutable releases on.
- [ ] No secret at repository level. The one secret of the repository is
      the canary's, in its environment. No variable at repository level but
      the canary's switch, `CANARY_ENABLED`, which is set last, once the
      rest of the canary is in place (see "The canary").

### Code owners

- [ ] `.github/CODEOWNERS` names one team that is visible, has write access
      and has two members or more. Whoever opened a pull request cannot
      approve it.

### Actions

- [ ] The workflow token is read-only by default.
- [ ] Actions may not create or approve pull requests.
- [ ] Actions must be pinned to a full-length commit SHA.
- [ ] Allowed actions: GitHub's own, the organisation's own (the setting
      admits them with no pattern), and the ones listed here.
      `ossf/scorecard-action`, `zizmorcore/zizmor-action`, and whatever the
      organisation's required workflow uses (when this was written:
      `tj-actions/changed-files` and `superbrothers/close-pull-request`
      beside GitHub's own).
- [ ] Each of the last two settings stays on only if the organisation's
      required workflow still passes with it, for a person's pull request,
      for Dependabot's, and for one from a fork (which that workflow must
      close). A setting that fails is left off, and the reason is recorded
      under "What the bring-up showed" below.
- [ ] Approval for running fork pull request workflows: "Require approval
      for all external contributors". A fork's pull request runs its own
      copy of each workflow that `pull_request` starts, the copy of the
      merge commit, whatever the organisation's workflow then does with it.
- [ ] No self-hosted runner group of the organisation admits this
      repository. Every workflow here names a GitHub-hosted runner, and a
      fork's copy of a workflow may name any runner.

When this was written, the organisation's required workflow reached two
actions by tag: `actions/setup-python@v4`, inside a composite action of its
own, for every pull request, and `actions/checkout@v4`, in the reusable
workflow it calls for a bot's pull request. If the pinning setting refuses
them, the lasting fix is a pull request to `dfinity/public-workflows`, and
the setting stays off until it lands.

Every workflow of this repository has `permissions: {}` at the top and
grants per job, pins every action by SHA, sets `persist-credentials: false`
on a checkout, and none uses `pull_request_target`. `actionlint`, `zizmor`
and `test/invariants.test.mjs` hold that in CI. Three pins are not
Dependabot's to raise, so they are raised by hand:

- `actionlint` itself is fetched by version and checked against a SHA-256
  written in `ci.yml`.
- The two container images of `selftest.yml` are pinned by tag and digest;
  Dependabot does not read `container:`. The digest to write is the one the
  registry gives for the tag's index
  (`docker buildx imagetools inspect <image>:<tag>`).

One pin reaches less far than the others. `ossf/scorecard-action`, which
`scorecard.yml` runs, is a container action, and its pinned commit names
its image by tag. Its job holds `id-token: write`, which publishing the
results needs; no trust rule names its workflow file.

### Security

- [ ] Secret scanning with push protection.
- [ ] Private vulnerability reporting.
- [ ] Dependabot alerts and security updates.
- [ ] Code scanning: CodeQL default setup, for `javascript-typescript` and
      `actions`. No `codeql.yml` is needed.

The organisation's security configuration is not enforced. A setting
changed here that the configuration sets shows the repository as "Removed"
from it, and the repository then counts no more toward that configuration's
coverage. Push protection, which it leaves unset, was turned on here with
the repository still attached.

### Rulesets

- [ ] **`main`**, with no bypass actor:
  - no deletion and no force-push;
  - a pull request with one approval and a code owner's review, where an
    approval stays through later pushes and the last push needs no approval
    of its own, so a change pushed after an approval can be merged without
    another review; squash as the only merge method; one more approval for
    a pull request that Copilot opened and no person is credited with, as
    GitHub sets it by default;
  - signed commits and linear history;
  - the required checks `ci` and `selftest`, each with GitHub Actions as
    its expected source: without one, a commit status of that name, which
    anyone with write access can set, stands in for the job wherever the
    job did not report (where both report, both must pass). The source can
    be chosen once both workflows have run. It keeps out a person's own
    token and other apps. It does not keep out a workflow that someone with
    write access pushes on a branch, whose token is the same app's: a
    reviewer reads a pull request's changes under `.github/workflows`
    before trusting its checks. A change there pushed after an approval can
    be merged on the checks it changed, without another review.
- [ ] **Tags `v*`**, with no bypass actor: no update and no deletion.
- [ ] **Tags `v*`**, a second ruleset: creation restricted, with the
      maintainers' team as the only bypass actor (a secret team cannot be
      one). A bypass belongs to a whole ruleset, so this is one of its
      own.
- [ ] **Branches `v[0-9]*`**, with no bypass actor: creation restricted. A
      consumer's `@v1` would resolve to such a branch.

Every commit on a pull request's branch must be signed, or the squash is
refused.

### Environments

Reviewers are people, not teams, and "Allow administrators to bypass
configured protection rules" is off in `release` and `canary`.

Each environment is made, with its rules, before a workflow that names it
first runs: a job that names an environment that does not exist makes it,
with no rule at all. So `release` exists before the first `v*` tag is
pushed, and `canary` before its workflow is started.

- [ ] **`release`:** two or more named reviewers; "Prevent self-review" on;
      deployment tags limited to `v*`.
- [ ] **`canary`:** deployment branches limited to `main`. It holds the
      secret `CANARY_WEBHOOK` and the variables `CANARY_SENDER` and
      `CANARY_CHANNEL`.
- [ ] No other environment but `copilot`, which GitHub makes itself, with
      no rule, at a Copilot review of a pull request when it is missing. It
      is left as GitHub makes it: nothing is ever stored in it, and no
      trust rule names it.

## The canary

Once it is switched on (below), `canary.yml` posts once a day and on
demand, from `main`, in the `canary` environment: one keyless post and one
to a webhook address, each into a test channel of a real install. It runs
with `uses: ./`, so it tests `main` and not the last release.

To switch it on:

1. In the install, create a test channel and a webhook for it. An
   administrator of the install creates a sender, and the channel's
   managers accept it in the channel's settings.
2. The administrator gives the sender one trust rule: this repository's
   owner id and its own id
   (`gh api repos/dfinity/open-messaging-github-action --jq '{owner: .owner.id, repository: .id}'`),
   the workflow file `.github/workflows/canary.yml`, the environment
   `canary`, and no event, so that the rule holds for the daily run and for
   one started by hand.
3. In the `canary` environment, store the webhook's address as the secret
   `CANARY_WEBHOOK`, and the sender's address without its credential and the
   channel as the variables `CANARY_SENDER` and `CANARY_CHANNEL`.
4. Set the repository variable `CANARY_ENABLED` to `true`. It is a variable
   of the repository and not of `canary`: a job's `if:` is decided before
   the job enters its environment, and does not see that environment's
   variables. To switch the canary off, delete the variable: both jobs are
   then skipped.

The canary never presents a wrong secret to a real install.

The first release was to be cut only after the canary's keyless post had
passed with a token that GitHub issued. It passed on 9 December 2026: see
"What the bring-up showed".

## What the bring-up showed

The repository was created on 8 December 2026.

- [x] Which route the first commit took: route 1, GitHub's creation form,
      with the hash algorithm SHA-256, which a repository cannot change
      later: a commit's id has 64 hexadecimal characters. The first commit
      holds `LICENSE` alone, byte for byte this repository's, signed by
      GitHub and verified.
- [x] The organisation's rulesets on the repository: at first only its
      automatic Copilot code review; later the same day, before the first
      pull request, also its ruleset with a pull-request rule and the
      required workflow.
- [x] A direct push to `main` is refused: a signed commit pushed straight
      to `main` was refused by both rulesets, the organisation's for its
      pull-request rule and its required workflow, and this repository's
      for its pull-request rule and its required checks.
- [x] Two test pull requests, a person's and Dependabot's, got the
      organisation's required workflow through with the Actions settings
      above, and no setting had to stay off. The person's was the first
      pull request: the required workflow passed, SHA pinning required and
      the list of allowed actions in force. Dependabot's was the second:
      the required workflow's checks for a bot passed, with the same
      settings in force. A third, from a fork, was not opened: a maintainer
      decided to skip it. So it was not seen whether a fork's pull request,
      opened by an account outside the organisation, waits for approval
      before any workflow of this repository runs. Nor was it seen whether
      the required workflow, which must close such a pull request, passes
      for it with the same settings in force.
- [x] With SHA-256, on the first pull request: `actions/checkout`, the
      tests on three systems, the six legs of `selftest` and its job
      `keyless` passed, and GitHub verified a commit signed with an SSH
      key.
- [x] With SHA-256, after the first merge: a workflow on a branch of this
      repository ran the action pinned to the full 64-character SHA of a
      commit of `main` while SHA pinning was required, and the action's own
      pinning check took that SHA for a pin; Dependabot's version updates
      ran and opened a pull request; CodeQL's default setup ran both of its
      analyses.
- [ ] With SHA-256, still to see: at the first release `gh release verify`
      and the checks under "Pinning and checking a release" in the README
      work, and Dependabot proposes the release to a consumer that pins the
      action. If one of these fails, the repository is made again with
      SHA-1, which costs little until a consumer pins it.
- [x] `selftest` green for a person's pull request and for a push to `main`,
      its job `keyless` included, and its job `logs` read the logs of the
      six legs of `post` and of `keyless`.
- [ ] Whether a job of a run that Dependabot started is given an identity
      token. `selftest.yml` leaves such a run out of its job `keyless` until
      this is known; a person's push to Dependabot's pull request starts a
      run of that person's, which runs `keyless`.
- [ ] What the rulesets on `main` ask of a pull request through
      `require_extra_approval_for_unattributed_changes`, and whether an
      approval by Copilot counts toward the required one.
- [x] The probe (`probe.yml`, which called `probe-claims.yml`), run from
      `main`: a token's issuer is
      `https://token.actions.githubusercontent.com`; `workflow_ref` names
      the calling file and `job_workflow_ref` the called one; a job whose
      environment makes no deployment has the environment in its token;
      each token lived 300 seconds and had 2,254 characters; and the
      repository's list of deployments showed a record only for the job
      that makes a deployment.
- [x] The probe, run from another branch and from a tag named `main`, with
      and without a deployment: each job was refused before its first step.
      It ended `failure`, with no runner, no step and no log, and GitHub's
      annotation named the branch or the tag. The refused job that makes a
      deployment still left a record, with the status `failure`.
- [x] The probe removed: its branch and the tag named `main` were deleted
      after their runs, its two files were removed by the pull request that
      recorded it, and the `probe` environment was deleted once that pull
      request was merged. GitHub keeps the records of its deployments.
- [x] An environment named `copilot`, with no rule and with administrators
      allowed to bypass, was made by GitHub itself, with no actor in the
      organisation's audit log, two seconds after Copilot's first review of
      a pull request here began. It held no secret, no variable and no
      deployment, and it was deleted on 8 December. GitHub made it again,
      the same way, at the first review after the deletion, one second
      after that review began. So it is left as GitHub makes it, as the
      checklist under "Environments" says.
- [x] The canary: its daily run of 9 December 2026 (id 48245300689), before
      it was switched on, had both of its jobs skipped. Its first run after
      it was switched on (id 48313836159), the same day, started by hand
      from `main`, posted both ways at the first attempt, each post in
      under five seconds, and each answer carried the id of its message.
      These were the action's first posts to a real install. For the
      keyless one, the identity token that GitHub issued passed the
      action's own checks and the install's, and the run matched the
      sender's one trust rule.
- [ ] Whether `uses: $/` (GitHub's reference to the running repository at
      the running commit) takes an action that is the repository's root. If
      it does, the canary and the self-test use it in place of `uses: ./`
      and drop their checkouts, and `actionlint` is raised to a version that
      knows the form. Until then both use `./`, with zizmor's
      `self-repository` finding ignored on those lines.

## Moving the repository

Nothing in `src/` names the repository's owner. What does: each consumer's
`uses:` line and, where it keeps one, its workflow lockfile (by id); the
README's examples; this note; `CODEOWNERS`, `SECURITY.md` and
`CONTRIBUTING.md`; each release's attestation; the canary's trust rule; and
the settings above. The action is not listed on the Marketplace before it
is at its final home.

The planned way to move is a new repository at the new home with the same
history and the same signed tags, while this one stays, archived and never
deleted, so that old pins keep resolving. A transfer or a rename is not
used, unless a throwaway action has first shown that SHA pins, a lockfile
and `gh release verify` survive one. Before this repository is archived it
gets a last release whose only change is a warning line that names the new
home, and its README and description say the same. Its open issues are
closed with a link: issues do not move between organisations.

At the new home the settings above are made again from this checklist, then
`CODEOWNERS`, `SECURITY.md` and `CONTRIBUTING.md`, then the tags and
releases, then the canary's environment, secret and trust rule: both ids
change with the repository. `release.yml` cannot make the releases of the
old tags there: it asks for the runs that a push to `main` started for the
tagged commit, and the new repository has none for an older commit. So the
old tags are pushed in one push of more than three, for which GitHub starts
no workflow, and one maintainer publishes each old release by hand
(`gh release create <tag> --verify-tag`) after a second has checked the tag
there as the README says. The tags' signatures are judged again there, with
the keys the signers hold then.

A release's attestation names the repository, so the releases at the new
home are new, and the README's checks are run again there.
