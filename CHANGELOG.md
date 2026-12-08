# Changelog

All notable changes to this action are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the versions
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Posting a `message` or a Slack-format `payload` to a channel webhook
  (`webhook`).
- Posting through a sender (`sender` and `channel`), with its credential or
  keyless, where the run's GitHub identity token proves the sender.
- Replies in a thread (`thread`), and the id of the posted message as the
  output `message-id`.
- `${env:NAME}` placeholders for text an outsider chose (`escape-env`),
  inserted escaped.
- Mention tokens escaped unless `allow-mentions` admits them.
- Repeats inside one time budget (`retries`, `timeout`), with an
  `Idempotency-Key` that keeps a repeat from posting twice.
- The outputs `ok`, `status`, `attempts` and `result`, a closed code.
- A warning when the action is referenced by a branch or a moving tag.
