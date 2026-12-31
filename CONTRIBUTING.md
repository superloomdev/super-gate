# Contributing

This page is for people who want to change this project. Thanks for your
interest.

Most of this repository is written by AI, as `README.md` says. Changes by people
and by AI are welcome in the same way, and are checked in the same way. Say in
your pull request when an AI wrote a large part.

## Before you start

- Read `AGENTS.md` for the rules and `SPEC.md` for the contract.
- Super Gate is a chain of known tools. A change that finds vulnerabilities by
  itself does not fit.
- Talk to us in an issue before a large change.
- [The code of conduct](CODE_OF_CONDUCT.md) says how we treat each other.

## Checks

You need Python 3.12 or later and [uv](https://docs.astral.sh/uv/). All three
must pass:

```bash
bash scripts/lint.sh
bash scripts/test.sh
bash scripts/audit.sh
```

You see `All checks passed!`, `OK` and `audit: clean`.

## Rules for a change

- Write the test first and see it fail.
- A document changes together with the behavior. Tests compare the tables of
  settings and events with the code.
- No secrets, host names, addresses or personal data.
- A new rule for false alarms needs a reason that is true for everybody, with a
  source.

## A false alarm, or a vulnerability that we miss

Open an issue with the image, its digest and the lines of the report file. Look
through them before you paste them.
