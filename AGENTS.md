# AGENTS.md · super-gate

Project guide for agents. Simplified Technical English (ASD-STE100 style).
Detail lives in `docs/`.

## Session start

When the owner says "start", reply with at most 6 short lines:

```text
**AGENTS.md active.**
**Chain, not scanner** · **No added risk** · **Log everything** · **No secret in a log** · **No runtime dependency** · **Every problem gets an issue file**
Current plan: <current row in the private `__dev__/TRACKER.md`> · Next: <next open unit>.
```

Then talk to the owner in short, plain sentences.

## What this is

Super Gate checks a new version of a container image before it installs it. It
calls Trivy, Grype and OSV-Scanner, joins their answers, compares the new
version with the running one, installs it, and verifies it. It writes JSON Lines
for AI agents. MIT license.

**Read path:** `AGENTS.md` -> `MEMORY.md` -> `SPEC.md` ->
`docs/architecture.md` -> `docs/conventions.md` -> `docs/decisions/` ->
`docs/lessons.md`. Plans are private: `__dev__/TRACKER.md` -> `__dev__/plans/`.

## Hard rules

- **Chain, not scanner.** Do not write vulnerability detection here. A tool does
  it. This program gives input, reads output, compares and decides.
- **Never install before the comparison.** No path in the code goes from the
  download to the installation without `reasons_against`.
- **Never build an image.** Report it. The operator decides.
- **Never ask which provider it is** outside of `providers/`. Extend the contract.
- **Never start a new version to look at it.** Read its content and its
  configuration only.
- **Log everything, except secrets.** Each decision is one event with its input.
  Never log a value of a variable, a token, a secret or `NOTIFICATION_URL`.
- **An event name is a contract.** Add names. Do not rename or remove them.
- **A false alarm is a bug.** Check a finding before you report it. A rule needs
  a source that anybody can check. All other rules belong to the operator.
- **No runtime dependency.** Python standard library only.
- **No open port and no database.**
- **Original work.** Do not copy code from other projects.
- **Professional text.** Public documents are for every user, from one server to
  a company. They tell what the product does, not how or why we came to build it.
- **General purpose only.** Host names, addresses, tokens and use cases of the
  owner go into `__dev__/`. They are never committed.
- **Every found problem gets an issue file** in `__dev__/issues/`, also when it
  is not fixed in the same session. A lesson that others can use goes into
  `docs/lessons.md`.
- **Push only when the owner asks.** Never force a push.
- **Commits.** Author and committer is `sj00` with a blank email. No AI trailer.
  The part "How it is developed" in `README.md` tells how much AI works here.
  Keep it true.

## Commands

```bash
bash scripts/lint.sh             # ruff, mypy --strict, code shape
bash scripts/test.sh             # all tests, no Docker needed
bash scripts/audit.sh            # em dashes, private data, secrets
uv run python scripts/update-versions.py   # the newest version of everything, see below
docker build --pull -t super-gate:dev . # the image, with the newest base
python3 scripts/test-docker.py super-gate:dev   # a real, throwaway Docker, before a release
python3 scripts/test-docker.py super-gate:dev --older-store   # the other image store
python3 scripts/test-accuracy.py super-gate:dev postgres:18 redis:7-alpine   # before a release
```

Run the first three before each commit.

## Always the newest versions

Nobody installs a security tool that is old itself. So every build begins with this:

1. Run `uv run python scripts/update-versions.py`. It looks at everything that this
   project is built with, writes the newest versions and checksums, and prints one line
   for each: the scanners, Python and Alpine, the actions and the machine of GitHub, the
   images of the tests, and the tools that check the code.
2. Read the release notes of everything that got a new main version.
3. Run all checks, and the real tests with the new image.

- **Before a release, `scripts/before-release.sh` must pass.** It stops when something is
  old. The workflow `release.yml` looks once more and publishes nothing old.
- **Never skip it, and never write a version by hand.** When you add something with a
  version, add it to the script too. `tests/test_versions.py` finds forgotten images.
- **A release must be a week old**, because a poisoned one is often found in its first
  days. The script shows a younger one. Take it earlier only when the owner says so, for
  example for a repair that cannot wait.
- **When a version has another checksum or commit than before, stop.** Tell the owner. It
  can be an attack.
- The oldest Python that is promised (`requires-python`) changes only with a decision of
  the owner. The checks run with the oldest and the newest.

## Release

1. Do the part above. Raise the version in `pyproject.toml` and
   `src/super_gate/__init__.py`, run `uv lock`, and write `CHANGELOG.md`.
2. Commit, then run `bash scripts/before-release.sh`. It says what to do next.
3. Run the real tests that it names, on a server that may be used for it.
4. The owner pushes `main`. Wait until all workflows are green.
5. Set the tag. The owner pushes it. A tag that is public is never moved: after a mistake,
   raise the version.
6. Look at the result on GitHub, and scan the published image with itself.

## Where things live

| Path | Contents |
|---|---|
| `src/super_gate/main.py` | command line, the loop of the service |
| `src/super_gate/app.py` | builds all parts from the settings |
| `src/super_gate/updates.py` | the gate, from the question to the verification |
| `src/super_gate/policy.py` | which rule counts for an app. The order is in `SPEC.md` U17 |
| `src/super_gate/renamed.py` | old names of settings |
| `src/super_gate/inventory.py` | the list of all apps |
| `src/super_gate/audit.py` | the daily scan of everything that runs |
| `src/super_gate/manual.py` | apps that a person updates by hand |
| `src/super_gate/news.py`, `notify.py` | one message for a run, and how it is sent |
| `src/super_gate/compare.py` | the decision. Change it only with a decision record |
| `src/super_gate/providers/` | one contract, one adapter for each provider |
| `src/super_gate/docker/` | Docker API and the replacement of a container, for every provider |
| `src/super_gate/scan/` | one file for each scanner, rules, report |
| `src/super_gate/events.py` | the log |
| `scripts/update-versions.py` | the newest version of everything that builds this project |
| `scripts/before-release.sh` | everything that must be true before a tag |
| `scripts/bench.py` | the throwaway Docker of `test-docker.py` |
| `docs/logs.md` | contract of the log. Tests compare it with the code |
| `docs/configuration.md` | all settings. Tests compare it with the code |
| `__dev__/` | private: plans, issues, notes. Never committed |
