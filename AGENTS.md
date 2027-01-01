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
- **Never start a new version to look at it.** Read its content and its
  configuration only.
- **Log everything, except secrets.** Each decision is one event with its input.
  Never log a value of a variable, a token, a secret or `NOTIFICATION_URL`.
- **An event name is a contract.** Add names. Do not rename or remove them.
- **A false alarm is a bug.** Check a finding before you report it. A rule needs
  a reason that is true for everybody. All other rules belong to the operator.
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
python3 scripts/update-scanners.py   # newest scanners into the Dockerfile
docker build -t super-gate:dev . # the image
python3 scripts/test-docker.py super-gate:dev   # a real, throwaway Docker, before a release
```

Run the first three before each commit.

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
| `src/super_gate/builds.py` | images that the operator builds |
| `src/super_gate/manual.py` | apps that a person updates by hand |
| `src/super_gate/news.py`, `notify.py` | one message for a run, and how it is sent |
| `src/super_gate/compare.py` | the decision. Change it only with a decision record |
| `src/super_gate/docker/` | Docker API, Portainer, replacement of a container |
| `src/super_gate/scan/` | one file for each scanner, rules, report |
| `src/super_gate/events.py` | the log |
| `docs/logs.md` | contract of the log. Tests compare it with the code |
| `docs/configuration.md` | all settings. Tests compare it with the code |
| `__dev__/` | private: plans, issues, notes. Never committed |
