# Architecture

For agents and people who change the code.

## The chain

```text
registry -> updates -> server (download) -> contents (Trivy, Grype read the image)
                                               |
                                  Trivy, Grype, OSV-Scanner (compare with databases)
                                               |
                                  rules (false alarms) -> report
                                               |
                 running version, same way -> compare -> block | tell | install -> verify
                                               |
                                  events (log files), notify (messages)
```

## Modules

| Module | Job | May call |
|---|---|---|
| `names` | parts of an image name | nothing |
| `values`, `cron` | words of a person: times, sizes, schedules | nothing |
| `renamed` | old names of settings | nothing |
| `settings` | read and check settings | files, `values`, `cron`, `renamed` |
| `policy` | which rule counts for an app | `settings`, `values` |
| `moves` | new versions, and which of them belong together | `settings` |
| `reading` | read and scan one image, and log it | `App` |
| `inventory` | every app with rule, state and vulnerabilities | `App`, `events` |
| `events` | write and read the log | files |
| `state` | memory, lock for one job at a time | files |
| `runner` | start a program | the scanners |
| `registry` | digest of a tag | HTTPS |
| `notify` | send a message | HTTP |
| `news` | collect the results of a run for one message | `notify` |
| `manual` | apps that a person updates by hand | `App` |
| `space` | free disk space, and deleting old versions | `App` |
| `builds_list` | read `builds.json` | files |
| `docker/client` | one call to Docker or Portainer | socket, HTTP |
| `docker/server` | containers, images, verification | `docker/client` |
| `docker/deploy` | deploy a stack or replace a container | `docker/client`, `docker/server` |
| `scan/contents` | read an image once | `runner`, `docker/server`, `scan/pieces` |
| `scan/pieces` | make a full copy when Docker gives only a part | `registry` |
| `scan/remote` | an image in the registry that answers like one on a server | `registry` |
| `scan/trivy`, `scan/grype`, `scan/osv` | call one scanner, turn its output into findings | `runner` |
| `scan/rules` | leave out false alarms | files |
| `scan/scanner` | join all answers into one report | the files above |
| `compare` | differences and decision | nothing |
| `updates`, `audit`, `builds` | the three jobs | everything through `App` |
| `schedule` | times, sign of life | files |
| `report` | summary of the log | `events` |
| `app`, `main` | build the parts, command line | everything |

Only `runner` starts programs. Only `main` reads the environment. Tests replace
the parts of `App` with parts in memory (`tests/support.py`).

## Add a scanner

1. Write `scan/<tool>.py` with `scan(folder, limit_s)` and `parse(data)`.
2. If it has a database, add `refresh(limit_s)`.
3. Return each vulnerability as a `Finding`. Fill `aliases` with its other
   numbers.
4. Register it in `scan/scanner.py` (`TOOLS`, `DATABASES`) and in
   `settings.SCANNERS`.
5. Add the program with its checksum to the `Dockerfile` and to
   `scripts/update-scanners.py`.
6. Add a test with a short piece of real output.
7. Add it to `README.md`, `docs/legal.md` and `docs/configuration.md`.
