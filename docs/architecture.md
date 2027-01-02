# Architecture

For agents and people who change the code.

## The chain

```text
registry -> updates -> server (download) -> contents (Trivy, Syft read the image)
                                               |
                                  Trivy, Grype, OSV-Scanner (compare with databases)
                                               |
                        join (one number, one severity) -> rules -> report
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
| `providers` | choose the adapter, and check its settings | the adapters |
| `providers/contract` | what every adapter gives: the Docker API and `deploy` | nothing |
| `providers/docker`, `providers/portainer` | one adapter for each provider | `docker/client`, `docker/replace` |
| `settings` | read and check settings | files, `values`, `cron`, `renamed`, `providers` |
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
| `docker/client` | one call to an API | socket, HTTP |
| `docker/server` | containers, images, verification | `docker/client` |
| `docker/replace` | replace one container, for every provider | `docker/client`, `docker/server` |
| `scan/contents` | read an image once | `runner`, `docker/server`, `scan/pieces` |
| `scan/pieces` | make a full copy when Docker gives only a part | `registry` |
| `scan/remote` | an image in the registry that answers like one on a server | `registry` |
| `scan/trivy`, `scan/grype`, `scan/osv` | call one scanner, turn its output into findings | `runner` |
| `scan/releases` | images that mix two Debian releases | files |
| `scan/programs` | versions of the scanners, age of their databases | `runner` |
| `scan/join` | one list out of all answers, always the same | nothing |
| `scan/rules` | false alarms and accepted risks | files |
| `scan/scanner` | join all answers into one report | the files above |
| `compare` | differences and decision | nothing |
| `updates`, `audit` | the two jobs | everything through `App` |
| `schedule` | times, sign of life | files |
| `report` | summary of the log | `events` |
| `app`, `main` | build the parts, command line | everything |

Only `runner` starts programs. Only `main` reads the environment. Tests replace
the parts of `App` with parts in memory (`tests/support.py`).

## Add a provider

The rest of the program knows the contract in `providers/contract.py` only. It
never asks which provider it is.

1. Write `providers/<name>.py` with a class that keeps the contract `Provider`:
   `api` gives the Docker API, `deploy` starts the new images.
2. Write `problems(connection)` in the same file. It names everything that is
   missing, and everything that belongs to another provider.
3. Name both in `ADAPTERS` of `providers/__init__.py`. No other file changes.
4. Use `Replacer` for a container that stands alone.
5. Add a connection to `ProvidersTest.WAYS` and a case to
   `scripts/test-docker.py`.

## Add a scanner

1. Write `scan/<tool>.py` with `scan(folder, limit_s)` and `parse(data)`.
2. If it has a database, add `refresh(limit_s)`.
3. Return each vulnerability as a `Finding`. Fill `aliases` with its other
   numbers. Raise `ToolError` when there is no answer, never return an empty one.
4. Register it in `scan/scanner.py` (`TOOLS`, `DATABASES`), in `settings.SCANNERS`,
   in `scan/join.py` (`ORDER`) and in `scan/programs.py`. Add it to
   `scripts/test-accuracy.py`.
5. Add the program with its checksum to the `Dockerfile` and to
   `scripts/update-versions.py` (`SCANNERS`).
6. Add a test with a short piece of real output.
7. Add it to `README.md`, `docs/legal.md` and `docs/configuration.md`.
