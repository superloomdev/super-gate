# Settings

This page is for whoever runs Super Gate. It lists every setting. All of them
are optional, and all are environment variables of the container.

## The most useful ones

| Setting | Default | What it does |
|---|---|---|
| `MODE` | `update` | `update` installs what passes. `notify` only tells you |
| `CHECK_TIMES` | `00:00,06:00,12:00,18:00` | when it looks for new versions. `never` switches it off |
| `AUDIT_TIMES` | `03:00` | when it scans everything that runs. `never` switches it off |
| `MIN_AGE_H` | `0` | how many hours a new version must be known before it may come in |
| `NOTIFY_URL` | empty | where messages go, see [Messages](#messages) |
| `TZ` | UTC | your time zone, for example `Asia/Kolkata` |

## What is checked

Super Gate looks at every running container whose image came from a registry,
whatever the tag is called. A tag such as `postgres:18` moves too.

| Setting | Default | What it does |
|---|---|---|
| `EXCLUDE_IMAGES` | empty | images to leave alone, such as `team/app,ghcr.io/other/*` |
| `EXCLUDE_STACKS` | empty | names of Compose projects to leave alone |
| `NOTIFY_IMAGES` | empty | images that you want to update by hand. You get a message |
| `GROUPS` | empty | images that only work together: `team/app+team/worker,other/a+other/b` |

A label on a container does the same for this one container:

| Label | What it does |
|---|---|
| `super-gate.enable=false` | leaves it alone |
| `super-gate.mode=notify` | sends a message in place of an update |

The labels `com.centurylinklabs.watchtower.enable=false` and
`com.centurylinklabs.watchtower.monitor-only=true` work too. Super Gate never
updates itself, an image named by its digest, or an image that was built on the
server. For the last kind see [Your own images](builds.md).

## Scans and updates

| Setting | Default | What it does |
|---|---|---|
| `SCANNERS` | `trivy,grype,osv` | which scanners are asked. `trivy` is always needed |
| `SCAN_TIMEOUT_S` | `300` | seconds for each step of a scan. Reading a new image may take three times as long |
| `SCAN_WORKERS` | `4` | how many images the audit scans side by side |
| `HEALTH_WAIT_S` | `900` | how long an app has to become healthy after an update |
| `STABLE_S` | `30` | how long it must stay well before the update counts as done |
| `KEEP_OLD_DAYS` | `3` | how long the old version stays on the disk, so that you can go back |
| `CHECK_ON_START` | `no` | `yes` looks for new versions at every start |

## Servers and files

| Setting | Default | What it does |
|---|---|---|
| `DOCKER_HOST` | `unix:///var/run/docker.sock` | the Docker server, when there is one |
| `SERVER_NAME` | `local` | its name in the log |
| `SERVERS_FILE` | `/config/servers.json` | the list of servers, see [Several servers](servers.md) |
| `RULES_FILE` | `/config/rules.json` | your own rules, see [False alarms](rules.md) |
| `BUILDS_DIR` | `/builds` | the folder with `builds.json`, see [Your own images](builds.md) |
| `DATA_DIR` | `/data` | everything that Super Gate writes |
| `LOG_FORMAT` | `text` | the output of the container: `text` or `json`. The log file is always JSON |
| `LOG_KEEP_DAYS` | `180` | how long log files stay |

## Messages

Super Gate sends each message as JSON with `tag`, `title` and `body` to
`NOTIFY_URL`. An [Apprise API](https://github.com/caronc/apprise-api) server
understands this and hands it on to more than a hundred services.

| Tag | When |
|---|---|
| `updates` | an update was installed, or waits for you |
| `info` | a version was blocked, or could not be checked three times in a row |
| `critical` | an update failed, or a running image has a new flaw |

Each blocked version and each flaw is told once. Put a secret address into a
file and name it with `NOTIFY_URL_FILE`.
