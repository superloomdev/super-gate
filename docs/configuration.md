# Settings

This page is for whoever runs Super Gate. It lists every setting. All of them
are optional, and all are environment variables of the container.

## The most useful ones

| Setting | Default | What it does |
|---|---|---|
| `MODE` | `update` | `update` installs what passes. `notify` only tells you |
| `CHECK_TIMES` | `00:00,06:00,12:00,18:00` | when it looks for new versions. `never` switches it off |
| `AUDIT_TIMES` | `03:00` | when it scans everything that runs. `never` switches it off |
| `MIN_AGE_MINUTES` | `1440` | how many minutes a new version waits before it may come in. `1440` is 24 hours, `0` means no wait |
| `NOTIFY_URL` | empty | where messages go, see [Messages](#messages) |
| `TZ` | UTC | your time zone, for example `Asia/Kolkata` |

## What is checked

Super Gate looks at every running container whose image came from a registry,
whatever the tag is called. A tag such as `postgres:18` moves too.

| Setting | Default | What it does |
|---|---|---|
| `EXCLUDE_IMAGES` | empty | images to leave alone, such as `team/app,ghcr.io/other/*` |
| `EXCLUDE_STACKS` | empty | names of Compose projects to leave alone |
| `NOTIFY_IMAGES` | empty | images that you update by hand. They are scanned, and you get a message. This wins over a label that switches updates off |
| `GROUPS` | empty | images that only work together: `team/app+team/worker,other/a+other/b` |

A label on a container does the same for this one container:

| Label | What it does |
|---|---|
| `super-gate.enable=false` | leaves it alone |
| `super-gate.mode=notify` | sends a message in place of an update |

The labels `com.centurylinklabs.watchtower.enable=false` and
`com.centurylinklabs.watchtower.monitor-only=true` work too.

## Apps that you update by hand

Some apps must not be updated by a program: Portainer when Super Gate works
through it, a VPN container that lends its network to others, or Super Gate
itself.

- They are scanned in every audit like all others.
- When the registry has a new version, Super Gate scans it and tells you once.
- `super-gate report` lists all of them, with the reason, whether a new version
  waits, and their vulnerabilities.

An image that was built on the server has no registry, so nobody can say whether
a new version exists. It is scanned and listed. [Your own images](builds.md)
shows how to update such images automatically.

## Scans and updates

| Setting | Default | What it does |
|---|---|---|
| `SCANNERS` | `trivy,grype,osv` | which scanners are asked. `trivy` is always needed |
| `SCAN_TIMEOUT_S` | `300` | seconds for each step of a scan. Reading a new image may take three times as long |
| `SCAN_WORKERS` | `4` | how many images the audit scans side by side |
| `HEALTH_WAIT_S` | `900` | how long an app has to become healthy after an update |
| `STABLE_S` | `30` | how long it must stay well before the update counts as done |
| `KEEP_OLD_DAYS` | `3` | how long the old version stays on the disk, so that you can go back |
| `MIN_FREE_GB` | `5` | how much disk space must stay free after a download. With less, updates of that server wait and you get a message. `0` switches this off |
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

| Setting | Default | What it does |
|---|---|---|
| `NOTIFY_FORMAT` | `apprise` | the service behind `NOTIFY_URL`: `apprise`, `ntfy`, `discord` or `slack` |
| `NOTIFY_TOKEN` | empty | a token, when the service wants one |

| Service | Address for `NOTIFY_URL` |
|---|---|
| [Apprise API](https://github.com/caronc/apprise-api) | `http://apprise:8000/notify/<key>`. It hands messages on to more than a hundred services |
| [ntfy](https://ntfy.sh) | `https://ntfy.sh/<topic>` |
| Discord | the webhook address of a channel |
| Slack | the address of an incoming webhook |

`NOTIFY_URL_FILE` and `NOTIFY_TOKEN_FILE` read the value from a file. Use them
when the address is a secret.

Try it:

```bash
docker exec super-gate super-gate notify
```

You see the message in your app.

For each check you get at most one message of each kind, whatever the number of
apps and servers. A failed update is told at once.

| Tag for Apprise | When |
|---|---|
| `updates` | apps were updated, or a new version waits for your hands |
| `info` | a version was blocked, or could not be checked three times in a row |
| `critical` | an update failed, a disk is nearly full, or a running image has a new vulnerability |

Each blocked version, each version that waits for you and each vulnerability is
told once.
