# Settings

This page is for whoever runs Super Gate. It lists every setting and every
label. All of them are optional.

- A setting is an environment variable of the Super Gate container.
- A label stands on the container of an app and counts for this app.
- A length of time has its unit: `30s`, `15m`, `24h`, `7d`. So has a size: `5GB`.
- A schedule is a line of cron in your time zone. `off` stops the job.
- A switch is `true` or `false`.

## The most useful ones

| Setting | Default | What it does |
|---|---|---|
| `MODE` | `update` | `update` installs what passes. `notify` only tells you, and changes nothing on the server |
| `CHECK_SCHEDULE` | `0 */6 * * *` | when it looks for new versions |
| `AUDIT_SCHEDULE` | `0 3 * * *` | when it scans everything that runs |
| `REPORT_SCHEDULE` | `off` | when it sends a short report about all apps |
| `MIN_AGE` | `24h` | how long a new version waits before it may come in. `0` means no wait |
| `NOTIFICATION_URL` | empty | where messages go, see [Messages](#messages) |
| `TZ` | UTC | your time zone, for example `Asia/Kolkata` |

Several lines of cron have a semicolon between them: `0 6 * * *; 30 18 * * *`.
`@hourly`, `@daily`, `@weekly` and `@monthly` work too.

## The provider

`PROVIDER` says how Super Gate reaches your server and starts a new version.
Choose the way in which you start your apps.

| Setting | Default | What it does |
|---|---|---|
| `PROVIDER` | `docker` | `docker`: for `docker run` and Docker Compose. `portainer`: for stacks in Portainer |
| `PROVIDER_ADDRESS` | `unix:///var/run/docker.sock` | the address of Docker. For Portainer, its web address |
| `PROVIDER_KEY` | empty | the access token of Portainer. `PROVIDER_KEY_FILE` reads it from a file, which is the better way |
| `PROVIDER_ENDPOINT_ID` | empty | the number of the environment in Portainer. It stands in the address of its page, after `#!/` |
| `PROVIDER_TLS_VERIFY` | `true` | `false` accepts a certificate that nobody signed. Only inside your own network |
| `SERVER_NAME` | `local` | the name of the server in the log, in messages and in reports |
| `SERVERS_FILE` | `/config/servers.json` | a list of several servers, see [Several servers](servers.md) |

| | `docker` | `portainer` |
|---|---|---|
| Needs | the Docker socket, or the address of a Docker proxy | address, key and environment |
| How a new version starts | the container is replaced by one with the same options | Portainer deploys the stack again with its own file and variables |
| Your files | stay as they are. `docker compose up` has nothing to do after an update | the file and the variables of the stack stay as they are |
| A container without a stack | the same | is replaced like with `docker` |

With a setting that is missing, or that belongs to the other provider, Super Gate
does not start, and says what to change.

## Which apps

Super Gate looks at every running container whose image came from a registry,
whatever the tag is called. A tag such as `postgres:18` moves too.

| Setting | Default | What it does |
|---|---|---|
| `EXCLUDE_IMAGES` | empty | images to leave alone, such as `team/app,ghcr.io/other/*` |
| `EXCLUDE_STACKS` | empty | names of Compose projects to leave alone |
| `NOTIFY_IMAGES` | empty | images that you update by hand. They are scanned, and you get a message |
| `UPDATE_IMAGES` | empty | images to update, whatever their label says |
| `UPDATE_GROUPS` | empty | images that only work together: `team/app+team/worker,other/a+other/b` |
| `LABEL_ENABLE` | `false` | `true` leaves every app alone that has no label `super-gate.enable=true` |

## Labels

| Label | Example | What it does |
|---|---|---|
| `super-gate.enable` | `false` | leaves the app alone. The audit still scans it |
| `super-gate.mode` | `notify` | sends a message in place of an update |
| `super-gate.min-age` | `48h` | another waiting time for this app, in place of `MIN_AGE` |
| `super-gate.group` | `shop` | apps of one stack with the same word are updated together or not at all |
| `super-gate.health-timeout` | `30m` | more time to become healthy, in place of `HEALTH_TIMEOUT` |

```yaml
services:
  shop:
    image: team/shop:latest
    labels:
      - super-gate.group=shop
      - super-gate.min-age=48h
  worker:
    image: team/worker:latest
    labels:
      - super-gate.group=shop
```

- No label switches a check off. A new start program always needs `approve`.
- The maker of an image can put labels into it. Such a label counts only when it
  makes the app stricter: `enable=false` and `mode=notify`.
- With a wrong value, the app is not updated. You only get a message, and the
  log says which label is wrong.
- The labels `com.centurylinklabs.watchtower.enable=false` and
  `com.centurylinklabs.watchtower.monitor-only=true` work too.
- Never put a password into a label. Every program with access to Docker can
  read it.

## Tags

Super Gate follows exactly the tag that you wrote. It never changes it, and it
never edits your Compose file.

| Your tag | What comes in |
|---|---|
| `postgres:18` | 18.1, 18.2 and so on. Never 19 |
| `postgres:18.1` | repairs of 18.1. Never 18.2 |
| `team/app:1.2.3` | nothing, unless its maker publishes 1.2.3 again |
| `team/app:latest` | everything, also a new major version |
| `team/app@sha256:...` | nothing, ever |

The maker of an image moves a tag such as `18` to each new 18.x. So the tag says
how far an update may go, and your file is always right.

- For apps that keep data, such as databases, use the major version: `postgres:18`.
- Not every maker has such tags. The page of the image, for example on Docker Hub,
  lists them.
- Signs from other tools, such as `^1.2`, `~1.2` or `1.x`, are not valid in the
  name of an image. Write `1` or `1.2` in their place.
- To go to the next major version, change the tag yourself, after a look at the
  release notes.

## Which rule wins

1. `MODE=notify`: nothing is installed on this server, whatever follows.
2. The lists, the stricter one first: `EXCLUDE_IMAGES` and `EXCLUDE_STACKS`, then
   `NOTIFY_IMAGES`, then `UPDATE_IMAGES`.
3. The labels of the app.
4. Without any of them, the app is updated.

`super-gate report --apps` shows the rule for each app, and why.

## Apps that you update by hand

Some apps must not be updated by a program: Portainer when Super Gate works
through it, a VPN container that lends its network to others, or Super Gate
itself.

- They are scanned in every audit like all others.
- When the registry has a new version, Super Gate scans it and tells you once.
- `super-gate report` lists all of them, with the reason, whether a new version
  waits, and their vulnerabilities.

An image that was built on the server has no registry, so nobody can say whether
a new version exists. Super Gate never asks a registry for it, because a stranger
could publish an image under the same name. It is scanned and listed. Super Gate
never builds an image. You see what is in it, and decide whether to build it
again or to use one from its maker.

## Scans and updates

| Setting | Default | What it does |
|---|---|---|
| `SCANNERS` | `trivy,grype,osv` | which scanners are asked. `trivy` is always needed |
| `SCAN_TIMEOUT` | `5m` | time for each step of a scan. Reading a new image may take three times as long |
| `SCAN_WORKERS` | `4` | how many images the audit scans side by side |
| `HEALTH_TIMEOUT` | `15m` | how long an app has to become healthy after an update |
| `STABLE_PERIOD` | `30s` | how long it must stay well before the update counts as done |
| `KEEP_PREVIOUS` | `3d` | how long the old version stays on the disk, so that you can go back |
| `MIN_FREE_SPACE` | `5GB` | how much disk space must stay free after a download. With less, updates of that server wait and you get a message. `0` switches this off |
| `RUN_ON_START` | `false` | `true` looks for new versions at every start |

## Files and log

| Setting | Default | What it does |
|---|---|---|
| `DATA_DIR` | `/data` | everything that Super Gate writes |
| `RULES_FILE` | `/config/rules.json` | your own rules, see [False alarms and accepted risks](rules.md) |
| `LOG_FORMAT` | `text` | the output of the container: `text` or `json`. The log file is always JSON |
| `LOG_RETENTION` | `180d` | how long log files stay |

## Messages

| Setting | Default | What it does |
|---|---|---|
| `NOTIFICATION_TYPE` | `apprise` | the service behind `NOTIFICATION_URL`: `apprise`, `ntfy`, `discord` or `slack` |
| `NOTIFICATION_TOKEN` | empty | a token, when the service wants one |

| Service | Address for `NOTIFICATION_URL` |
|---|---|
| [Apprise API](https://github.com/caronc/apprise-api) | `http://apprise:8000/notify/<key>`. It hands messages on to more than a hundred services |
| [ntfy](https://ntfy.sh) | `https://ntfy.sh/<topic>` |
| Discord | the webhook address of a channel |
| Slack | the address of an incoming webhook |

`NOTIFICATION_URL_FILE` and `NOTIFICATION_TOKEN_FILE` read the value from a file.
Use them when the address is a secret.

Try it:

```bash
docker exec super-gate super-gate notify
```

You see the message in your app.

For each check you get at most one message of each kind, whatever the number of
apps and servers. A failed update is told at once.

| Tag for Apprise | When |
|---|---|
| `updates` | apps were updated, a new version waits for your hands, or the report of `REPORT_SCHEDULE` |
| `info` | a version was blocked, or could not be checked three times in a row |
| `critical` | an update failed, a disk is nearly full, or a running image has a new vulnerability |

Each blocked version, each version that waits for you and each vulnerability is
told once.

## Old names

Version 0.2 gave some settings a better name. The old names work until version
1.0, and the log says which one to change. When both are set, the new one counts.

| Old | New |
|---|---|
| `DOCKER_HOST` | `PROVIDER_ADDRESS` |
| `CHECK_TIMES=06:00,18:00` | `CHECK_SCHEDULE=0 6,18 * * *` |
| `AUDIT_TIMES=never` | `AUDIT_SCHEDULE=off` |
| `CHECK_ON_START=yes` | `RUN_ON_START=true` |
| `MIN_AGE_MINUTES=1440` | `MIN_AGE=24h` |
| `GROUPS` | `UPDATE_GROUPS` |
| `SCAN_TIMEOUT_S=300` | `SCAN_TIMEOUT=5m` |
| `HEALTH_WAIT_S=900` | `HEALTH_TIMEOUT=15m` |
| `STABLE_S=30` | `STABLE_PERIOD=30s` |
| `KEEP_OLD_DAYS=3` | `KEEP_PREVIOUS=3d` |
| `MIN_FREE_GB=5` | `MIN_FREE_SPACE=5GB` |
| `LOG_KEEP_DAYS=180` | `LOG_RETENTION=180d` |
| `NOTIFY_URL` | `NOTIFICATION_URL` |
| `NOTIFY_FORMAT` | `NOTIFICATION_TYPE` |
| `NOTIFY_TOKEN` | `NOTIFICATION_TOKEN` |
