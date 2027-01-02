# Your own images

This page is for whoever runs images from an own Dockerfile. No registry has a
new version of them, so Super Gate can build them again.

It builds when a base image is newer, and at most every three days when the
running image has a vulnerability. The new image goes through the same gate as
every other update.

## Set it up

1. Put each Dockerfile with its files into a folder. Name the base image with an
   argument:

   ```dockerfile
   ARG BASE=python:3.14-slim
   FROM ${BASE}
   ```

2. Write `builds.json` beside the folders:

   ```json
   {
     "home/tool": {
       "host": "local",
       "folder": "tool",
       "args": {"BASE": "python:3.14-slim"}
     }
   }
   ```

3. Mount the folder to `/builds`, read-only.
4. Use the tag `latest` in your stack, and `pull_policy: never`.

`host` is the name of the server. `args` names each argument of the Dockerfile
with its tag. Super Gate fills in the exact digest.

Give every image after `FROM` an argument, also those that only build something.
Super Gate then fetches all of them before the build. Docker before version 28
cannot do it during the build, and says `no active sessions`.

## Steps before and after

A list `before` or `after` runs commands around the update:

```json
"before": [{"container": "db", "cmd": ["sh", "-c", "pg_dump app > /backup/app.sql"]}],
"after": [{"container": "tool", "cmd": ["tool", "plugins", "update"], "offline": true}]
```

| Field | What it does |
|---|---|
| `container` | where the command runs |
| `cmd` | the command as a list |
| `restart` | `true` starts the container again after the command |
| `offline` | `true` stops the app, runs the command in a second container with the same data, and starts the app again |

When a step before the update fails, the update does not happen.

## Build now

```bash
docker exec super-gate super-gate build home/tool
```

This also approves a new start program, because you changed the Dockerfile
yourself.

With `MODE=notify`, nothing is built.
