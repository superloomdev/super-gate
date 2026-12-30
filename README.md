<div align="center">
  <img src="docs/images/icon.png" alt="Super Gate icon: a woven gate that lets a checked box in" width="112">
  <h1>Super Gate</h1>
  <p><strong>Checks every container update before it is installed.</strong></p>
</div>

Super Gate updates your running containers, like Watchtower, but looks at each
new version first. It scans it with three known scanners, compares it with the
version that runs, and lets it in only when it is not worse. It is for people
who run containers at home or in a small team and want updates without
surprises.

> **How this project is made.** Almost all code and documents here are written
> and maintained by AI, with little human input. A highly experienced engineer
> set the framework, chose the tools and supervises the work. It was built for
> our own use case. Read [Who makes this](#who-makes-this) and use it at your
> own discretion.

## Why

In December 2026, attackers put a password stealer into a known image on Docker
Hub. The tag was `latest`, the app kept working, and no scanner knew the
program. Our updater of that time installed it. Super Gate stops this image,
because it starts another program than the version before.

## What it does

- Asks the registries for new versions, four times a day, and lets each new
  version wait for a day.
- Downloads only a new version, by its exact digest, and does not start it.
- Scans it, and compares it with the running version.
- Keeps it out when it has more known flaws, a malicious package, new secrets,
  a dead base system, or **another start program**.
- Installs it otherwise, and watches whether the app stays well.
- Scans everything that already runs, once a day.
- Tells you about apps that you must update by hand, and lists them in a report.
- Sends messages through Apprise, ntfy, Discord or Slack.
- Writes everything down in log files that a person or an AI agent can read.

It has no web page, no database and no open port.

## Start

You need Docker 25 or later. Save this as `compose.yml`:

```yaml
services:
  super-gate:
    image: ghcr.io/superloomdev/super-gate:latest
    container_name: super-gate
    restart: unless-stopped
    environment:
      - TZ=Europe/Berlin
      - MODE=notify # Tells you about updates. Change it to update when you trust it
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - super-gate:/data

volumes:
  super-gate:
```

1. Start it:

   ```bash
   docker compose up -d
   ```

2. Look for updates now. The first time takes some minutes, because the flaw
   databases have more than a gigabyte:

   ```bash
   docker exec super-gate super-gate check
   ```

   You see one line for each step, and at the end how many images were checked.

3. See what needs your attention:

   ```bash
   docker exec super-gate super-gate report
   ```

[Settings](docs/configuration.md) has all options, also messages to your phone.
[Several servers](docs/servers.md) shows how one Super Gate looks after many
servers through Portainer.

## The tools it uses

Super Gate finds no flaw by itself. It hands an image from one tool to the next
and joins the answers, because each tool knows something that the others miss.
We chose them because they are open source, widely used and kept up by
companies with a name to lose.

| Tool | Made by | What it adds |
|---|---|---|
| [Trivy](https://github.com/aquasecurity/trivy) | Aqua Security | the package list, known flaws, secrets inside the image, base systems without repairs |
| [Grype](https://github.com/anchore/grype) | Anchore | a second list of flaws, and which ones attackers use now (CISA KEV) |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Google | flaws in libraries, and packages that are known to be malicious |

OSV-Scanner sends the names and versions of packages to `api.osv.dev`. If you
do not want that, set `SCANNERS=trivy,grype`.

## What it cannot do

- It cannot find new malware that starts through the normal program and is in
  no list yet. That is why a new version waits for a day before it comes in.
- A failed update is not undone by itself, because the app may have changed its
  data already. The message has the command to go back.
- Whoever can use the Docker socket controls the server. Read
  [SECURITY.md](SECURITY.md) before you start it.

## Who makes this

Superloom projects normally begin with a framework that people write. This one
is different, and we want you to know it.

- **By people:** the idea, the framework, the choice and the order of the tools,
  the rules for what may come in, and the supervision, by one highly experienced
  engineer.
- **By AI:** almost everything else: code, tests, documents, and the daily care
  of this repository.
- **Why it fits here:** the real work is done by the scanners above. This
  project is the chain between them, for one specific use case. Any capable AI
  model, Claude for example, could build a similar chain from the same tools.

If it fits your purpose, use it. If you need a tool that people wrote line by
line, choose another one.

## Documentation

| You want to | Read |
|---|---|
| know how it decides | [How it works](docs/how-it-works.md) |
| change something | [Settings](docs/configuration.md), [False alarms](docs/rules.md) |
| look after several servers | [Several servers](docs/servers.md) |
| update images that you build | [Your own images](docs/builds.md) |
| read the log, or let an AI read it | [The log](docs/logs.md) |
| change the code | [CONTRIBUTING.md](CONTRIBUTING.md), [Architecture](docs/architecture.md) |

## License

[MIT](LICENSE). The scanners in the image have their own licenses, see
[Legal](docs/legal.md). Made by [Superloom](https://superloom.dev).

## For AI agents

- To change this repository, read `AGENTS.md` first.
- To analyze a running Super Gate, read `docs/logs.md`. Start with
  `super-gate report`.
