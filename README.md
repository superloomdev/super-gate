<div align="center">
  <img src="docs/images/icon.png" alt="Super Gate icon: a woven gate that lets a checked box in" width="112">
  <h1>Super Gate</h1>
  <p><strong>A security gate for container updates.</strong></p>
</div>

Super Gate keeps your containers up to date and checks every new image before it
is deployed. It scans the image with Trivy, Grype and OSV-Scanner, compares it
with the version in production, and installs it only when it passes.

It runs as a single container on each Docker host. It deploys through Docker and
Docker Compose, or through the stacks of Portainer. It never builds an
image: for a vulnerability without a newer version, it reports and you decide.

## Why use it

Automatic updates close known vulnerabilities quickly. They also install
whatever a registry serves, including a compromised image. Super Gate gives you
the speed of automatic updates with a security check in front of every one.

## What it does

- **Detects** new versions of every running image, on your schedule.
- **Respects** your tags: `postgres:18` gets every 18.x and never becomes 19.
- **Holds** each new version for a set time, 24 hours by default, so that a
  compromised release can be found and withdrawn first.
- **Scans** it with three independent scanners, before it is ever started.
- **Compares** it with the running version: vulnerabilities, secrets, start
  command, image layers and base system.
- **Blocks** a version that adds risk, and keeps the running one in place.
- **Deploys** a version that passes, and verifies that the application is
  healthy.
- **Audits** everything that runs, once a day, against the latest vulnerability
  data.
- **Lists** every application with its rule, its state and its vulnerabilities.
- **Reports** each decision through Apprise, ntfy, Discord or Slack, and in a
  structured JSON log that is ready for your monitoring and for AI agents.

Applications that you prefer to update by hand are scanned and listed in the
report, and you are notified when a new version is available.

## What blocks an update

Super Gate measures a new version against the running one. It blocks:

- a package that is known to be malicious
- a changed start command, until you approve it
- more actively exploited vulnerabilities, or more critical ones with a fix
- additional secrets inside the image
- a base system that no longer receives security updates

[How it works](docs/how-it-works.md) describes each check.

## Get started

You need Docker 25 or later. Save this as `compose.yml`:

```yaml
services:
  super-gate:
    image: ghcr.io/superloomdev/super-gate:latest
    container_name: super-gate
    restart: unless-stopped
    environment:
      - TZ=Europe/Berlin
      - PROVIDER=docker # Or portainer, see Settings
      - MODE=notify # Reports only. Set it to update for automatic deployment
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

2. Run the first check. It downloads the vulnerability databases, more than one
   gigabyte, so it takes some minutes:

   ```bash
   docker exec super-gate super-gate check
   ```

   You see one line for each step, and at the end how many images were checked.

3. Read the report:

   ```bash
   docker exec super-gate super-gate report
   ```

`super-gate report --apps` lists every application on the server.

[Settings](docs/configuration.md) lists all options, and the labels that set a
rule for a single application. [Several servers](docs/servers.md) shows the setup
for more than one Docker host, with or without Portainer.

## Scanners

Super Gate combines the results of three established open source scanners. Each
one covers vulnerabilities that the others can miss.

| Scanner | Maintained by | What it adds |
|---|---|---|
| [Trivy](https://github.com/aquasecurity/trivy) | Aqua Security | vulnerabilities, rated by whoever maintains the package, secrets, end of support of base systems |
| [Grype](https://github.com/anchore/grype) | Anchore | a second vulnerability source, and known exploited vulnerabilities (CISA KEV) |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Google | vulnerabilities in libraries, and known malicious packages |

[Syft](https://github.com/anchore/syft), also by Anchore, lists the packages for
Grype. Every result is the one that the scanner gives when it runs alone, which a
test checks before each release. When a scanner gives no answer, nothing is
installed.

OSV-Scanner sends package names and versions to `api.osv.dev`. If your policy
does not allow that, set `SCANNERS=trivy,grype`.

## Security and limits

- It has no web interface, no database and no open port.
- It needs full access to Docker, as every updater does. With `MODE=notify`, it
  only reads. See [SECURITY.md](SECURITY.md) before you deploy it.
- No scanner detects every threat. New malware that runs inside the normal
  program of an image, and is not in any database yet, can pass.
- A failed update is reported with the command to go back. It is not reverted
  automatically, because the application may have migrated its data.

## Documentation

| You want to | Read |
|---|---|
| know how a decision is made | [How it works](docs/how-it-works.md) |
| configure it | [Settings](docs/configuration.md), [False alarms and accepted risks](docs/rules.md) |
| manage several servers | [Several servers](docs/servers.md) |
| trust a number in the report | [How a result is made](docs/accuracy.md) |
| use the log, or connect an AI agent | [The log](docs/logs.md) |
| contribute | [CONTRIBUTING.md](CONTRIBUTING.md), [Architecture](docs/architecture.md) |

AI agents: read `AGENTS.md` before you change this repository, and
`docs/logs.md` to analyze a running instance.

## How it is developed

An experienced engineer defines the architecture, the security rules and the
choice of scanners, and supervises the work. AI writes and maintains almost all
of the code, the tests and the documentation. Every change must pass the
automated tests. Evaluate it for your environment, as you do with any security
tool.

## License

[MIT](LICENSE). The scanners in the image have their own licenses, see
[Legal](docs/legal.md). Super Gate is a [Superloom](https://superloom.dev)
project.
