# Changelog

## 0.1.3 (2027-01-01)

- Scans images that Docker keeps only in part. A new version gets its missing
  layers from the registry. An installed version is read from its files on the
  server, and nothing of it is downloaded.

## 0.1.2 (2026-12-31)

- Looks at the free disk space before a download. Setting: `MIN_FREE_GB`.

## 0.1.1 (2026-12-31)

- Clearer documentation for every kind of user.
- Reports and messages say "vulnerabilities" and "actively exploited".

## 0.1.0 (2026-12-31)

First version.

- Finds new versions of running images, scans them with Trivy, Grype and
  OSV-Scanner, compares them with the running version, installs and verifies
  them.
- Blocks a version that starts another program, has a malicious package or
  adds risk compared with the running one.
- Daily audit of everything that runs.
- Works with a Docker socket or with several servers through Portainer.
- Lets a new version wait for a day. The time is a setting in minutes.
- Lists and tells apps that you update by hand.
- Messages through Apprise, ntfy, Discord or Slack.
- Builds your own images again when their base image is newer.
- Log files in JSON Lines, made for AI agents, and the command `report`.
