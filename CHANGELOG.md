# Changelog

## 0.2.0 (2027-01-02)

- Better names for settings, with units in the values: `MIN_AGE=24h`,
  `CHECK_SCHEDULE=0 */6 * * *`. The old names work until 1.0. The page Settings
  has a table.
- New labels: `super-gate.min-age`, `super-gate.group` and
  `super-gate.health-timeout`.
- New settings: `UPDATE_IMAGES`, `LABEL_ENABLE`, `REPORT_SCHEDULE`, and the
  connection to Portainer without a file.
- `super-gate report --apps` lists every app with its rule, its state, its
  vulnerabilities and its last update. `--json` gives it to programs.
- `MODE=notify` changes nothing on the server any more: no download, no container,
  no build of your own images. It works behind a Docker proxy that allows reading
  only.
- All images of a group begin to wait at the same moment. Before, each one began
  after the one before it was done.
- `approve` takes the whole group, and can name several images.
- A label that the maker put into an image counts only when it is stricter.
- An empty package list of Grype is an error and is read again. Before, it was
  kept.
- An image that was built on the server is never looked up in a registry. Before,
  the newer image store of Docker made it look like a downloaded one.
- Your own images can be built with Docker before version 28, also when the base
  image is not on the server.
- `EXCLUDE_IMAGES` wins when an image is also in `NOTIFY_IMAGES`.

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
