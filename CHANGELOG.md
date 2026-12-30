# Changelog

## 0.1.0 (not released)

First version.

- Finds new versions of running images, scans them with Trivy, Grype and
  OSV-Scanner, compares them with the running version, installs and verifies
  them.
- Blocks a version that starts another program, has a malicious package or is
  worse than the running one.
- Daily audit of everything that runs.
- Works with a Docker socket or with several servers through Portainer.
- Lets a new version wait for a day. The time is a setting in minutes.
- Lists and tells apps that you update by hand.
- Messages through Apprise, ntfy, Discord or Slack.
- Builds your own images again when their base image is newer.
- Log files in JSON Lines, made for AI agents, and the command `report`.
