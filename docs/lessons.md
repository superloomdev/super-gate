# Lessons

Failures that were found and repaired. Read this before you change the part.
New entries stand at the top. Entries are never rewritten.

## A read-only container cannot take a secret from a variable

- **Symptom:** the deployment failed with "cannot create secret in read-only
  service".
- **Cause:** Docker Compose copies a secret with `environment:` into the
  container. A secret with `file:` is mounted and works.
- **Lesson:** use `read_only: true` only together with secret files.

## Values of build arguments stand in RUN steps

- **Symptom:** the log showed `RUN |2 NAME=value ... /bin/sh -c ...`.
- **Cause:** Docker writes all build arguments in front of each command.
- **Lesson:** cut a step at its shell. Test: `ContentsTest`.

## One vulnerability counted three times

- **Symptom:** one image had 42 critical vulnerabilities, many of them twice.
- **Cause:** one tool says `CVE-`, one says `GHSA-`, one says `GO-`.
- **Lesson:** join the numbers by their aliases before you count. Test:
  `NumbersTest`.

## A scan timed out while it downloaded a database

- **Symptom:** the first scan on a new server failed after the time limit.
- **Cause:** a scanner fetched more than a gigabyte in the middle of a scan.
- **Lesson:** fetch databases in a step of its own with a long limit.

## A list of packages that were never installed

- **Symptom:** a new image had 25 vulnerabilities, and 23 were false.
- **Cause:** the build had left a `uv.lock` in the image. The scanner read it
  like installed packages.
- **Lesson:** Python, Node and Ruby packages count only with a path. Test:
  `ParseTest`.

## An update was reported, but the old version ran

- **Symptom:** the message said "updated", and the app still had the old version.
- **Cause:** Portainer answers at once and deploys in the background.
- **Lesson:** wait for the state of the deployment, then compare the image id of
  each container. Test: `PortainerTest`.

## The audit judged another version than the one that ran

- **Symptom:** a vulnerability was reported that the running app did not have.
- **Cause:** the scan used the tag, and the tag had moved.
- **Lesson:** work with image ids, never with tags.

## Scanners do not find new malware

- **Symptom:** an image with an added program in front of the real one had no
  finding in any scanner.
- **Cause:** scanners look for known vulnerabilities, not for new malware.
- **Lesson:** compare the start command. Test: `BlockTest`.

## A scan said "not found in tar", but the app ran

- **Symptom:** one image could not be scanned on a server with the newer image
  store of Docker. The app itself worked.
- **Cause:** two images had the same layer, packed in two ways. Docker
  downloaded only one package. Its copy of the second image then had no layers
  at all.
- **Lesson:** compare the list of layers with the files in the copy. Get the
  missing ones of a new version from the registry. Read an installed version from
  its unpacked files, and download nothing. Test: `PiecesTest`.
