# Lessons

Failures that were found and repaired. Read this before you change the part.
New entries stand at the top. Entries are never rewritten.

## A failed download had no reason

- **Symptom:** the first check installed nothing, and the log said "could not update its
  database" without a reason.
- **Cause:** the download broke off once. The option `--quiet` of the scanner hides its
  errors too.
- **Lesson:** try a download twice, and never hide the errors of a tool. Test:
  `IncompleteTest`.

## A volume without a name was empty after an update

- **Symptom:** an app of Docker Compose lost the data of a volume without a name.
- **Cause:** Compose asks for such a volume in the list `Mounts`, and not in the image.
  The new container got the same order, and so a new volume.
- **Lesson:** write the name of the existing volume into the order. Test data, not only
  versions. Tests: `NewContainerTest` and the case `compose_project`.

## Docker Compose started every updated app again

- **Symptom:** after an update, the next `docker compose up` made the containers again.
- **Cause:** Compose compares a label with the number of the image. Since version 5.5 it
  is the digest of the part for the processor, before it was the id of the image.
- **Lesson:** write the same kind of number as in the old container. Test:
  `ComposeLabelTest` and the case `compose_project`.

## Half of the critical vulnerabilities were invented

- **Symptom:** an image had 16 critical vulnerabilities. Grype alone found one.
- **Cause:** Super Gate gave Grype a list in the form CycloneDX. This form does
  not say that a Python library was installed by a package of Debian. Grype then
  compared the version number of the library with the list of its maker, and not
  with the repairs of Debian. It also lost the functions inside Go programs.
- **Lesson:** keep the list in the form of Syft, with the functions. Compare every
  finding with the scanner alone before a release. Test:
  `scripts/test-accuracy.py`.

## One scanner called everything critical

- **Symptom:** a version was kept out for a vulnerability that Debian calls minor.
- **Cause:** one vote for critical was enough, and general lists describe the worst
  case.
- **Lesson:** one fixed order decides, and the report shows all votes. Test:
  `JoinTest`.

## A scanner was silent, and the image looked clean

- **Symptom:** a failed second scanner was only a note, and the version came in.
- **Cause:** no answer and no finding looked the same.
- **Lesson:** decide only with a complete scan. Test: `IncompleteTest`.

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
