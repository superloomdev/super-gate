# MEMORY.md

Working memory for people and tools. Facts only, nothing private. Add one entry
at the top of the log after each session that changes code, documents or a
decision.

## Current state

- Version 0.2.1 is the first image of 0.2. The tag v0.2.0 is public, but its release
  stopped: Aqua Security refuses the login of GitHub Actions. So no check uses the API of
  GitHub any more.
- Tested with real servers: replacement of a container through the socket,
  deployment through Portainer, both image stores of Docker.

## Notes

- Docker has two image stores. In the containerd store, the image id is the
  digest of the index. In the classic store, it is the digest of the
  configuration. Never compare an id with a digest of the registry.
- In the containerd store, Docker can miss layers of an image that runs. Its
  copy then names all layers and holds none of them.
- `wait_until_well` compares image ids, because tags can move.
- Grype finds the same in an image and in a list of Syft only when the list has the
  functions of Go programs (`SYFT_GOLANG_CAPTURE_SYMBOLS=all`).
- OSV-Scanner reads a file only when its name ends with `.cdx.json`.
- The first download of the databases took between 3 and 5 minutes on two servers.

## Log

### 2027-01-02, sj00 (claude)

- 0.2.0: one for each server (decision 0005), new names of settings, three labels,
  a list of all apps, `MODE=notify` without any change on the server.
- `scripts/update-versions.py` keeps everything at its newest version.
- Found before the release: Grype got its list in a form that invents findings
  (decision 0007). Building images is gone (decision 0008). Docker and Portainer are
  two adapters behind one contract (decision 0009).

### 2027-01-01, sj00 (claude)

- 0.1.3: makes a full copy of an image when Docker gives only a part of it. New
  versions use the registry, installed ones the files on the server.

### 2026-12-31, sj00 (claude)

- First version and release 0.1.0.
- README rewritten for all users, companies included.
