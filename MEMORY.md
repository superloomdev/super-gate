# MEMORY.md

Working memory for people and tools. Facts only, nothing private. Add one entry
at the top of the log after each session that changes code, documents or a
decision.

## Current state

- Version 0.1.0. Not released.
- Tested with real servers: replacement of a container through the socket,
  deployment through Portainer, both image stores of Docker.

## Notes

- Docker has two image stores. In the containerd store, the image id is the
  digest of the index. In the classic store, it is the digest of the
  configuration. Never compare an id with a digest of the registry.
- `wait_until_well` compares image ids, because tags can move.
- OSV-Scanner reads a file only when its name ends with `.cdx.json`.
- The first download of the databases took between 3 and 5 minutes on two servers.

## Log

### 2026-12-31, sj00 (claude)

- First version, made from a private tool of the owner that ran on four servers.
  The lessons of that tool are in `docs/lessons.md`.
