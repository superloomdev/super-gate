# 0003 No signature check for now

Status: accepted, 2026-12-31

## Decision

Super Gate does not check signatures of images.

## Reason

- Few images have one.
- A signature by an unknown signer proves nothing. An attacker can sign too.
- A useful check compares the signer with the signer of the version before.
  `ROADMAP.md` has this idea.
