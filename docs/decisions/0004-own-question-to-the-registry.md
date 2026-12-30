# 0004 One container that asks the registries itself

Status: accepted, 2026-12-31

## Decision

Super Gate asks the registries itself and runs all jobs in one container. An
earlier version used Diun for the question, a webhook, and two more containers.

## Reason

- The question is one HTTP request for each image.
- Without a webhook there is no open port and no shared secret.
- One log has the whole story of an update.
