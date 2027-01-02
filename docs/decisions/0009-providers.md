# 0009 One contract, one adapter for each provider

Status: accepted, 2027-01-02

## Decision

`PROVIDER` names the way to the server: `docker` (default) or `portainer`. Each is an
adapter in a file of its own behind the contract in `providers/contract.py`. One
place chooses the adapter, and each adapter checks its own settings before the start.

## Reason

- Whoever uses Portainer has stacks there. Whoever uses Docker Compose has files. A
  guess from other settings can choose the wrong way without a word.
- The gate, the scans and the log are the same for both, so they must not know the
  provider.

## Consequence

A new provider is one file and one line. The settings have the same names for all.
