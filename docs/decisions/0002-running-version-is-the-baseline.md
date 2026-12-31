# 0002 The running version is the baseline

Status: accepted, 2026-12-31

## Decision

The measure for a new version is the running version, not zero vulnerabilities.
Those that are actively exploited count before critical ones. A changed start
program and a malicious package block in every case.

## Reason

- Most images have some critical vulnerability at any time. A strict gate would
  block most updates, and the version with the higher risk would keep running.
- Vulnerability databases do not know new malware. A changed start command is a
  sign that needs no database.

## Consequence

A version with vulnerabilities can come in. The audit reports them.
