# 0002 A new version must not be worse than the running one

Status: accepted, 2026-12-31

## Decision

The measure for a new version is the running version, not zero flaws. Flaws that
attackers use now count before critical ones. A changed start program and a
malicious package block in every case.

## Reason

- Most images have some critical flaw at any time. A strict gate would block
  most updates, and the worse old version would keep running.
- Flaw databases do not know a new attack. In a real attack of December 2026, the
  start program showed it when no database did.

## Consequence

A flawed version can come in. The audit tells the operator about its flaws.
