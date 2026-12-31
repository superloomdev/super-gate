# SPEC.md · super-gate

The contract. When two documents disagree, this one wins.

## 1. Purpose

S1. Super Gate keeps running containers up to date.
S2. It installs no version that it has not scanned and compared.
S3. It tells the operator and AI agents what it did and why.

## 2. Actors

| Actor | Wants | Uses |
|---|---|---|
| Operator | updates without surprises | settings, messages, `report`, `approve` |
| AI agent | facts for an analysis | `report`, the log files, the report files |

## 3. Update

U1. The registry is asked for the digest of a tag. No image is downloaded for
the question.
U2. A new version is downloaded by its digest. It gets no tag before the
decision.
U3. The new version is never started before the decision.
U4. The running version is scanned with the same databases as the new one.
U5. The decision follows `docs/how-it-works.md`, part "What keeps a version
out".
U6. A blocked version is deleted from the server.
U7. An installed version is verified: each container runs it, is healthy, and
stays so for `STABLE_S` seconds.
U8. A version that failed is not tried again.
U9. The old version stays for `KEEP_OLD_DAYS` days.
U10. A container that cannot start is replaced by the old one at once. In every
other case Super Gate does not go back by itself.
U11. Images of one group are installed together or not at all.
U12. One image that fails does not stop the others.
U13. A new version waits for `MIN_AGE_MINUTES` before the decision. `0` means no
wait. `approve` skips the wait.
U14. An app that a person updates by hand is scanned, compared and told, never
installed. The report lists all of them with the reason.
U15. Without `MIN_FREE_GB` of free space after a download, nothing is downloaded.
When nobody knows the free space, the update goes on.

## 4. Audit

A1. Every running image is scanned at the times of `AUDIT_TIMES`.
A2. The audit downloads no image.
A3. A vulnerability is told once for each image.

## 4a. Messages

M1. A check sends at most one message of each kind.
M2. A failed update is told at once, with the way back.
M3. A broken message service never stops an update.

## 5. Log

L1. Every event has the form in `docs/logs.md`.
L2. No event holds a secret, a token or the value of a variable.
L3. A person or an agent can explain each blocked version from the log alone.

## 6. Limits

X1. No web page, no open port, no database.
X2. No runtime dependency besides the scanners.
X3. One job at a time. A command by hand waits for the running job.
X4. Super Gate does not update itself.
