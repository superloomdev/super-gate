# SPEC.md · super-gate

The contract. When two documents disagree, this one wins.

## 1. Purpose

S1. Super Gate keeps running containers up to date.
S2. It installs no version that it has not scanned and compared.
S3. It tells the operator and AI agents what it did and why.
S4. It never builds or changes an image. What to do about a vulnerability without a
newer version is the decision of the operator.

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
stays so for `STABLE_PERIOD`.
U8. A version that failed is not tried again.
U9. The old version stays for `KEEP_PREVIOUS`.
U10. A container that cannot start is replaced by the old one at once. In every
other case Super Gate does not go back by itself.
U11. Images of one group are installed together or not at all.
U12. One image that fails does not stop the others.
U13. A new version waits for `MIN_AGE` or its label before the decision. `0` means
no wait. `approve` skips the wait. All images of a group begin to wait at the same
moment.
U14. An app that a person updates by hand is scanned, compared and told, never
installed. The report lists all of them with the reason.
U15. Without `MIN_FREE_SPACE` of free space after a download, nothing is downloaded.
When nobody knows the free space, the update goes on.

U16. With `MODE=notify`, no call to a server changes anything. No label and no
list can lift this.
U17. The order of the rules is: `MODE=notify`, the lists of the settings with the
stricter one first, the labels, the default.
U18. A label switches no check off. A label of the image counts only when it makes
the app stricter. A wrong label makes the app stricter.
U19. `approve` takes the whole group. A new start program is accepted only for the
images that the person named.

U20. The tag of an app never changes, and no file of the operator is edited. A tag
says how far an update may go.

U21. An image that was built on the server is never asked for in a registry, and
never replaced by one from there.

U22. `PROVIDER` says how the server is reached and how a new version is deployed. A
missing setting, or one of another provider, stops the start.
U23. With the provider `docker`, `docker compose up` has nothing to do after an update.
With the provider `portainer`, the file and the variables of the stack do not change.

## 3a. Result of a scan

R1. Each scanner gives the findings that it gives when it scans the image alone.
R2. The same image, versions, databases and rules give the same report.
R3. One order decides the severity: Trivy, Grype, OSV-Scanner. The report has the word
of each.
R4. Without an answer of every scanner in `SCANNERS`, or with a database older than five
days, nothing is decided.
R5. A false alarm has a source that anybody can check. A risk is accepted only by the
operator. Both stay in the report.

## 4. Audit

A1. Every running image is scanned at the times of `AUDIT_SCHEDULE`.
A2. The audit downloads no image. With `MODE=notify`, it may get layers that Docker
does not give from the registry.
A3. A vulnerability is told once for each image.

## 4a. Messages

M1. A check sends at most one message of each kind.
M2. A failed update is told at once, with the way back.
M3. A broken message service never stops an update.

M4. The list of all apps says for each the rule, its reason and the state.

## 5. Log

L1. Every event has the form in `docs/logs.md`.
L2. No event holds a secret, a token or the value of a variable.
L3. A person or an agent can explain each blocked version from the log alone.

## 5a. Versions

V1. Everything that builds this project has its newest version that is a week old.
V2. A release with something older is not published.

## 6. Limits

X1. No web page, no open port, no database.
X2. No runtime dependency besides the scanners.
X3. One job at a time. A command by hand waits for the running job.
X4. Super Gate does not update itself.
