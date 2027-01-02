# 0007 The result of a scan is exact and always the same

Status: accepted, 2027-01-02

## Decision

- Each scanner must find in our package list what it finds in the image. Grype gets
  the list of Syft with the functions of Go programs.
- One order decides the severity: Trivy, Grype, OSV-Scanner.
- A scan without an answer of every scanner decides nothing.
- False alarms need a source. Accepted risks belong to the operator.

## Reason

- With the list in CycloneDX, Grype reported 16 critical vulnerabilities in a test
  image. Alone it found one. A tool that reports wrong things is not used for long.
- In 84 stored reports, the scanners agreed about every repair and often disagreed
  about the severity. The word of whoever maintains the package is the better one.

## Consequence

- Syft is a fourth program in the image.
- A vulnerability that only Grype calls critical does not keep a version out. The
  report counts it as disputed.
- When the service of OSV-Scanner is away, updates wait.
