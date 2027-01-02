# 0008 Super Gate builds no images

Status: accepted, 2027-01-02. Replaces a part of 0.1.0

## Decision

Super Gate looks for newer versions and looks at what is installed. It builds no
image. The command `build` and the file `builds.json` are gone.

## Reason

- Whether to build an image again, to wait or to use another one is a decision of
  its owner.
- One tool with two jobs is harder to trust and to test.

## Consequence

An image that was built on the server is scanned and listed. Its owner, or an AI
agent with the report, updates it.
