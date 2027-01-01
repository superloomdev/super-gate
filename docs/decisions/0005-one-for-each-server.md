# 0005 One Super Gate for each server

Status: accepted, 2027-01-02

## Decision

The recommended setup is one Super Gate on each server. It knows its own server
only. One Super Gate for several servers keeps working and gets no new features.

## Reason

- One place with the keys of all servers is the best target. With one on each
  server, a problem stays on that server.
- It needs no connection between servers. Such a connection is the work of the
  operator.
- A design with a central program and a small helper on each server was looked at.
  It limits the damage more, but it is harder to set up and to understand.

## Consequence

- Each server needs the disk space and the memory for the scanners.
- A server that is too small for them has no good answer yet.
- Whoever takes over Super Gate with `MODE=update` still has its server.
