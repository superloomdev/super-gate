# 0006 Only the tag decides how far an update goes

Status: accepted, 2027-01-02

## Decision

Super Gate follows the tag that the operator wrote. It has no ranges such as
`^1.2`, and it never changes a tag.

## Reason

- Docker has its own system: the maker moves `18` to each new 18.x.
- A range needs another tag in the running app. The Compose file would still have
  the old one, and the next `docker compose up` would bring the old version back.
- Writing into files of the operator is a large risk for a small gain. Files can
  come from Git or have variables in the place of the tag.

## Consequence

An app whose maker has full versions only, such as `1.2.3`, gets no automatic
update until the operator changes the tag.
