# Conventions

Settled small decisions. Search here before you invent a form.

## Code

- A file has the sections `Imports`, `Types`, `Public API` and `Private Helpers`,
  as far as it needs them, in this order.
- A paragraph of code begins with one comment that says what it does or why.
  A paragraph is the code between two blank lines.
- A public name has a docstring that begins with a verb: "Returns", "Says".
- A file has at most 500 lines.
- `scripts/check-code-shape.py` checks the first two rules for `src`.
- No comment switches a checker off. An exception stands in `pyproject.toml` with
  its reason.

## Names

- Units stand in the name of a variable in the code: `limit_s`, `size_mb`.
- A setting is upper case without a prefix and without a unit. The value has the
  unit: `MIN_AGE=24h`. Ends such as `_SCHEDULE`, `_TIMEOUT`, `_URL`, `_TOKEN` and
  `_FILE` say what kind of value it takes.
- A label is `super-gate.<name>` in lower case with hyphens: `super-gate.min-age`.
- A setting or label that was published keeps its old name in `renamed.py` until
  the next major version.
- An event is `<thing>.<what happened>`: `update.blocked`.

## Words

| Word | Meaning |
|---|---|
| image | a named image with its tag, such as `redis:8` |
| version | one digest of an image |
| vulnerability | a known weakness in a package. Code and event names say `flaw` |
| flagged | an image that needs attention |
| blocked | a version that was kept out |
| server | one Docker server |
| stack | one Compose project |

## Tests

- `unittest`, names read `test_should_<behavior>_when_<condition>`.
- A bug gets a test that fails before the repair.
- No test in `tests/` needs Docker, a network or a scanner. `scripts/test-docker.py`
  needs all of them, and runs before a release.

## Documents

- `README.md` and the guides are for people. All other files are for agents, in
  Simplified Technical English.
- No em dash. Simple words. One idea in one sentence.
- A document changes together with the behavior.

## Commits and versions

- Conventional Commits: `feat:`, `fix:`, `docs:`.
- Semantic versions. `pyproject.toml` and `src/super_gate/__init__.py` hold the
  same number. A test compares them.
