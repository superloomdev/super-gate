"""Code-shape check: section banners, vertical spacing and step comments.

Walks every .py file under the given roots and reports violations of the
house shape (docs/conventions.md). The rhythm is 2/2/1,
distinct from the 3/2/1 JS sources:

- Canonical banners ``# === Imports ===``, ``# === Types ===``,
  ``# === Public API ===`` and ``# === Private Helpers ===`` sit at
  column 0 in that order, at most once each, with exactly two blank
  lines before them (line 1 exempt, and one blank line when the banner
  directly follows an import statement, matching the formatter's
  import-boundary collapse) and exactly one blank line before the
  section's first statement (two when that statement is a top-level
  ``def`` or ``class``, which the formatter enforces).
- Top-level definitions and ``if __name__`` guards stand two blank lines
  apart, measured above their attached comment run when one hugs them.
- A file mixing public and ``_``-private top-level definitions must
  split them under Public API and Private Helpers; when banners are used
  at all, imports sit under Imports and every definition sits under a
  banner.
- Inside a function, the docstring is followed by exactly one blank line
  and then the first step's comment. Every paragraph (the code after a
  blank line) opens with a comment hugging its first statement; a block comment between
  statements at the same indent keeps exactly one blank line above it
  and none between it and its block. Clause comments (above elif, else,
  except, finally, case) and short nested bodies of two statements or
  fewer are exempt.

Comment recognition uses ``tokenize``, so strings that merely contain
banner-shaped text are ignored. Ruff's formatter owns structural
whitespace; this checker owns the shape rules it cannot see.
Pattern: lint script.
"""


# === Imports ===

from __future__ import annotations

import ast
import io
import re
import sys
import tokenize
from collections.abc import Iterator
from pathlib import Path

# === Types ===

_BANNER = re.compile(r"^# === ([A-Za-z ]+) ===$")
_CLAUSE = re.compile(r"^\s*(elif\b|else:|except\b|finally:|case\b)")
_DEF = re.compile(r"^\s*(async\s+def\b|def\b|class\b|@)")
_CANONICAL = ("Imports", "Types", "Public API", "Private Helpers")
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_IMPORTS = (ast.Import, ast.ImportFrom)


# === Public API ===


def main(roots: list[str]) -> int:
    """Prints every shape finding; returns 1 when there is one."""

    # Check every Python file under the given folders
    findings = [
        f"{path}:{line}: {code}"
        for root in roots
        for path in sorted(Path(root).rglob("*.py"))
        if "__pycache__" not in path.parts
        for line, code in check_file(path)
    ]

    # Report each finding on stderr
    for finding in findings:
        sys.stderr.write(f"code-shape: {finding}\n")

    # Fail when there is any
    return 1 if findings else 0


def check_file(path: Path) -> list[tuple[int, str]]:
    """Returns (line, code) findings for one Python file."""

    # Read and check the source text
    return check_text(path.read_text(encoding="utf-8"))


def check_text(text: str) -> list[tuple[int, str]]:
    """Returns (line, code) findings for one source string."""

    # Split and parse once; an unparseable file is one finding
    lines = text.splitlines()

    # Parse the source; a syntax error is a single finding
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        return [(exc.lineno or 0, "unparseable source")]

    # Standalone comments come from tokenize, never string content
    comments = _standalone_comments(lines, text)

    # Import statements own their whole line span, multi-line included
    import_lines = {
        line
        for node in tree.body
        if isinstance(node, _IMPORTS)
        for line in range(node.lineno, (node.end_lineno or node.lineno) + 1)
    }

    # Collect and sort every finding
    findings = {
        *_check_banners(lines, comments, import_lines),
        *_check_sections(lines, tree, comments),
        *_check_top_spacing(lines, tree, comments),
        *_check_functions(lines, tree, comments),
    }
    return sorted(findings)


# === Private Helpers ===


def _check_banners(
    lines: list[str], comments: set[int], import_lines: set[int]
) -> list[tuple[int, str]]:
    """Checks banner labels, order, duplicates and spacing."""

    # Scan the banner rows once
    banners = _banner_rows(lines, comments)
    findings: list[tuple[int, str]] = []
    positions: list[int] = []
    seen: list[str] = []

    # Check each banner in file order
    for lineno, label in banners:
        # Labels must be canonical
        if label not in _CANONICAL:
            findings.append((lineno, f"unknown banner label {label!r}"))
        else:
            positions.append(_CANONICAL.index(label))

        # Labels appear at most once
        if label in seen:
            findings.append((lineno, f"duplicate banner {label!r}"))

        # Remember the label for order and duplicate checks
        seen.append(label)

        # Exactly two blank lines precede a banner (line 1 exempt); the
        # formatter owns the import block boundary and keeps one
        if lineno > 1:
            wanted = 1 if _above_import(lines, lineno, import_lines) else 2
            if _blanks_above(lines, lineno) != wanted:
                findings.append((lineno, f"banner needs exactly {wanted} blank lines before it"))

        # Exactly one blank line separates a banner from its content
        if lineno >= len(lines):
            findings.append((lineno, "empty banner section"))
        # The formatter wins before a def: it insists on two blank lines
        elif (
            lineno + 2 < len(lines)
            and _DEF.match(lines[lineno + 2])
            and lines[lineno] == ""
            and lines[lineno + 1] == ""
        ):
            pass
        # A second blank line or none at all is a spacing break
        elif lines[lineno] != "" or lineno + 1 >= len(lines) or lines[lineno + 1] == "":
            findings.append((lineno, "banner needs exactly one blank line before its content"))

    # Canonical order holds for the canonical labels seen
    if positions != sorted(positions):
        findings.append((banners[0][0], "banners out of canonical order"))

    # Report every banner finding
    return findings


def _check_sections(
    lines: list[str], tree: ast.Module, comments: set[int]
) -> list[tuple[int, str]]:
    """Checks definitions and imports sit under the right banner."""

    # Collect the banners and top-level definitions
    banners = _banner_rows(lines, comments)
    definitions = [n for n in tree.body if isinstance(n, (*_FUNCTIONS, ast.ClassDef))]
    findings: list[tuple[int, str]] = []
    labels = {label for _, label in banners}

    # A public/private mix requires both banners
    public = [d for d in definitions if not _private(d.name)]
    private = [d for d in definitions if _private(d.name)]

    # Require each banner when both kinds exist
    if public and private:
        if not labels & {"Public API", "Types"}:
            findings.append((public[0].lineno, "missing # === Public API === banner"))
        if "Private Helpers" not in labels:
            findings.append((private[0].lineno, "missing # === Private Helpers === banner"))

    # With banners in use, every region sits under its banner
    if banners:
        for node in tree.body:
            if isinstance(node, _IMPORTS) and _section_of(banners, node.lineno) != "Imports":
                findings.append((node.lineno, "import outside # === Imports === section"))
        for definition in definitions:
            section = _section_of(banners, definition.lineno)
            if _private(definition.name):
                if section not in ("Types", "Private Helpers"):
                    findings.append(
                        (definition.lineno, "private definition outside Private Helpers")
                    )
            elif section not in ("Types", "Public API"):
                findings.append((definition.lineno, "public definition outside Public API"))

    # Report every section finding
    return findings


def _check_top_spacing(
    lines: list[str], tree: ast.Module, comments: set[int]
) -> list[tuple[int, str]]:
    """Checks two blank lines above each top-level definition."""

    # Top-level definitions and __main__ guards need the gap
    banner_lines = {lineno for lineno, _ in _banner_rows(lines, comments)}
    findings: list[tuple[int, str]] = []

    # Check each top-level definition and guard
    for node in tree.body:
        # Skip everything but definitions and __main__ guards
        if not isinstance(node, (*_FUNCTIONS, ast.ClassDef, ast.If)):
            continue

        # Start at the decorators or the attached comment run
        start = node.lineno

        # Decorators belong to the attachment
        if isinstance(node, (*_FUNCTIONS, ast.ClassDef)) and node.decorator_list:
            start = min(start, *(d.lineno for d in node.decorator_list))

        # Climb the hugging comment run, stopping at a banner
        while start > 1 and start - 1 in comments and not _BANNER.match(lines[start - 2]):
            start -= 1

        # Two blank lines precede the attachment, unless a banner does
        above = _blanks_above(lines, start)

        # Check the gap unless a banner owns it
        if start > 1 and (start - 1 - above) not in banner_lines and above != 2:
            findings.append((node.lineno, "needs exactly two blank lines before it"))

    # Report every spacing finding
    return findings


def _check_functions(
    lines: list[str], tree: ast.Module, comments: set[int]
) -> list[tuple[int, str]]:
    """Checks docstring gaps, step comments and comment spacing."""

    # Collect the findings and the function nodes
    findings: list[tuple[int, str]] = []
    functions = [n for n in ast.walk(tree) if isinstance(n, _FUNCTIONS)]

    # A docstring is followed by exactly one blank line and a comment
    for function in functions:
        # Check the gap only when a docstring precedes real statements
        rest = function.body[1:]
        if rest and _docstring(function.body[0]) and not _stub(rest):
            # Read the docstring end and the next two lines
            end = function.body[0].end_lineno or 0
            one = end < len(lines) and lines[end] == ""

            # Flag a missing or doubled gap
            if not one or end + 1 >= len(lines) or lines[end + 1] == "":
                findings.append((end + 1, "docstring needs exactly one blank line after it"))

    # Each block start needs a comment hugging its first statement
    seen: set[int] = set()

    # Check each body once
    for body, in_function in _bodies(tree):
        # Skip bodies yielded twice through nested walks
        if id(body) in seen:
            continue

        # Remember the body and take out the docstring
        seen.add(id(body))
        statements = body[1:] if in_function and _docstring(body[0]) else body

        # Skip empty, stub and short branch bodies
        if not statements or _stub(statements) or (not in_function and len(statements) <= 2):
            continue

        # Check each statement that opens a block
        for index, statement in enumerate(statements):
            # Leave nested definitions to their docstrings
            if isinstance(statement, (*_FUNCTIONS, ast.ClassDef)):
                continue

            # A paragraph begins the body or follows a blank line
            opens = (index == 0 and in_function) or (
                statement.lineno >= 2 and lines[statement.lineno - 2].strip() == ""
            )

            # Flag a missing step comment
            if opens and statement.lineno - 1 not in comments:
                findings.append((statement.lineno, "block opens without a step comment"))

    # Comment runs keep one blank above and none below at their indent
    findings.extend(_comment_gaps(lines, functions, comments))
    return findings


def _comment_gaps(
    lines: list[str], functions: list[ast.AST], comments: set[int]
) -> list[tuple[int, str]]:
    """Checks block comments inside function bodies for the 2/2/1 rhythm."""

    # Bound the scan to function bodies
    spans = [
        (f.body[0].lineno, f.end_lineno or 0)
        for f in functions
        if isinstance(f, _FUNCTIONS) and f.body
    ]
    findings: list[tuple[int, str]] = []

    # Scan comment runs inside the spans
    index = 0

    # Walk each line of the file
    while index < len(lines):
        # Read the line and its comment status
        line = lines[index]
        is_comment = index + 1 in comments and not line.strip().startswith("# type:")

        # Skip non-comments and lines outside function bodies
        if not is_comment or not any(a <= index + 1 <= b for a, b in spans):
            index += 1
            continue

        # Extend the run
        run_start = index

        # Collect consecutive comment lines
        while index + 1 < len(lines) and index + 2 in comments:
            index += 1

        # Measure the run indent
        indent = len(line) - len(line.lstrip())

        # The next non-blank line closes the run
        probe = index + 1
        gap = 0

        # Skip the blank gap after the run
        while probe < len(lines) and lines[probe].strip() == "":
            gap += 1
            probe += 1

        # Read the closing line of the run
        nxt = lines[probe] if probe < len(lines) else None
        nxt_indent = len(nxt) - len(nxt.lstrip()) if nxt is not None else -1
        nxt_code = nxt is not None and probe + 1 not in comments
        clause = nxt is not None and bool(_CLAUSE.match(nxt))

        # No blank line sits between a comment and its block
        if gap and nxt_code and nxt_indent >= indent:
            findings.append((run_start + 1, "blank line between comment and its block"))

        # Walk back over the blanks before the run
        back = run_start - 1

        # Skip preceding blank lines
        while back >= 0 and lines[back].strip() == "":
            back -= 1

        # Count the blanks before the run
        blanks = run_start - 1 - back

        # A block comment after a same-indent statement keeps one blank above
        if back >= 0 and nxt_code and not clause:
            # Read the previous non-blank line
            previous = lines[back]
            prev_indent = len(previous) - len(previous.lstrip())
            prev_comment = back + 1 in comments

            # Flag a wrong gap before the comment
            if not prev_comment and prev_indent == indent and blanks != 1:
                findings.append((run_start + 1, "block comment needs exactly one blank line above"))

        # Advance past the run
        index += 1

    # Report every comment-spacing finding
    return findings


def _bodies(tree: ast.Module) -> Iterator[tuple[list[ast.stmt], bool]]:
    # Yield each function body, then every statement list nested inside it
    for function in (n for n in ast.walk(tree) if isinstance(n, _FUNCTIONS)):
        yield function.body, True

        # Walk the function's own statements, not those of nested functions
        for node in ast.walk(function):
            # Leave nested functions to their own pass
            if node is function or isinstance(node, _FUNCTIONS):
                continue
            for field in ("body", "orelse", "finalbody"):
                # Read the field when it holds statements
                body = getattr(node, field, None)

                # Yield statement lists only
                if isinstance(body, list) and body and isinstance(body[0], ast.stmt):
                    yield body, False


def _standalone_comments(lines: list[str], text: str) -> set[int]:
    # Return line numbers whose COMMENT token leads its line, so strings
    # that merely contain banner-shaped text never count
    found: set[int] = set()

    # Tokenize once; a partial token stream still yields what was seen
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if (
                token.type == tokenize.COMMENT
                and lines[token.start[0] - 1][: token.start[1]].strip() == ""
            ):
                found.add(token.start[0])
    except (tokenize.TokenError, IndentationError):
        pass

    # Return the comment lines found
    return found


def _banner_rows(lines: list[str], comments: set[int]) -> list[tuple[int, str]]:
    # Return (line, label) for each canonical-shaped comment at column 0
    return [
        (i + 1, match.group(1))
        for i, line in enumerate(lines)
        if i + 1 in comments and (match := _BANNER.match(line))
    ]


def _section_of(banners: list[tuple[int, str]], lineno: int) -> str | None:
    # Return the last banner label before a line
    above = [label for banner_line, label in banners if banner_line < lineno]
    return above[-1] if above else None


def _blanks_above(lines: list[str], lineno: int) -> int:
    # Count the blank lines directly above a 1-based line
    count = 0
    probe = lineno - 1

    # Walk up while lines stay blank
    while probe >= 1 and lines[probe - 1].strip() == "":
        count += 1
        probe -= 1

    # Report the count
    return count


def _above_import(lines: list[str], lineno: int, import_lines: set[int]) -> bool:
    # Whether the first non-blank line above a banner is an import
    probe = lineno - 1

    # Walk up past blank lines
    while probe >= 1 and lines[probe - 1].strip() == "":
        probe -= 1

    # The preceding line is part of an import statement
    if probe < 1:
        return False
    return probe in import_lines


def _private(name: str) -> bool:
    # A name is private when it starts with one underscore, not two
    return name.startswith("_") and not (name.startswith("__") and name.endswith("__"))


def _docstring(statement: ast.stmt) -> bool:
    # A docstring is a bare string expression
    return (
        isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.Constant)
        and isinstance(statement.value.value, str)
    )


def _stub(statements: list[ast.stmt]) -> bool:
    # A stub body is a single ellipsis
    only = statements[0]
    return (
        len(statements) == 1
        and isinstance(only, ast.Expr)
        and isinstance(only.value, ast.Constant)
        and only.value.value is Ellipsis
    )


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or ["src"]))
