# 0001 A chain of known tools

Status: accepted, 2026-12-31

## Decision

Super Gate detects no vulnerability by itself. It chains Trivy, Grype and
OSV-Scanner.

## Reason

- Each tool has other sources. In a first test of one image, three critical
  vulnerabilities were known to more than one tool and 39 to one tool only.
- Companies and large communities keep the tools and their databases up to date.
- The chain stays small, so an AI can maintain it and a person can check it.

## Consequence

A mistake of a tool is a mistake here. The file `scan/rules.json` and the rules
of the operator correct it, with a reason.
