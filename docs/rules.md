# False alarms

This page is for whoever sees the same harmless vulnerability every day. It
shows how to write a rule with a reason.

Scanners compare version numbers. They do not know whether the weak part is ever
used. A rule tells Super Gate to leave such a finding out of the count. The
finding stays in the report, under `ignored`, with your reason.

## Write a rule

1. Check the finding first. Read what the vulnerability needs, and whether that
   can happen in this app.
2. Put the rule into a file, for example `rules.json`:

   ```json
   [
     {
       "image": "team/app:.*",
       "package": "ffmpeg",
       "id": "CVE-2026-00001",
       "why": "The app never opens videos of strangers",
       "checked": "2026-12-31"
     }
   ]
   ```

3. Mount the file to `/config/rules.json` and start Super Gate again. A mistake
   in the file stops the start and names the rule.

## The fields

Every field of a rule must fit. The text is a
[regular expression](https://docs.python.org/3/library/re.html) for the whole
value, so `openssl` does not fit `openssl-libs`, and `openssl.*` does.

| Field | What it is compared with |
|---|---|
| `id` | the number of the vulnerability |
| `package` | the name of the package, in small letters |
| `version` | the installed version |
| `path` | where the package was found |
| `image` | the image with its tag |
| `system` | the base system, such as `debian 13` |
| `system_not` | the rule does not count for these systems |
| `fixed_from` | a list of versions with the repair. It fits the same main version from there on |
| `secret` | a found secret, written as `rule: path`. Such a rule is for secrets only |
| `why` | your reason. It is needed |
| `checked` | the date of your check, for you |

A package that is known to be malicious is never left out by a rule.

## Rules that are already there

`src/super_gate/scan/rules.json` has the rules that are true for everybody, such
as header files of the kernel: a container uses the kernel of its server.
