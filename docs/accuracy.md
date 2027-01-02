# How a result is made

This page is for whoever wants to know why a number in the report is right, and
where its limits are.

## The same as the scanner alone

Super Gate finds no vulnerability itself. Its result must be the one that each
scanner gives when you run it on the image yourself: nothing lost, nothing
added. `scripts/test-accuracy.py` checks this with real images, finding by
finding, before each release.

Super Gate reads an image once and scans the list of its packages every day. So
the list must hold everything that a scanner looks at:

| Scanner | The list | Why this form |
|---|---|---|
| Trivy | CycloneDX, written by Trivy | the scan of the list gives the same result as the scan of the image |
| Grype | the form of Syft, its sister program, with the names of the functions in Go programs | other forms lose which package of the system a library belongs to, and Grype then reports repaired vulnerabilities |
| OSV-Scanner | the list of Trivy, without packages that are only named in a file | it cannot tell a named package from an installed one |

## How bad a vulnerability is

Scanners often agree that a vulnerability exists and disagree about how bad it
is. One rule decides: the word of Trivy counts. When Trivy does not know the
vulnerability, the word of Grype counts, then the word of OSV-Scanner.

Trivy comes first because it uses the word of whoever maintains the package, for
example Debian. Grype often uses a general list, which describes the worst case
of any program.

Nothing is hidden. The report has the word of every scanner (`ratings`), and
counts the vulnerabilities that another scanner calls critical (`disputed`). What
attackers use now counts always, whatever its severity.

## Code that is not in the program

A Go program holds only the functions that it uses. Grype looks at their names.
When the vulnerable functions are not there, the vulnerability cannot happen, and
Grype leaves it out. Trivy does not look. Super Gate uses what Grype saw for all
scanners, and lists these under `set_aside`.

## Images with two Debian releases

Debian repairs a vulnerability without a new main version. So each package can
only be compared with the list of its own release. A few images mix two releases.
Super Gate scans them once for each release, and every package counts in the scan
of its own. A package without the mark of a release belongs to the release that
most other packages have.

## No answer is not a good answer

A scan is complete only when every scanner in `SCANNERS` answered with a
database that is not older than five days. With less, nothing is installed and
nothing is called clean. A failed scanner, or a failed download of its database, gets
one more try after ten seconds.

## Always the same

The same image, versions, databases and rules give the same report. The report
names the version and the database date of each scanner. OSV-Scanner asks a live
service, so its database has no date.

The result can change from one day to the next, because the databases learn new
vulnerabilities. Both versions of an update are always scanned in the same run.

## Limits

- No scanner knows every vulnerability, and new malware is in no list.
- A mistake in the database of a scanner is a mistake here, until a rule corrects
  it.
- A vulnerability in a package does not prove that the app uses the weak part.
