# Security

This page says what Super Gate protects, what it does not, and how to tell us
about a security problem.

## What you give it

Super Gate installs containers, so it needs full control over Docker. Whoever
controls Super Gate controls the server. That is true for every updater.

- It opens no port. Nobody can call it over the network.
- It never starts a version before the decision.
- It uses no Python package from outside. The scanners are checked against the
  checksum of their makers when the image is built.
- Tokens come from files. No token and no value of a variable is written into the
  log.

## What you should do

- Do not mount the Docker socket into other containers without need.
- With Portainer, give the token of Super Gate to nobody else.
- Keep its `/data` folder private. The reports list the open vulnerabilities
  of your systems.
- Keep the waiting time of a day (`MIN_AGE_MINUTES`). Many compromised
  releases are found on the first day.

## What it does not protect against

- New malware that starts through the normal program of an image and is in no
  list yet.
- Vulnerabilities that nobody has published.
- An app that you gave too many rights.

## Tell us about a problem

Please do not open a public issue. Use *Report a vulnerability* on the Security
page of the repository, or write to
[support@superloom.co](mailto:support@superloom.co). Say what you did and what
happened. You get an answer within a week.
