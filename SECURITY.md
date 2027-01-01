# Security

This page says what Super Gate protects, what it does not, and how to tell us
about a security problem.

## What you give it

With `MODE=update`, Super Gate installs containers, so it needs full control over
Docker. Whoever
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
- Keep the waiting time of a day (`MIN_AGE`). Many compromised releases are found
  on the first day.
- Run one Super Gate on each server, with a key for this server only. Then a
  problem on one server does not reach the others.
- Do not mount folders of your apps into Super Gate. It needs none.

## When nothing may change

Whoever may create containers can reach every file of the server. A Docker proxy
does not change that, because it sees the address of a request and not its
content. So an updater cannot be made harmless.

For a server where this is too much, use `MODE=notify`. Super Gate then only asks
questions, and a Docker proxy can refuse everything else. It needs `GET` for
these addresses, each also with a version such as `/v1.47` in front:

| Address | Why |
|---|---|
| `/containers/json` | what runs |
| `/containers/<id>/json` | the name of an image whose tag has moved. The answer also holds the variables of the app |
| `/images/<name>/json`, `/images/<name>/history`, `/images/<name>/get` | the content of a running image |

## What it does not protect against

- New malware that starts through the normal program of an image and is in no
  list yet.
- Vulnerabilities that nobody has published.
- An app that you gave too many rights.

## Report a security problem

Please do not open a public issue.

1. Open [a private report](https://github.com/superloomdev/super-gate/security/advisories/new),
   or write to [support@superloom.co](mailto:support@superloom.co).
2. Say which version you use, what you did and what happened.

You get an answer within a week. When the problem is confirmed, we repair it in a
new release, publish an advisory, and name you in it if you like.

The newest release gets security repairs. Older releases do not.
