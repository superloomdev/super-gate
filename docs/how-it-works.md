# How it works

This page is for whoever wants to know what happens to an update, and why a
version is kept out.

## The way of an update

1. **Ask.** Super Gate asks the registry which digest a tag has now. Nothing is
   downloaded. If it is the digest that runs, that is all.
2. **Wait.** A new version waits for a day (`MIN_AGE_MINUTES`). Many
   compromised releases are found and withdrawn in that time.
3. **Download.** The server downloads exactly this digest. It gets no tag, and
   the running app is not touched.
4. **Read.** Trivy and Grype list what is inside: packages, secrets, layers,
   build steps, the start program. An image never changes, so this happens once
   for each version.
5. **Scan.** Trivy, Grype and OSV-Scanner compare the lists with their
   vulnerability databases. A vulnerability that is known under several numbers
   counts once.
6. **Compare.** The same happens with the running version. The next part says
   what counts.
7. **Install.** The tag moves to the new version. A stack in Portainer is
   deployed again with its own file. Otherwise the container is replaced by one
   with the same options.
8. **Verify.** Every container must run the new version, become healthy and stay
   so. What was sick before the update does not count.

## What keeps a version out

| Reason | Why |
|---|---|
| a package that is known to be malicious | never acceptable, also when the old version has it |
| the start command changed | malware is often placed in front of the real program |
| more vulnerabilities that are actively exploited, or as many and more critical ones with a fix | an update must not add risk |
| more secrets inside the image than before | a leaked key can give access to other systems |
| a base system that gets no more repairs, when the old one still did | vulnerabilities would never be repaired |

A new version with vulnerabilities may come in when the running version has as
many or more. Otherwise you would keep the version with the higher risk. When
the running version cannot be read, the new one must be clean.

A blocked version is deleted from the disk, the old one keeps running, and the
next check looks for a newer one.

## When a start program changed for a good reason

Projects do change how they start. Look at the comparison:

```bash
docker exec super-gate super-gate report --image team/app
```

You see the start program before and after, the new build steps and the new
layers. Compare them with the release notes of the project. If all is well:

```bash
docker exec super-gate super-gate approve team/app:latest
```

`approve` also skips the waiting time. Use it when a repair cannot wait.

## When an update failed

A version that failed is not tried again. The next one is. Super Gate does not
go back by itself, because the app may have changed its database already and the
old version may not understand it any more. The message has the command.

One case is different: when the new container could not start at all, nothing was
changed, and the old one is put back at once.

## The daily audit

A vulnerability is often found months after an image was made. The audit compares
everything that runs with the databases of today. It downloads no image, and it
tells you only what is new.
