# How it works

This page is for whoever wants to know what happens to an update, and why a
version is kept out.

## The way of an update

1. **Ask.** Super Gate asks the registry which digest a tag has now. Nothing is
   downloaded. If it is the digest that runs, that is all.
2. **Wait.** A new version waits for a day (`MIN_AGE`). Many
   compromised releases are found and withdrawn in that time.
   Images of one group begin to wait at the same moment.
3. **Download.** The server downloads exactly this digest. It gets no tag, and
   the running app is not touched. With `MODE=notify`, the server downloads
   nothing. Super Gate then gets the files from the registry itself.
4. **Read.** Trivy and Syft list what is inside: packages, secrets, layers,
   build steps, the start program. An image never changes, so this happens once
   for each version, and again when one of these programs gets a newer version. When Docker holds only a part of the layers, the registry gives
   the missing ones, and their digests are checked.
5. **Scan.** Trivy, Grype and OSV-Scanner compare the lists with their
   vulnerability databases. A vulnerability that is known under several numbers
   counts once. [How a result is made](accuracy.md) has the details.
6. **Compare.** The same happens with the running version. The next part says
   what counts.
7. **Install.** The tag moves to the new version. A stack in Portainer is
   deployed again with its own file. Otherwise the container is replaced by one
   with the same options.
8. **Verify.** Every container must run the new version, become healthy and stay
   so. What was sick before the update does not count.

When a scanner gives no answer, or its database is older than five days, nothing
is decided. The old version keeps running, and the next check tries again.

## Super Gate reports, you decide

Super Gate does two things: it looks for newer versions, and it looks at what is
installed. It never builds or changes an image. When an installed app has a
vulnerability and its maker has no newer version, the report says so. You, or an
AI agent that reads the report, decide what to do: wait, build the image again,
or use another one.

## What is installed is never downloaded again

Super Gate has two different jobs:

| | A new version | What is installed |
|---|---|---|
| Question | may it come in? | did somebody find a new vulnerability in it? |
| When | `CHECK_SCHEDULE` | `AUDIT_SCHEDULE`, and as the measure for a new version |
| Where it comes from | the registry | the server itself |
| Download | yes, exactly this digest | never |

The newer image store of Docker shares layers between images. It can happen that
it does not hold all original layers of an app that runs. All files are still on
the server, unpacked. Super Gate then reads these files. For this, it makes a
container of the same image, copies the files and deletes the container. The
container never starts, has no network, and the running app is not touched.

With `MODE=notify`, Super Gate makes no container either. In this rare case, it
gets the missing layers from the registry.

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

The images of its group come along, because they only work together. When two
images of a group start another program, name both:
`super-gate approve team/app:latest team/worker:latest`.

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
