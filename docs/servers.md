# Several servers

This page is for whoever has more than one Docker server. There are two ways.

| | One Super Gate on each server | One Super Gate for all |
|---|---|---|
| When somebody takes over Super Gate | one server is lost | all servers are lost |
| Keys | each knows its own server only | one place knows all keys |
| Work of the scanners | on every server, more than 1 GB for the databases each | in one place |
| Set up | the same file everywhere, with another `SERVER_NAME` | a list of servers |

The first way is the better one. Use the second one when a server is too small
for the scanners.

## One on each server

Use [examples/compose.yml](../examples/compose.yml), or with Portainer
[examples/compose.portainer.yml](../examples/compose.portainer.yml). Change
`SERVER_NAME`. Labels on the apps are the same on every server.

Never let two Super Gates look after the same server.

## One for all servers

### With Portainer

This is the best way when your stacks live in
[Portainer](https://www.portainer.io). Super Gate deploys a stack again with its
own file, and the stack stays the truth. No Docker socket is mounted.

1. In Portainer, open *My account* and make an access token.
2. Save the token in a file of its own.
3. Write `servers.json`. The number of the environment stands in the address of
   Portainer, after `#!/`:

   ```json
   [
     {
       "name": "home",
       "provider": "portainer",
       "address": "https://portainer.example.com",
       "endpoint": 2,
       "key_file": "/run/secrets/portainer_home",
       "verify_tls": true
     }
   ]
   ```

4. Mount the file to `/config/servers.json` and give the token as a secret. Leave
   out `PROVIDER` and all settings that begin with it.

When your secrets come from variables (`environment:` in the part `secrets` of
the file), take out `read_only: true`. Docker Compose cannot write them into a
read-only container.

`verify_tls` can be `false` for a Portainer with a certificate that nobody
signed. Do this only inside your own network.

### With an address of Docker

An entry can also name the address of a Docker server:

```json
[{"name": "second", "provider": "docker", "address": "tcp://docker-proxy:2375"}]
```

The proxy must allow Super Gate to read images and containers, to download
images and to replace containers. That is nearly everything, so nobody else may
reach it.
