# That Time I Was Reborn as a Hashed API Key

> I got reincarnated as a Traefik middleware, but all my API keys are hashed.

A ridiculously simple Traefik middleware that authenticates static API keys using SHA-256 hashes. No JWTs, no databases, no handshakes. Just hashes.

## What it does

The client sends a static API key in a header:

```http
GET /api/resource HTTP/1.1
Host: api.example.com
X-API-Key: 7xK9mP2qR8vN4wY6aB3cD5eF1gH0jL2z
```

The middleware hashes the received value with SHA-256 and compares it, in constant time, with the hashes from its configuration. A match forwards the request. Everything else gets `401 Unauthorized`.

The configuration contains **only hashes**, never the plaintext keys:

```yaml
http:
  middlewares:
    hashed-apikey-auth:
      plugin:
        hashedapikey:
          headerName: X-API-Key
          debug: false
          keys:
            - "sha256:8d9351ba802199f44187dbbb7d5c7e75ffdda7297b1a0708abc4a82023a8a4f4"
```

That makes the middleware a good fit for GitOps: the hash can live in Git, the key cannot.

> **Do not deploy the example hashes as-is.** The keys behind them are public. Generate your own key and hash as described below.

## How it works

```text
Client ── X-API-Key: <key> ──> Traefik ──> hashedapikey ──> Service
                                            │
                                            ├─ missing/empty/multiple header ──> 401
                                            ├─ key longer than 512 bytes ───────> 401
                                            ├─ SHA-256(key) matches a hash ─────> forward
                                            └─ no match ────────────────────────> 401
```

1. Read the configured header.
2. Reject a missing, empty, repeated, or oversized value.
3. Compute `SHA-256(key)`.
4. Compare the raw digest with every configured digest using `crypto/subtle.ConstantTimeCompare`.
5. Forward the request on a match; otherwise return `401 Unauthorized`.

There is no state, no database, no network call, and no third-party dependency.

The per-request cost is one SHA-256 over the received value (at most 512 bytes) plus one constant-time comparison per configured hash. There is no network call, no state, and no lock. Work is constant in the attacker-controlled input and grows only with the number of hashes in `keys`, so keep that list reasonably sized.

## Installation

Add the plugin to the Traefik **static** configuration:

```yaml
experimental:
  plugins:
    hashedapikey:
      moduleName: github.com/yasuoiwakura/traefik-middleware-that-time-i-was-reborn-as-a-hashed-apikey
      version: v0.1.4
```

Pin a release tag. Traefik downloads and builds the plugin on startup.

Then configure the middleware in the **dynamic** configuration:

```yaml
http:
  middlewares:
    hashed-apikey-auth:
      plugin:
        hashedapikey:
          headerName: X-API-Key
          debug: false
          keys:
            - "sha256:8d9351ba802199f44187dbbb7d5c7e75ffdda7297b1a0708abc4a82023a8a4f4"
            - "sha256:ba4cdb383331d73c4ec7326630e65476f7a964591d84a12b464a4081faaacd56"

  routers:
    api:
      rule: Host(`api.example.com`)
      middlewares:
        - hashed-apikey-auth
      service: api

  services:
    api:
      loadBalancer:
        servers:
          - url: http://api:8080
```

Ready-to-adapt examples are in [`traefik.yml`](traefik.yml) (static) and [`dynamic.yml`](dynamic.yml) (dynamic). A combined standard Kubernetes `Ingress` + `Middleware` example is in [`kubernetes.yml`](kubernetes.yml).

### Local plugin mode (without the Plugin Catalog)

If Traefik reports `404 Unknown plugin`, the repository is not in the Traefik Plugin Catalog yet. To run the current source without the catalog, use `localPlugins` instead of `plugins`:

```yaml
experimental:
  localPlugins:
    hashedapikey:
      moduleName: github.com/yasuoiwakura/traefik-middleware-that-time-i-was-reborn-as-a-hashed-apikey
```

Place the source at `./plugins-local/src/github.com/yasuoiwakura/traefik-middleware-that-time-i-was-reborn-as-a-hashed-apikey` relative to the Traefik working directory. Do not list the same plugin under `experimental.plugins` at the same time. The dynamic configuration is unchanged. The Docker Compose test setup below mounts this repository this way.

### Kubernetes CRD

Traefik v3 uses `traefik.io/v1alpha1` (Traefik v2 uses `traefik.containo.us/v1alpha1`):

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: hashed-apikey-auth
spec:
  plugin:
    hashedapikey:
      headerName: X-API-Key
      debug: false
      keys:
        - "sha256:8d9351ba802199f44187dbbb7d5c7e75ffdda7297b1a0708abc4a82023a8a4f4"
```

Attach it to a route:

```yaml
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: api
spec:
  entryPoints:
    - websecure
  routes:
    - match: Host(`api.example.com`)
      kind: Rule
      middlewares:
        - name: hashed-apikey-auth
      services:
        - name: api
          port: 8080
```

## Configuration

| Option | Type | Default | Required | Description |
| :--- | :--- | :--- | :--- | :--- |
| `headerName` | string | `X-API-Key` | no | Header that carries the API key. Header names are case-insensitive. |
| `keys` | list of strings | — | yes | Accepted hashes in the form `sha256:<64 hex characters>`. At least one is required. |
| `debug` | bool | `false` | no | Log the SHA-256 hash of an unknown key. The plaintext key is never logged. |
| `debugResponse` | bool | `false` | no | On an unknown key, return its SHA-256 hash in `X-API-Key-SHA256` as `sha256:<64 hex characters>`. On a missing key header, return `WWW-Authenticate: ApiKey header="<headerName>"`. |

The hash prefix is lowercase `sha256:`. The 64 hex characters may be lowercase or uppercase. Plaintext keys, other prefixes, truncated hashes, and malformed hex fail at startup. Keys are case-sensitive exact strings; `Key` and `key` are different keys.

`debug` and `debugResponse` are independent onboarding aids and both default to `false`. Leave both disabled in production; see [Debug mode](#debug-mode).

The middleware rejects a key header longer than **512 bytes**. Real keys are 32 characters by default, so the limit is generous. Traefik's own HTTP header limits still apply.

## Example request

```sh
curl -i https://api.example.com/api/resource \
  -H 'X-API-Key: 7xK9mP2qR8vN4wY6aB3cD5eF1gH0jL2z'
```

Valid key:

```http
HTTP/1.1 200 OK
```

Missing, empty, oversized, or unknown key:

```http
HTTP/1.1 401 Unauthorized
Content-Type: text/plain; charset=utf-8

Unauthorized
```

The error response deliberately does not say which check failed.

When `debugResponse: true` and the key is unknown (not missing, empty, repeated, or oversized), the same `401` response also carries the hash of the submitted key:

```http
X-API-Key-SHA256: sha256:ba4cdb383331d73c4ec7326630e65476f7a964591d84a12b464a4081faaacd56
```

The value is exactly the form accepted in `keys`. The body stays `Unauthorized`.

When `debugResponse: true` and the request does not send the key header at all, the `401` names the expected header:

```http
WWW-Authenticate: ApiKey header="X-API-Key"
```

For a custom `headerName`, the configured name appears in the challenge, e.g. `WWW-Authenticate: ApiKey header="X-Custom-Key"`. The challenge is not sent for empty, repeated, oversized, or unknown keys, and never when `debugResponse` is `false`.

## Generating an API key

Use a cryptographically secure random source. The recommended format is 32 alphanumeric characters:

```sh
LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32; echo
```

Or with Python:

```sh
python3 -c 'import secrets, string; print("".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(32)))'
```

32 characters from a 62-character alphabet give approximately **190 bits** of entropy. Do not use human-memorable strings, UUIDs with a small random part, or values from a password manager's password generator unless it is configured for high entropy.

## Generating the SHA-256 hash

The hash must be computed over the exact bytes of the key, without a trailing newline.

Linux:

```sh
KEY='7xK9mP2qR8vN4wY6aB3cD5eF1gH0jL2z'
printf '%s' "$KEY" | sha256sum | awk '{print "sha256:" $1}'
```

macOS:

```sh
KEY='7xK9mP2qR8vN4wY6aB3cD5eF1gH0jL2z'
printf '%s' "$KEY" | shasum -a 256 | awk '{print "sha256:" $1}'
```

PowerShell:

```powershell
$key = '7xK9mP2qR8vN4wY6aB3cD5eF1gH0jL2z'
$sha = [Security.Cryptography.SHA256]::Create()
'sha256:' + (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($key)) | ForEach-Object { $_.ToString('x2') }) -join '')
```

The result looks like this:

```text
sha256:ba4cdb383331d73c4ec7326630e65476f7a964591d84a12b464a4081faaacd56
```

Verify it with the same command you used to generate it. A newline in the input changes the hash.

## GitOps example

A typical layout:

```text
apps/api/
├── middleware.yaml
├── ingressroute.yaml
└── kustomization.yaml
```

`middleware.yaml` contains only hashes:

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: hashed-apikey-auth
spec:
  plugin:
    hashedapikey:
      headerName: X-API-Key
      debug: false
      keys:
        - "sha256:8d9351ba802199f44187dbbb7d5c7e75ffdda7297b1a0708abc4a82023a8a4f4"
        - "sha256:ba4cdb383331d73c4ec7326630e65476f7a964591d84a12b464a4081faaacd56"
```

The workflow:

1. Generate a key on a trusted machine.
2. Compute its SHA-256 hash.
3. Add the hash to `keys` in Git and open a pull request.
4. Merge; Argo CD, Flux, or your pipeline applies the change.
5. Deliver the plaintext key to the client through your secret channel.

The plaintext key never enters Git, the Helm values, or the Kubernetes manifest.

## Rotation and revocation

The middleware is stateless, so rotation is just a configuration change.

**Rotate without downtime:**

1. Generate the new key and hash.
2. Add the new hash to `keys` while the old hash is still present.
3. Apply the configuration.
4. Distribute the new key to clients.
5. Remove the old hash.
6. Apply the configuration again.

**Revoke a key:**

1. Remove its hash from `keys`.
2. Apply the configuration.

The next request with that key gets `401`. There is no revocation list, no cache, and no restart.

Because every key is just a hash in a list, there is no key ID. If several clients share a key, revoking it affects all of them. Use one key per client if you need independent revocation.

## Debug mode

Two independent options help onboard a new client without ever seeing the plaintext key:

| Option | On an unknown key |
| :--- | :--- |
| `debug: true` | Logs `WARN Unknown API key SHA256: <hex>` on the server. |
| `debugResponse: true` | Sets `X-API-Key-SHA256: sha256:<hex>` on the response; if the key header is missing, sets `WWW-Authenticate: ApiKey header="<headerName>"`. |

Enable either, both, or neither:

```yaml
http:
  middlewares:
    hashed-apikey-auth:
      plugin:
        hashedapikey:
          headerName: X-API-Key
          debug: true
          debugResponse: true
          keys:
            - "sha256:..."
```

With both enabled, an unknown key produces a response whose body stays generic and whose header carries the hash in config format:

```http
HTTP/1.1 401 Unauthorized
Content-Type: text/plain; charset=utf-8
X-API-Key-SHA256: sha256:ba4cdb383331d73c4ec7326630e65476f7a964591d84a12b464a4081faaacd56

Unauthorized
```

And a log line on the server:

```text
WARN Unknown API key SHA256: ba4cdb383331d73c4ec7326630e65476f7a964591d84a12b464a4081faaacd56
```

Copy the value of `X-API-Key-SHA256` (or the hash from the log) into `keys`, deploy, and the client is authorized. The header value is exactly what `keys` expects, including the `sha256:` prefix. Clients that do not know the header can ignore it.

When `debugResponse` is enabled and the client sends no key header at all, the `401` response carries a hint instead of a hash:

```http
HTTP/1.1 401 Unauthorized
Content-Type: text/plain; charset=utf-8
WWW-Authenticate: ApiKey header="X-API-Key"

Unauthorized
```

The hash in the log and response header applies **only** to an unknown, non-empty, non-oversized key in a single header. They never fire for valid keys, missing headers, empty headers, repeated headers, or oversized headers. The `WWW-Authenticate` challenge applies **only** to a completely missing key header when `debugResponse: true`; it is not sent for empty, repeated, oversized, or unknown keys. No debug option ever exposes the plaintext key or any configured hash. Disable both in production: the hash of a caller's own key is not a secret to that caller, but it creates a correlation signal in logs and proxies.

## Security model and limitations

This middleware is intentionally small. Understand what it does and does not protect against.

**What it protects**

- Plaintext API keys are not stored in Git or in the Traefik configuration.
- A leaked configuration or repository does not directly reveal the keys, provided the keys have high entropy.
- Hash comparison is constant-time with respect to the digest bytes.
- Missing, empty, repeated, and oversized headers are rejected.
- Invalid configuration fails at startup instead of silently accepting or rejecting everything.
- Error responses and logs do not contain plaintext keys.

**What it does not protect**

- **HTTPS is assumed.** The key travels in a header. Terminate TLS at Traefik or in front of it and redirect plain HTTP. The plugin does not enforce TLS.
- **SHA-256 is not a password hash.** It is a verifier for high-entropy random keys. If you use a weak or human-chosen key, an attacker who obtains the hash can brute-force it offline.
- **A key is a bearer token.** Anyone who has it can use it. There is no challenge-response, nonce, replay protection, or client binding.
- **No per-key identity.** All valid keys are equivalent. There are no roles, scopes, users, or audit trails.
- **No rate limiting.** Online guessing is limited only by your infrastructure. Add rate limiting at Traefik or upstream if you need it.
- **No DoS protection.** The check is deliberately cheap: SHA-256, not a password KDF, so each request costs about the same as the HTTP handling around it and the plugin is not an amplification vector. An attacker can still flood the route; `debug: true` adds a log line per unknown key, so keep it off in production. Add rate limiting at Traefik or upstream.
- **No key expiry.** Rotation and revocation are manual configuration changes.
- **The header is forwarded to the backend.** If the backend or an intermediate proxy logs headers, the plaintext key may end up in those logs. Traefik access logs do not include request headers by default, but check your configuration. Do not put API keys in URLs or query strings.
- **The hash list is visible to anyone who can read the configuration.** Treat the repository and the Traefik configuration as sensitive. A hash does not reveal a high-entropy key, but it does reveal that a key exists.
- **Git history is forever.** If a plaintext key was ever committed, rotate it; deleting it from the current file does not remove it from history. Hashes in history are harmless for high-entropy keys, but the key itself is not.
- **Debug mode is for onboarding.** `debug` intentionally logs and `debugResponse` intentionally returns the hash of unknown keys. Turn both off when you are done.
- **Debug responses change the uniform 401.** With `debugResponse: true`, an unknown key gets its own SHA-256 hash in the `X-API-Key-SHA256` header, and a request without the key header gets a `WWW-Authenticate` challenge naming the configured header. That hash is computable by the caller anyway, but proxies, caches, or access logs may record the headers. It also makes an unknown-key rejection distinguishable from a malformed-header rejection.

If you need user accounts, scopes, short-lived tokens, or a central authorization service, this is the wrong tool. That is the point.

## Development

```sh
go test ./...
go vet ./...
gofmt -l .
```

The plugin has no external Go dependencies.

The test suite covers valid and invalid keys, missing and empty headers, multiple configured keys, unknown keys, malformed hashes, wrong prefixes, oversized headers, repeated headers, custom header names, uppercase hex, and debug logging, response hash headers, and the missing-header `WWW-Authenticate` challenge on and off.

### Docker Compose integration test

[`compose.test.yml`](compose.test.yml) starts Traefik v3.8.3 and `traefik/whoami` with this repository mounted read-only as a local plugin at `/plugins-local/src/github.com/yasuoiwakura/traefik-middleware-that-time-i-was-reborn-as-a-hashed-apikey`. It tests the current working tree directly; no clone or catalog entry is needed.

Run the automated smoke tests:

```sh
docker compose -f compose.test.yml up --abort-on-container-exit --exit-code-from smoke
docker compose -f compose.test.yml down
```

`test/smoke.sh` runs in a `curl` container against four routers, one per combination of `debug` and `debugResponse`:

| Router | `debug` | `debugResponse` |
| --- | --- | --- |
| `/strict` | off | off |
| `/debug` | on | off |
| `/response` | off | on |
| `/both` | on | on |

For every router it checks an unknown key (exact `X-API-Key-SHA256` header and log line present exactly when the matching option is enabled), a valid key (200, header forwarded, no hash header, no log), and malformed headers (missing, empty, repeated, oversized: generic 401, no hash header, no log). On the `debugResponse` routers, a missing key additionally returns the exact `WWW-Authenticate: ApiKey header="X-API-Key"` challenge; empty, repeated, and oversized headers never return it. It also checks that the Traefik log never contains plaintext keys or the valid key's hash. The public test key `test-key` (`sha256:62af8704764faf8ea82fc61ce9c4c3908b6cb97d463a634e9e587d7c885db0ef`) is defined in `test/traefik/dynamic.yml`; do not use it anywhere else.

For manual testing, keep the stack running:

```sh
docker compose -f compose.test.yml up -d traefik whoami
curl -i -H 'X-API-Key: test-key' http://localhost:8088/strict
curl -i -H 'X-API-Key: wrong-key' http://localhost:8088/debug
docker compose -f compose.test.yml exec traefik cat /logs/traefik.log
docker compose -f compose.test.yml down
```

An unknown key on `/debug` returns `401`, sets no hash header (because `debugResponse` is off there), and logs `WARN Unknown API key SHA256: 5e179de47cd13ded21b125506a6b3a92922a9dcec651c7454f2e4c7012c98806` (visible via the shared `/logs` volume, the Traefik log file). The same key on `/both` additionally returns `X-API-Key-SHA256: sha256:5e179de47cd13ded21b125506a6b3a92922a9dcec651c7454f2e4c7012c98806`. A request without the header to `/response` or `/both` returns `WWW-Authenticate: ApiKey header="X-API-Key"`.

## Attribution

This project was inspired by [dtomlinson91/traefik-api-key-middleware](https://github.com/dtomlinson91/traefik-api-key-middleware) (ISC). It is an independent rewrite: the plaintext key comparison was replaced with SHA-256 hash verification, the feature set was reduced to one header and one hash format, and the response was changed to `401`. No source code from the original project remains.

See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for the original license.

## License

MIT. See [`LICENSE`](LICENSE).
