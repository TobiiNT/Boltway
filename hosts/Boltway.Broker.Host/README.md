# Boltway.Broker.Host

The credential broker as a process. A client that holds only an access token from a Boltway
authorization server asks it for a GitHub App installation token, and gets one narrowed to exactly
the repositories and permissions it asked for, if a rule the deployment wrote allows them. The
design is [`docs/decisions/credential-broker-2026-12.md`](../../docs/decisions/credential-broker-2026-12.md);
the requirements are `spec/REQUIREMENTS.md` §13, `S-71` to `S-84`; what is built and what is not is
[`docs/CAPABILITIES.md`](../../docs/CAPABILITIES.md).

**Not built yet:** approvals (a request a rule marks `approve` is refused with
`403 approval_not_available`, and there is no `approval_status` tool).

## The image

`ghcr.io/<owner>/boltway-broker`, built from `Dockerfile` beside this file by the same CI job and
matrix that build the authorization server and the admin BFF, with the same tags: the commit's sha,
`b<number>`, and `latest` from `main`. A pull request builds it without pushing. Pin the sha rather
than `latest` in anything a person is not editing by hand.

It listens on 8080 and runs as **uid 1654**, the base image's `app` user. That number is the one a
deployment needs: a secret file is refused unless only its owner can read it, so each file in
`SECRET_DIRECTORY` is owned by 1654 with mode `0400` or `0600`. A file owned by root cannot be read
by the broker, and one its group or others can read is refused (`FileSecretSource`). Mounting the
directory read-only is fine; the broker never writes to it.

```sh
install -d -m 0700 -o 1654 -g 1654 ./secrets
install -m 0400 -o 1654 -g 1654 github-app.pem ./secrets/github-app-key

docker run --rm -p 8080:8080 \
  -e AUTHORIZATION_SERVER=https://auth.example.com \
  -e RESOURCE=https://broker.example.com \
  -e RULE_FILE=/etc/broker/rules.json \
  -e SECRET_DIRECTORY=/run/secrets \
  -e GITHUB_APP_ID=12345 \
  -e GITHUB_APP_INSTALLATION_ID=67890 \
  -e GITHUB_APP_PRIVATE_KEY_SECRET=github-app-key \
  -v "$PWD/rules.json:/etc/broker/rules.json:ro" \
  -v "$PWD/secrets:/run/secrets:ro" \
  ghcr.io/<owner>/boltway-broker:<sha>
```

Every setting problem is printed together and the container exits before it binds the port. With
the settings right, the host still fetches the authorization server's signing keys before it
starts, so an issuer it cannot reach is a failed start too. `/health` answers `{"status":"ok"}`, or
`{"status":"locked"}` while the emergency lock is on, both with `200`, and backs the image's
`HEALTHCHECK`; it does not report `BUILD_SHA` or `BUILD_NUMBER` yet, which the image carries in its
environment only.

## Settings

Read from configuration, so from environment variables in a container. Every problem is reported
together, in one exception, before a port is bound; a setting is named by the variable below rather
than by the option it fills. `BrokerHost.cs` holds the same list for the code.

| Variable | Required | Example | What it is |
|---|---|---|---|
| `AUTHORIZATION_SERVER` | yes | `https://auth.example.com` | The issuer whose tokens are accepted. Its signing keys are fetched from its discovery document at startup, and the host does not start without them |
| `RESOURCE` | yes | `https://broker.example.com` | This broker's resource identifier: the `aud` a token must carry. Register it on the authorization server as a resource clients may ask for |
| `RULE_FILE` | yes | `/etc/broker/rules.json` | The rule file, read once at startup. A file that does not load is a failed start, never an empty rule set |
| `SECRET_DIRECTORY` | yes | `/run/secrets` | The directory secrets are read from, one file per secret, named by its id. Must exist at startup. On Unix, a file its group or other users can access is refused |
| `GITHUB_APP_ID` | yes | `12345` | The GitHub App's numeric ID: the JWT's `iss`. Digits only |
| `GITHUB_APP_INSTALLATION_ID` | yes | `67890` | The installation tokens are minted for. Digits only, because it is a segment of the URL posted to |
| `GITHUB_APP_PRIVATE_KEY_SECRET` | yes | `github-app-key` | The App's private key's secret id: a file name in `SECRET_DIRECTORY`, checked against the file source's rules at startup. The file is read on every mint, never cached, so replacing it takes effect on the next request |
| `GITHUB_API_URL` | no | `https://github.example.com/api/v3` | The REST API's base URL. `https://api.github.com` unless set; a GitHub Enterprise Server sets its own (GitHub documents `https://HOST/api/v3`; documentation, not measured). `https` only, no query |
| `GITHUB_APP_JWT_LIFETIME_SECONDS` | no | `300` | How long the App's JWT lives. 300 unless set, at most 600, the ten minutes GitHub documents accepting (documentation, not measured) |
| `EMERGENCY_LOCK` | no | `true` | The emergency lock, below. `true` refuses every call; `false`, empty or unset leaves the broker open. Any other value is a failed start rather than either answer, because an operator who wrote `yes` meant to lock |

The private key is the PEM file GitHub hands out for an App. Put it in `SECRET_DIRECTORY` readable by
the broker's user only (`chmod 600`); Docker and Compose secrets mounted at `/run/secrets` fit as
they are. A key that is not PEM-encoded RSA is refused on the mint that reads it, with `500` and a
log line naming the secret's id, never its content.

## The route

```
POST /v1/github/token
Authorization: Bearer <access token for RESOURCE, from AUTHORIZATION_SERVER>
{"repositories": ["service-a"], "permissions": {"contents": "read"}}
```

```
200 OK
Cache-Control: no-store
{"token": "...", "expires_at": "2026-12-04T13:00:00Z",
 "repositories": ["service-a"], "permissions": {"contents": "read"}}
```

The client is the token's `client_id` claim. The broker sends GitHub exactly the repositories and
permissions in the request, never what the rule would have allowed, and checks GitHub's answer the
same way: a token GitHub describes as covering more, or whose coverage it does not say, is refused
and not handed out. Such a token is not revoked, so it lives at GitHub until it expires.

Every refusal is `{"error", "error_description", "rule_id"}`, `rule_id` only where a rule decided:

| Status | `error` | Why |
|---|---|---|
| `400` | `invalid_request` | The body is not exactly `repositories` (strings) and `permissions` (`read`, `write` or `admin`) |
| `403` | `no_client_id` | The token carries no `client_id` claim |
| `403` | `no_rule_for_client`, `not_covered_by_one_rule`, `empty_request`, `denied_by_rule`, `denied_by_unless` | The rules refuse it |
| `403` | `approval_not_available` | A rule requires a person's approval, and approval is not built |
| `413` | `request_too_large` | The body is over 64 KiB |
| `500` | `secret_unavailable`, `signing_key_invalid` | The App's key could not be read or used; the log says which and why |
| `502` | `upstream_refused`, `upstream_redirected`, `upstream_too_large`, `upstream_timeout`, `upstream_unreachable`, `upstream_malformed`, `upstream_wider_than_requested` | GitHub did not answer with a token covering exactly what was asked. The status GitHub sent is named; its body never is |
| `503` | `upstream_rate_limited` | This instance's own outbound budget for GitHub is spent; `Retry-After` says when to try again |
| `423` | `broker_locked` | The emergency lock is on. Answered before the body is read, so a malformed request gets it too |

Every mint, refused by GitHub or not, logs one line with the client, the rule, the requested
repositories and permissions, and the outcome. The token is never in it.

## The MCP endpoint

`/mcp` is a Streamable HTTP MCP endpoint behind the same token check as the route: no token, or a
token for another resource or from another issuer, is `401` with the same challenge. Two tools, with
English descriptions a model reads:

| Tool | Arguments | What it does |
|---|---|---|
| `github_token` | `repositories`, `permissions`, as in the route's body | The route's request through the same code: the same client (the token's `client_id`), the same decision, the same mint, the same log lines. The result is the route's `200` body. A refusal is a tool error whose text carries the route's code as `ToolError [code]` and its sentence, with `rule_id: <id>` where a rule decided; an argument other than the two is `invalid_request`, as a member other than the two is on the route |
| `list_rules` | none | The rules that name the calling client, by id: effect, repositories, permissions and `unless`, as the rule file says them. Another client's rules are never listed. An empty list means every request from this client is refused |

There is no `approval_status`: approvals are not built, so there is no approval id it could report
on. It lands with them.

At `Trace`, the MCP SDK logs every message it sends whole, and the message `github_token` sends is
the token (measured 2026-12-04, ModelContextProtocol 2.2.0). The broker therefore keeps every
`ModelContextProtocol*` log category out of `Trace`, whatever the logging configuration asks for. It
only ever raises a level: a configuration logging `Warning` and up gets `Warning` and up from the SDK
too. The rest of the host logs at whatever level it is set to.

## The emergency lock

`EMERGENCY_LOCK=true` and a restart make the broker refuse every call until it is set back and
restarted: `POST /v1/github/token` answers `423 broker_locked`, and every MCP tool, `list_rules`
included, is a tool error `ToolError [broker_locked]` with the same sentence. MCP's own `initialize`
and `tools/list` still answer; they mint nothing. Nothing is decided,
nothing is minted, and GitHub is asked nothing. The token check still comes first, so a caller
without a valid token gets the same `401` as from an open broker. `/health` says
`{"status":"locked"}`, and every refused call logs one `Warning`, event `BrokerLocked` (302):

```
Broker locked: refused POST /v1/github/token for client <client_id>; the emergency lock is on (broker_locked).
```

It is a setting rather than an endpoint on purpose: whoever can change the broker's settings can
lock it, and nobody who can only reach it can unlock it. It stops what the broker answers, not what
it already handed out: a token minted before the lock lives at GitHub until it expires. Disabling
one client at the authorization server stops that client within one access-token lifetime without
locking everyone else.

**Approvals, when they land, are covered by where the lock sits.** It is a convention on the group
of routes that answer clients and a filter on every MCP tool call, not a check inside the mint path,
so a pending approval a client asks about or an approver answers is refused through the same two
doors. `EmergencyLockTests` reads the routing table and the tool listing rather than a list of names,
so a route mapped outside that group fails it.

## Outbound calls

Both outbound calls, the signing keys at startup and the mint, go through the library's guarded
transport with its defaults: no redirect followed, private and special-use addresses refused, the
connection pinned to the address that was checked, 5 seconds to connect and 10 for the whole
exchange, and at most 600 requests a minute to one host from one instance, with a 30 second back-off
after that. None of these is a setting of this host yet. An authorization server or a GitHub
Enterprise Server reachable only at a private address is refused; reach it by a public name.

The mint has its own budget, separate from the key fetch's, so a burst of mints cannot starve the
key refresh every request is checked with. Both budgets are per process: two replicas spend twice.
