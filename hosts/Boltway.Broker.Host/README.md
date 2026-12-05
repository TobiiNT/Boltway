# Boltway.Broker.Host

The credential broker as a process. A client that holds only an access token from a Boltway
authorization server asks it for a GitHub App installation token, and gets one narrowed to exactly
the repositories and permissions it asked for, if a rule the deployment wrote allows them. The
design is [`docs/decisions/credential-broker-2026-12.md`](../../docs/decisions/credential-broker-2026-12.md);
the requirements are `spec/REQUIREMENTS.md` §13, `S-71` to `S-84`; what is built and what is not is
[`docs/CAPABILITIES.md`](../../docs/CAPABILITIES.md).

A request a rule marks `approve` waits for a person to sign it with a passkey (*Approvals*, below).
**Measured with software authenticators and fixed vectors only**: no real phone, security key or
browser has been through the approval or enrolment pages.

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
| `APPROVAL_ORIGIN` | for approvals | `https://broker.example.com` | The broker's origin as a browser writes it: lower-case, no path, no default port. Setting any `APPROVAL_*` turns approvals on, and then this and `APPROVAL_SIGN_IN_CLIENT_ID` are required. A rule file with an `approve` rule and approvals off is a failed start |
| `APPROVAL_RP_ID` | no | `example.com` | The WebAuthn RP ID: the origin's host unless set, else that host or a parent of it. Every passkey is bound to it, so changing it strands them all |
| `APPROVAL_SIGN_IN_CLIENT_ID` | for approvals | `broker-approvals` | The client an approver signs in through at `AUTHORIZATION_SERVER`. Register it there as a public client (PKCE, no secret) with the `openid` scope and the redirect URI `APPROVAL_ORIGIN` + `/sign-in/callback` |
| `APPROVAL_AUTHORIZATION_ENDPOINT` | no | `https://auth.example.com/authorize` | The issuer followed by `/authorize` unless set |
| `APPROVAL_TOKEN_ENDPOINT` | no | `https://auth.example.com/token` | The issuer followed by `/token` unless set |
| `PASSKEY_FILE` | for approvals | `/var/lib/broker/passkeys.json` | Where enrolled passkeys and enrolment links are kept, read and written by the server and by the passkey commands. Its directory must exist; the file is created readable by its owner only. Unlike `SECRET_DIRECTORY`, it must be writable. Not read when a passkey store is registered before the host |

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
| `202` | (none) | A rule requires a person's approval: `{"approval_id", "status": "pending", "approval_url", "expires_at", "rule_id"}`. Not a refusal; *Approvals*, below |
| `403` | `approval_not_available` | A rule requires a person's approval and approvals are not configured. Reached only from a rule source that skips the startup check, which the file source does not |
| `403` | `approval_without_approvers` | An `approve` rule names nobody who may approve. Again only from a replaced rule source |
| `429` | `too_many_pending_approvals` | The client already has ten requests waiting for a person; `Retry-After` says when to try again |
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
| `list_rules` | none | The rules that name the calling client, by id: effect, repositories, permissions and `unless`, as the rule file says them; who may approve is not listed. Another client's rules are never listed. An empty list means every request from this client is refused |
| `approval_status` | `approval_id` | Listed only with approvals on. For a request `github_token` was told needs approval (a tool error `ToolError [approval_required]` carrying `approval_id`, the page's address, the expiry and `rule_id`): `{"status": "pending", ...}` while nobody has signed it, then `{"status": "minted", "token": {...}}` once, minted then; after that `already_collected`. Another client's approval id is `approval_of_another_client` |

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

**Approvals are covered by where the lock sits.** It is a convention on the group of routes that
answer clients and a filter on every MCP tool call, not a check inside the mint path, so the
approval and passkey pages, the sign-in callback, the pickup route and `approval_status` are all
refused through the same two doors; the browser pages answer `423` before any sign-in.
`EmergencyLockTests` reads the routing table and the tool listing rather than a list of names, so a
route mapped outside that group fails it. A request held before the lock cannot be collected while
it is on, and expires on its own clock.

## Approvals

A rule with `"effect": "approve"` names who may approve what it covers, by their `sub` at
`AUTHORIZATION_SERVER`. It gives nothing by itself: a request at or above its levels waits for a
person, and one below them is refused unless an `allow` rule covers it, so a lower level an agent may
have without asking is an `allow` rule of its own.

```json
{"id": "client-a-admin-needs-a-person", "client_id": "client-a", "effect": "approve",
 "repositories": ["service-a"], "permissions": {"administration": "write"},
 "approvers": ["approver-1", "approver-2"]}
```

1. The client's request answers `202` with an `approval_id` and the page's address, and the request
   is held, exactly as asked, for ten minutes. `IApprovalNotifier` is told who may approve it and
   where; the default writes one `Information` line (event 305). Nothing it hears back counts.
2. An approver opens `/approve/{id}`. With no sign-in at the broker the page sends them to the
   authorization server, and back to `/sign-in/callback`, which takes the `state` once and refuses an
   ID token by the check it fails, each its own code: `sign_in_nonce_mismatch`,
   `sign_in_audience_mismatch` (issued for another client), `sign_in_issuer_mismatch`,
   `sign_in_signature_invalid`, `sign_in_token_expired`, `sign_in_token_type_invalid` (a token of
   another kind), and `sign_in_state_unknown` for a `state` already used, never issued or over ten
   minutes old. The page shows the client, the rule, every repository and permission, and the
   expiry.
3. They sign with a passkey. The challenge is single-use, at most three minutes old, and made of
   random bytes and the request's SHA-256. The broker checks the type, the challenge, the origin,
   the RP ID, user presence and verification, the signature (ES256 or RS256), a counter that must
   advance where the passkey keeps one, that the passkey is enrolled to the signed-in person, and
   that the rule names that person. Each failure is its own `error` code on the page.
4. The client collects: `POST /v1/approvals/{id}/token` with its bearer, or `approval_status`. While
   nobody has signed, that is the same `202`; once signed, the broker mints exactly the stored
   request and answers the route's `200` body, once. Then `410 already_collected`; after the
   lifetime, `410 approval_expired` with nothing minted; for any client but the one that asked,
   `403 approval_of_another_client`. A pickup that mints nothing, because GitHub refused, the client
   hung up or something on the way threw, leaves the request approved, and the client may collect
   again until it expires; while one pickup is under way another is `409 collection_in_progress`.

What is minted is the request as it was held. Its rule and that rule's `approvers` are read once,
when the request is held, and kept with it: the approval page checks the signer against that list,
and the pickup mints the stored request without asking the rule source again. A rule file edited
after that, or an `IBrokerRuleSource` a library host replaces at run time, reaches the next request
and not one already held, which expires within its ten minutes.

The browser's calls are refused `403 cross_origin_request` unless their `Origin` is
`APPROVAL_ORIGIN`, and `401 not_signed_in` without a sign-in; the pages are `no-store` and refuse to
be framed. A sign-in lasts ten minutes. Every decision logs one line (event 303) with the approval
id, the client, the rule, the approver and the outcome code, and the mint line carries the approval
id. ASP.NET Core's request lines are kept out of `Information` in this host, because the callback's
address carries the authorization code and state.

### Passkeys

There is no page that enrols a person's first passkey: a page that did would let whoever holds
their session enrol a passkey of its own and approve itself. The first one comes from the host:

```sh
docker exec <container> dotnet Boltway.Broker.Host.dll enrol-passkey approver-1
# Enrolment link for approver-1, valid until 2026-12-04T13:15:00 UTC, usable once:
# https://broker.example.com/passkeys/add?invitation=...
```

The person opens the link, signs in as `approver-1` (a link opened by anybody else enrols nothing),
and creates a passkey. The link's expiry is checked again when the passkey is stored, so a link that
expires while the passkey is being made enrols nothing (`invitation_expired`). The file keeps only the code's SHA-256. A later passkey is added on
`/passkeys/add` by signing with one they already have. `list-passkeys` prints every passkey's id,
person and date; `remove-passkey <id>` removes one. The commands read `PASSKEY_FILE` and
`APPROVAL_ORIGIN` and write the file the running server reads on every approval, so nothing needs a
restart. Exit codes: 0 done, 1 refused, 2 a usage mistake.

## Outbound calls

Both outbound calls, the signing keys at startup and the mint, go through the library's guarded
transport with its defaults: no redirect followed, private and special-use addresses refused, the
connection pinned to the address that was checked, 5 seconds to connect and 10 for the whole
exchange, and at most 600 requests a minute to one host from one instance, with a 30 second back-off
after that. None of these is a setting of this host yet. An authorization server or a GitHub
Enterprise Server reachable only at a private address is refused; reach it by a public name.

The mint has its own budget, separate from the key fetch's, so a burst of mints cannot starve the
key refresh every request is checked with. Both budgets are per process: two replicas spend twice.
