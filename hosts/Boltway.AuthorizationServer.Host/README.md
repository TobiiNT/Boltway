# Boltway.AuthorizationServer.Host

A deployable authorization server. Everything it needs arrives as configuration, so one image
serves every deployment and what differs between them is a secret rather than a build.

The two hosts in [`samples/`](../../samples/) exist to be read; each `DEV:` block in them is a
sentence about what a deployment does instead. **This is that.**

## It refuses to start rather than starting wrong

A server that comes up with a freshly generated signing key looks healthy, passes its probe,
is sent traffic, and issues tokens no resource server can verify. The user is told to sign in
again - forever, for a problem signing in cannot fix, in a session that worked a minute ago.

So every required setting is checked before the host binds a port, and there is no in-memory
store option: that would let a misconfigured deployment start and lose every grant on the next
scale event, which is a data-loss bug wearing a default's clothing.

## Configuration

| | |
| --- | --- |
| `ISSUER` | **required.** The public https URL. Every token carries it as `iss` and every resource server compares it ordinally - changing it invalidates everything outstanding. |
| `FORWARDED_HOPS` | How many proxies stand in front, for `X-Forwarded-For`. `1` if unset; behind a CDN *and* a reverse proxy it is `2`. A value that does not parse is refused rather than clamped - see below, because getting it wrong is silent. |
| `SIGNING_KEYS` | **required.** The JSON key ring. See below. |
| `REFRESH_TOKEN_DERIVATION_KEY` | **required.** 32 random bytes, base64. Every refresh token is derived from it, so a value that differs between restarts or replicas silently breaks all of them. |
| `RESOURCES` | **required.** `{"https://connector.example.com/mcp":{"name":"…","scopes":"docs:read docs:write email"}}`. The URL is the audience, compared byte for byte. Add `email` to a resource's scopes to release the caller's address to it - see below. An entry may carry `"allowedRoles":"role-a role-b"`, space separated: an account must hold one of them to obtain a token for that resource, whichever client asks - see *Who may use a client or a resource* below. An entry may also carry `"aliases":"https://api.example.com/mcp"`, space separated: further URLs a client may name for that resource, each a path on its origin (under the entry's own path when it has one), resolved to the entry - see *A resource named by a path under it* below. |
| `CLIENTS` | Clients registered by hand: `{"<client_id>":{"name":"…","redirectUris":"https://app.example.com/signin-oidc","secretSha256":"…"}}`. Optional - a client identifying itself by a metadata URL needs no entry. **This is where the admin UI is registered**, and where a resource server that calls `/introspect` (`"introspectionOnly":true`) or a service account (`"owner":"<subject>"`, `"scopes":"…"`) is. A browser application with no secret and only `https` redirect URIs may carry `"redirectProvesIdentity":true`, so that with `REMEMBER_CONSENT` it is not asked to consent on every authorization - refused at startup on anything else. A relying party that reads the address from the ID token and never calls `/userinfo` - an identity-aware proxy is the usual one - may carry `"idTokenCarriesEmail":true`, so that its ID token holds `email` and `email_verified` when `email` is granted; refused at startup on a service account and on an entry with no redirect URI. The same browser application should also carry `"refreshTokenExpiryIsFixed":true`: OAuth 2.1 -18 §9.3.2 forbids a browser-based application's rotated refresh token from outliving the first one, and without it each rotation starts a fresh `REFRESH_TOKEN_LIFETIME` - refused at startup on a service account, which is issued no refresh token. `secretSha256` is base64 of SHA-256 of the secret, so it is not itself a credential; mint the pair with `new-client-secret`. Any entry but an introspection-only one may carry `"allowedRoles":"role-a role-b"`, the roles whose accounts may sign in to it at all, or whose account a service account may act as. See below, and *Who may use a client or a resource*. |
| `FEDERATED_CLIENTS` | Federated client credentials, **off unless set.** `{"<client_id>":{"issuers":[{"issuer":"https://issuer.example.com","jwksUri":"https://issuer.example.com/jwks","claims":{"sub":"…"},"allowedValuesClaim":"environment","allowedValues":["production"]}]}}`. A service account presents a short-lived token from one of its issuers at `/token` instead of a secret. Every issuer needs at least one claim constraint; matching is exact. A `CLIENTS` entry named here without `secretSha256` becomes federation-only. Read strictly - an unknown member is refused. See below. |
| `FEDERATED_AUDIENCE` | Optional, read only with `FEDERATED_CLIENTS`. The exact `aud` a federated token must carry, and nothing beside it. `ISSUER` if unset. |
| `FEDERATED_MAX_TOKEN_LIFETIME` | Optional, read only with `FEDERATED_CLIENTS`. `10m` if unset, at most `1h`. Same spelling as the other durations. A federated token whose `exp - iat`, or whose remaining time, exceeds it is refused. |
| `FEDERATED_ALGORITHMS` | Optional, read only with `FEDERATED_CLIENTS`. Space separated, replacing the default `RS256 ES256`; asymmetric only - `none` and every `HS*` are refused at startup. |
| `DATABASE_URL` | Postgres. A `postgres://` URL is accepted and converted. GSS encryption is not attempted unless a key/value string or `PGGSSENCMODE` names a mode - this image has no Kerberos library to attempt it with. |
| `SQLITE_PATH` | A file. **Development only** - see below. One of these two is required. |
| `SCOPE_DESCRIPTIONS` | `{"docs:read":"Read the knowledge base."}` - shown verbatim on the consent page. |
| `SEED_ROLES` | `{"member":{"name":"Member","permissions":"docs_read"}}` - the roles a deployment declares. Created **only** by the `migrate` command, create-if-absent: a deploy over a live directory changes no role anybody has since edited. Set and defining nothing is refused. |
| `DEFAULT_ROLES` | Role ids, space separated, held by an account created without one. Unset, such an account holds none. Every id must be one the realm defines - `migrate` checks that after seeding, so a typo fails a deploy rather than the first account creation. Set and naming nothing is refused. |
| `ACCESS_TOKEN_LIFETIME` | `30m` if unset. A count and a unit - `30s`, `15m`, `24h`, `30d` - and anything else is refused, because `TimeSpan.Parse` reads a bare `30` as thirty *days*. Validated against the library's own floor and ceiling. |
| `REFRESH_TOKEN_LIFETIME` | `30d` if unset. Same spelling. Must exceed the access-token lifetime. |
| `AUTH_CODE_LIFETIME` | `1m` if unset. Same spelling. OAuth 2.1 §4.1.2 recommends 10 minutes as the maximum. |
| `SESSION_REVALIDATION` | `5m` if unset. How stale a signed-in session may be before the cookie handler re-reads the account. Same spelling; zero or less means every request. |
| `REMEMBER_CONSENT` | `true` or `false` (default). Registers `RememberedConsentPolicy`: a consent stands while it covers the scopes and resources asked for. Off, every authorization shows the consent page. Every client that describes itself (CIMD) is public and is still asked every time; this reaches the confidential clients in `CLIENTS` and the public ones marked `redirectProvesIdentity`. |
| `PERSISTENT_SESSIONS` | `true` or `false` (default). Writes the sign-in cookie with an expiry, so the session survives closing the browser - for the cookie handler's lifetime, fourteen days sliding in this image. Off, closing the browser signs the user out, which is what a shared machine needs. |
| `GROUPS_CLAIM` | `true` or `false` (default). Puts every group an account belongs to, directly or through nesting, into its access token as a JSON array of group **names**. Off by default so an upgrade changes no token anybody issues. Over `GROUPS_CLAIM_LIMIT` the token is refused (`invalid_grant`), never shortened. Removing somebody from a group reaches their **next** token: one already issued keeps the group until it expires, up to `ACCESS_TOKEN_LIFETIME`, unless the resource server checks revocation. See *Groups* below. |
| `GROUPS_CLAIM_NAME` | `groups` if unset. The claim's name; a claim this server already writes (`role`, `sub`, …) is refused at startup. |
| `GROUPS_CLAIM_LIMIT` | `100` if unset, between 1 and 1000. The most groups one token may carry, counted after flattening. |
| `GROUPS_CLAIM_IN_ID_TOKEN` | `true` or `false` (default). The ID token carries the claim too, and `claims_supported` names it. For a relying party that reads only the ID token. |
| `REAUTH_FRESHNESS` | `5m` if unset. How recently a user must have authenticated for `prompt=login` and `max_age` to count as satisfied. Same spelling. It has to exceed the time somebody spends on the consent page, which also elapses. |
| `GOOGLE_CLIENT_ID` · `GOOGLE_CLIENT_SECRET` | Optional. Turns on "Sign in with Google". |
| `GOOGLE_SCOPES` | Optional. Scopes asked of Google besides `openid`, space separated, e.g. `email`. The default is `openid` alone; a rule in `EXTERNAL_PROVISION_ROLES` on `hd` needs Google to send `hd`, and a Workspace account's first sign-in with `openid` alone did not match one (measured 2026-12-03, one sign-in). Whether `email` brings it is Google's to say. A value outside RFC 6749 §3.3 refuses startup. |
| `EXTERNAL_UNKNOWN_IDENTITY` | `refuse` (default) or `provision`. See below - the default matters. |
| `EXTERNAL_PROVISION_ROLES` | Optional, and only with `provision`. JSON from scheme to claim to exact value to roles, e.g. `{"google":{"hd":{"example.com":"staff"}}}`: a first sign-in whose upstream asserts that claim value is provisioned with those roles instead of `DEFAULT_ROLES`. Exact and whole, never a suffix; at account creation only, never at a later sign-in. Startup refuses a rule on a scheme with no provider or on a claim the provider never surfaces, and `migrate` one naming an undefined role. Google's `hd` is the Workspace domain managing the account, which an `email` in that domain does not prove. |
| `END_SESSION` | `true` (default) or `false`. Routes `/logout` and publishes `end_session_endpoint`; the two move together. See below. |
| `INTROSPECTION` | `true` or `false` (default). Routes `/introspect` and advertises it, so a resource server can ask whether a token still stands rather than waiting for it to expire. RFC 7662 §2.1 requires the endpoint to be authorized, so this flag on its own gives nobody anything - it needs a `CLIENTS` entry with `introspectionOnly` for the resource server to authenticate as. |
| `REVOCATION` | `true` or `false` (default). Routes `/revoke` and advertises it (RFC 7009). Confidential clients only - `none` is never advertised for it, because an endpoint that accepted an unauthenticated caller would revoke on anyone's say-so. Revoking either token type revokes the grant behind it. |
| `USERINFO` | `true` (default) or `false`. Routes `/userinfo`. It is the one endpoint here that discloses only what the caller's own access token already carries, which is why it is the only surface on by default; the variable exists so a deployment that wants it gone has a way to say so. |
| `ADMIN_API` | `true` or `false` (default). Routes `/admin/*` and advertises `users:read`, `users:write`, `roles:read`, `roles:write` and `groups:members:read`. See below. |
| `ADMIN_ROLES` | **Required when `ADMIN_API=true`** - the host refuses to start without it, naming the variable. The roles whose accounts may hold the administrative scopes, comma or space separated, matched ordinally and exactly. Unset with the admin API on, the answer to "who may administer the directory" is *anyone who can sign in*. Read by [`Boltway.AdminBff`](../Boltway.AdminBff/README.md) too, and the two are kept in step by hand. |
| `ADMIN_MCP` | `true` or `false` (default). Routes `/admin/mcp`: the admin API as MCP tools, on the same resource and the same scopes, so `ADMIN_ROLES` decides who may use them as it decides who may use `/admin/*`. Reads with `users:read` - accounts, roles, service accounts, the audit trail. Writes with `users:write`, only the cheap-to-undo ones - an unprotected role, an account or a service account switched off or on, sessions revoked - and never on an account holding a protected role or on the caller's own. **Refused at startup without `ADMIN_API=true`.** |
| `PROTECTED_ROLES` | Roles a service account's token may neither give nor take away through `PATCH /admin/users/{handle}`, and that the MCP write tools never touch. Comma or space separated. **`ADMIN_ROLES` if unset**, which is the right answer unless some other role also needs guarding. With none at all, every MCP write is refused rather than allowed. |
| `ADMIN_RESOURCE` | An override, not a setting to fill in. The admin API's resource URL is derived as `ISSUER` + `/admin` and registered with the scopes actually served; set this only for the deployment that puts the admin API on its own hostname (§1.4), and set the BFF's copy with it. |
| `SELF_SERVICE` | `true` or `false` (default). Routes `/account/*` and advertises `users:self`. See below. |
| `SELF_SERVICE_PAGES` | `true` or `false` (default). Routes `/me/*` - the browser pages. Advertises nothing; they use the session cookie. See below. |
| `PASSWORD_RECOVERY` | `true` or `false` (default). Routes the reset-by-email flows, `E-39`–`E-44`. **Refused at startup without a sender.** See below. |
| `SMTP_HOST` | Setting it registers the SMTP sender. Unset means this image sends no mail at all. |
| `SMTP_PORT` | 587 by default - submission with STARTTLS. 25 is blocked outbound by most providers; 465 is implicit TLS, which this client does. |
| `SMTP_SECURITY` | `auto` (default), `starttls`, `implicit` or `none`. `auto` reads the port, so a deployment that named its port has already answered this. **`none` sends `SMTP_PASSWORD` in the clear.** See below. |
| `SMTP_USERNAME` · `SMTP_PASSWORD` | Optional, for a server that wants authentication. |
| `SMTP_FROM` | **Required when `SMTP_HOST` is set.** The address mail comes from. |
| `SMTP_FROM_NAME` | Optional display name beside it. |
| `LOG_FORMAT` | `json` (default), `cloud-logging` or `simple`. Anything that is none of the three is refused at startup rather than resolved to the default - see below. |
| `GOOGLE_CLOUD_PROJECT` | Optional, and **read only under `LOG_FORMAT=cloud-logging`**. Adds `logging.googleapis.com/trace` to every line, which is what makes a log entry click through to its request. Omitted rather than guessed when unset. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Optional. Unset means no exporter is created at all. Set, it exports traces, metrics **and logs** - see below. |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | Optional, read by the exporter itself. `grpc` by default; set `http/protobuf` to match an endpoint given to you as an `https://` base URL. |
| `OTEL_EXPORTER_OTLP_HEADERS` | Optional, read by the exporter itself. `Authorization=Basic <base64>` for a gateway that authenticates. **A credential - store it the way you store `SIGNING_KEYS`.** |
| `UI_PRODUCT_NAME` | Optional. Appended to each page's `<title>`. Deliberately not a heading - see below. |
| `UI_STYLESHEETS` | Space-separated absolute paths on this origin. Defaults to `/css/authorization.css`, the sheet in this image; set it to `""` for the bare unstyled pages. |
| `UI_LOGO_PATH` | Optional. An absolute path on this origin, shown above the page. |
| `UI_CSP_NONCE` | `true` adds a per-response nonce to `script-src` and `style-src`. Only needed by a replacement layout with inline script or style; the pages this image serves have neither. |
| `UI_PROVIDERS_FIRST` | `true` puts the federated buttons above the password form. It reorders the markup rather than the stylesheet, so the tab order moves with them. |
| `UI_DEFAULT_LOCALE` | The language the pages are served in when nothing else applies. `en` if unset. **Setting it on its own advertises that language and still serves English words** - it is the translations that supply the words. |
| `UI_TRANSLATIONS_FILE` | Path to a JSON object of culture → key → sentence, the keys being the constants on `InteractionText`. Partial on purpose: anything left out falls back to English one string at a time. Prefer this to the variable - a translation is a document, and it is reviewed in a diff. |
| `UI_TRANSLATIONS` | The same JSON inline, for a deployment with nowhere to mount a file. **Setting this and `UI_TRANSLATIONS_FILE` together is refused at startup**, rather than one of them silently winning. |
| `NOTIFICATION_TEXT_FILE` | Path to a JSON object of property → sentence for the mail this server sends, the keys being the properties of `NotificationText`. Partial per property. One set per deployment rather than one per recipient - [`docs/LOCALIZATION.md`](../../docs/LOCALIZATION.md) says why. |
| `NOTIFICATION_TEXT` | The same JSON inline. **Setting this and `NOTIFICATION_TEXT_FILE` together is refused at startup**, and so is a sentence carrying a placeholder the message does not supply - that one would otherwise surface as a reset mail that silently never arrives. |
| `BUILD_SHA` | The commit the image was built from, baked in by the `Dockerfile`'s build arg and returned by `/health`. Omitted rather than guessed when the image was built without it: a health endpoint inventing a version is worse than one that says it does not know. |
| `BUILD_NUMBER` | The ordered half of `BUILD_SHA` - commits behind it on the first-parent chain. A sha identifies a build and orders nothing, so "prod serves 1230, main built 1234" needs this. A value that is not a whole number is omitted under the same rule. |

### The two account surfaces, and why each is a separate setting

`ADMIN_API` serves `/admin/*` - list, create, patch, reset a password, end somebody's sessions,
anonymise, and read the audit log. `SELF_SERVICE` serves `/account/*`, where a person reaches their
own account and nothing else.

**Both default to off, and both were unreachable before they were settings.** The endpoints were
built and routed behind flags in the library, and this image set neither and offered nothing that
could - the same defect `END_SESSION` turned out to be, found by looking for a second instance of
it. An endpoint nothing can turn on is an endpoint nobody has.

**Two settings rather than one**, because they are two decisions. The admin API is the highest-value
target in the system: a flaw there is not a leaked document, it is the directory, and a deployment
that manages accounts over ssh should not serve one at all. The self-service surface reaches exactly
one account - the caller's - and a deployment can reasonably want it while wanting no admin API.
One flag would make that combination impossible.

Turning either on also advertises the scopes it authorizes on, because a routed endpoint whose scope
is unadvertised is unreachable: no client can request a scope the discovery document does not name,
so the surface answers 403 to everyone and reads as a permissions bug in whatever the operator is
holding. Startup refuses that configuration rather than serving it.

`SELF_SERVICE_PAGES` serves the third surface: `/me`, `/me/password`, `/me/sessions` and
`/me/consents`, which are the pages a person uses in a browser. They are cookie-authenticated with
antiforgery and **refuse a bearer token**, which is the mirror image of the other two - `N-17` read
literally would mean a person changing their own password has to run an OAuth client, and the way
out is a third prefix rather than a softened rule. They advertise no scope, because there is no
token involved.

They are drawn through `IInteractionRenderer`, so a deployment that replaced the look of `/login`
and `/consent` gets these in the same look. A deployment that replaced the renderer *before* these
existed keeps compiling and gets the library's unthemed pages for the ones it has not written -
they are default interface members.

**Every string on every page is translatable except one.** `/error` shows the OAuth
`error_description`, which OAuth 2.1 §4.1.2.1 restricts to ASCII and `A-12` requires on the page so
that `curl -D-` debugs a client integration. That line is written for whoever built the application,
so it stays English under a translated label and inside `<p lang="en">`; the sentence a person reads
is above it, translated, and chosen by what they can actually do about the refusal.

`/me/consents` and `/me/sessions` both describe what a client may do with the same
`SCOPE_DESCRIPTIONS` the consent page used, because a person agreed to "Read the knowledge base" and
would not recognise `docs:read` as the same decision - and because they are two views of one
authorization, a click apart. A scope with no description configured is shown raw and flagged on
every one of the three, which is `A-14` and is decided in one function rather than by each page.

The two pages answer different questions and the difference is the point. `/me/consents` is what you
agreed to: withdrawing means the client has to ask again, and it does **not** end access already
granted. `/me/sessions` is what is currently granted (sessions that can still produce a token, one row for
each set that reads alike and was written within seconds), and ending one stops new tokens being issued.
Each page says so and links to the other.

### `PASSWORD_RECOVERY` needs somewhere for the mail to go, and is refused without it

It routes seven things at once - `POST /account/password/forgot`, `/account/password/reset` and
`/account/email/verify`, plus the `/reset` and `/verify-email` pages those links actually land on
and the `/forgot` page a person asks from. Endpoints and pages ship together because `E-40` and
`E-41` on their own are a design that mails somebody a URL answering 405.

`/forgot` is also what the sign-in page's "I have forgotten my password" link points at, and that
link appears **only when this flag is on** - the page is not routed otherwise, so an unconditional
link would hand a 404 to the one person least able to recover from it. `E-39` answers JSON and is
for a caller driving the flow programmatically; the page calls the same service in process, holds
to the same `S-48` rule (one answer, whether or not an account matched) and is charged against the
same throttle.

**Startup refuses `PASSWORD_RECOVERY=true` with no `INotificationSender` registered.** Without one,
the reset endpoint answers `202`, mints a link, and delivers nothing: every observable signal says
it worked, and the only thing that does not happen is the one the caller is waiting for. They find
out by watching an inbox stay empty. `SMTP_HOST` is what registers the shipped sender; a deployment
sending through an API registers its own before `AddBoltwayAuthorizationServer` and leaves
`SMTP_HOST` unset.

`SMTP_FROM` is required alongside `SMTP_HOST` and has no default this image could invent. Prefer a
real, deliverable address to `no-reply@` - the reply to a password-reset mail is usually somebody
saying "this was not me", which is the most useful message a deployment can receive and the one
`no-reply` throws away.

**`SMTP_SECURITY` is derived from the port unless you say otherwise, and it replaced a boolean that
could not express every case.** RFC 8314 assigns 465 to implicit TLS and 587 to submission with
STARTTLS, so a deployment that has named its port has already said which mechanism it wants; asking
again is asking it to repeat itself into a second setting that can disagree with the first. Set this
only for a server on a port that says nothing about its mechanism, or for a sidecar that wants
`none`.

The setting it replaced was `SMTP_STARTTLS`, and **that name is read by nothing now** - a compose
file still carrying it configures nothing and is not warned about, because it is an environment
variable this image never looks up. It had no setting that reached a provider offering implicit TLS
and nothing else: on, you got STARTTLS on any port; off, you got plaintext. `SMTP_STARTTLS=false`
therefore has to be rewritten as `SMTP_SECURITY=none` to mean what it used to, and that is the one
value here that puts `SMTP_PASSWORD` on the wire in the clear.

**The words are English and plain text, and that is a placeholder.** `DefaultNotificationRenderer`
has no branding and no signature, because a library cannot supply a product's voice. Register an
`INotificationRenderer` to replace it - separate from the sender, so writing your own subjects does
not mean reimplementing a transport. Plain text is not a simplification either: a reset mail is what
a phishing kit imitates, and a visible URL is one a person can read before following it.

**What the flows enforce, which is worth knowing before turning them on:** asking for a reset answers
identically whether or not the account exists and does the same work either way (`S-48`), so the
endpoint is not a way to test which addresses are registered. A link is single-use, expires in 15
minutes, and **dies the moment the password changes by any route** including the CLI's
`set-password` (`S-47`). Redeeming one revokes every session, unconditionally - somebody resetting
through email is usually doing it because they lost control of something. And the endpoints are rate
limited per submitted identifier and per source, because `E-39` sends mail to an address the caller
chooses; like every limit here that is **per process**.

### `END_SESSION` is on here and off in the library

`AuthorizationServerOptions.EndSessionEnabled` defaults to off, next to `UserInfoEnabled`,
`RevocationEnabled` and `IntrospectionEnabled`. All four once named endpoints that did not exist,
where the only safe default is "not advertised"; all four are built and routed now, and what the
flag decides is no longer *whether* but *whether this deployment wants it*. `UserInfoEnabled` came
on by default because it discloses only what the caller's own token already carries, and
`INTROSPECTION` stayed off because it answers questions about somebody else's. `END_SESSION` is on
here and off in the library because this image is the one a person signs in and out of.

`RevocationEnabled` was the one with no variable, so `/revoke` could not be turned on from this
image at all - the same shape as the defect below: a capability the library has that a deployment
running the container cannot reach. `REVOCATION` is that variable, and `USERINFO` is its mirror,
because the only way to turn `/userinfo` *off* was also to stop using this image. Neither had a
route, and an endpoint nothing can enable is an endpoint nobody has, whatever the library does.

It had to become a setting for a plainer reason: **nothing in this image set the flag and there
was no setting to set it with**, so the endpoint was unreachable from every deployment of it. The
symptom was quiet - `/logout` answered 404 and `end_session_endpoint` was absent, which is a
consistent pair and reads as a server that simply does not do sign-out. One deployment met it by
translating the six sign-out strings into Vietnamese and finding no page to put them on.

Routing and advertising move together in the library, so `false` is a supported answer and not a
way to reintroduce N-06: it removes the route and the metadata field in one go. Set it when a
front proxy or a client depends on the endpoint being absent.

### The sign-in and consent pages

These settings are the lowest of Boltway's three UI tiers, and the one to reach for
first: nothing here can touch the part of the consent page that says which host is asking and
where the authorization code will be sent, so a deployment gets its own look without acquiring
N-14. The two tiers above - `IInteractionLayout` and `IInteractionRenderer` - need code, and
the repository `README.md` covers what each of them costs.

**Every path must be an absolute path on this origin**, and a URL anywhere else is refused at
startup with the setting named. That is not fussiness: these pages send `default-src 'self'`, so
a stylesheet on a CDN is refused by the browser and the only symptom is an unstyled page with the
explanation in a console nobody is reading.

`UI_PRODUCT_NAME` lands in the `<title>` rather than in a heading. A browser tab is how a user
with several open works out which server is asking for their password; the most prominent text on
the page itself has to remain the client's hostname, which is what N-14 is about.

The stylesheet lives at `/app/wwwroot/css/authorization.css` in the image. A deployment with its
own design mounts a volume over `/app/wwwroot/css` and points `UI_STYLESHEETS` at what it put
there - no rebuild and no fork. A deployment that only wants its own colours keeps the shipped
sheet and names a second one after it: every colour is a custom property, listed at the top of the
file, and [`docs/INTERACTION-PAGES.md`](../../docs/INTERACTION-PAGES.md) says which.

### `FEDERATED_CLIENTS`: a service account with no secret to store

For a CI system, or anything else, that is handed a short-lived identity token per run by an issuer
of its own. The run sends that token to `/token` as a client assertion and gets the service
account's access token, so the CI system holds no long-lived secret of this server's at all:

```bash
curl -s https://auth.example.com/token \
  -d grant_type=client_credentials -d client_id=ci-deployer \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  --data-urlencode "client_assertion=$ID_TOKEN" \
  -d resource=https://connector.example.com/mcp
```

The token it gets is the one the account's secret would have got: same owner, same scopes, same
lifetime. Federation changes how the client proves itself, never what it receives.

**The constraint is the security boundary, not the issuer.** A CI platform signs every tenant's
tokens with the same keys, so an issuer trusted with no constraint would let any of its users
authenticate as this account - which is why startup refuses one. Constrain `sub`, which on most
such platforms names a repository and a ref, and add what else narrows it. Values are compared as
raw strings: no case folding, no prefix, no pattern. A deployment that needs several branches lists
them with `allowedValuesClaim`.

What this image does **not** do: discover an issuer's keys from its metadata (give `jwksUri`), or
accept a token for anything but `client_credentials`. Nothing is advertised in the discovery
document for it; no registered metadata value names this method. A federated token is single-use
through the client-assertion replay store, so read the first row of
[Before the second replica](#before-the-second-replica) before running two.

### `SQLITE_PATH` is for development, and the host says so at startup

It used to read "a file, for a single instance". That was an offer this repository cannot keep: a
single instance still serves concurrent requests, and **the SQLite provider does not currently meet
the concurrent-redemption requirement.** Under concurrent load a redemption intermittently fails
with `SQLite Error 1: 'cannot start a transaction within a transaction'` - measured, reproducible in
roughly a third of runs of the storage contract, one worker in sixteen, and undiagnosed. It is
written up on `SqliteRelationalStoreBehavior`, where the two mechanisms once recorded as ruled out
are corrected.

On the authorization server that failure is a user who cannot finish signing in, on a code that then
cannot be retried. Use `DATABASE_URL`. `SQLITE_PATH` is there so a developer can run the host
without a database server, and the host logs a warning naming this when it starts on one.

Connection pooling is off for a SQLite file database, which removes the one poisoning route that has
been proven to exist. That is not the same as a fix, and it is not recorded as one.

### `FORWARDED_HOPS` is your topology, and being wrong about it is silent

`X-Forwarded-For` is a list, and how many entries at the end of it to trust is a fact about what
stands in front of this server rather than about this image. One if unset, which is a reverse proxy
and nothing else; behind a CDN *and* a proxy it is `2`.

Set too low, every request is attributed to the proxy's neighbour rather than to the client, and the
**per-source login limit degrades to per-deployment** - one person's failed sign-ins throttle
everybody's. Set too high, a header the client supplied is believed. Neither shows up as an error,
which is why a value that does not parse is refused at startup rather than clamped to the default: a
number somebody typed is a topology they meant to describe.

### Logs

Every line is JSON, with each of the log's named properties as its own field. A refusal arrives as
`Reason`, `Surface`, `CorrelationId`, `RequirementId`, `Status` and `Error` - so *"how many
`AccessTokenRejected` in the last hour, and did they all name the same `kid`"* is a query rather
than a grep, which is what `RejectionResult` was built for and what a console provider that
flattens it into a sentence undoes at the last step.

`LOG_FORMAT` picks the spelling, and the default is `json`:

| | |
| --- | --- |
| `json` | The framework's own `AddJsonConsole`. Structured, vendor-neutral, and right everywhere. The level is `LogLevel` and the text is `Message`. |
| `cloud-logging` | The same fields under Google Cloud Logging's names - `severity`, `message`, and `logging.googleapis.com/trace` when `GOOGLE_CLOUD_PROJECT` is set. |
| `simple` | The framework's human-readable console, for a terminal. Not structured. |

**The names are not interchangeable, which is why this is a setting and not a guess.** Cloud
Logging reads `severity` and `message`; hand it `LogLevel` and `Message` and it takes the structure
and drops the severity - every line arrives at DEFAULT, and a page of errors reads like a page of
chatter. That is why `cloud-logging` exists. It is not the default because the field names it emits
are one vendor's, in an image this README offers to every deployment: installed unconditionally, a
deployment running anything else got a payload shaped for a product it does not run, and no way
back to the framework's formatters short of editing `Program.cs`.

Anything that is none of the three is refused at startup rather than resolved to the default. An
operator who typed `cloud_logging` and got `json` back has configured nothing and been told nothing.
`cloudlogging` and `gcp` are accepted spellings of `cloud-logging`, which is a different thing from
guessing: they resolve to a named value rather than to whichever branch a typo happens to miss.

Verified by running the host and parsing what it wrote: 15 lines, 15 valid JSON objects, levels
mapping to `INFO`/`WARNING`, and no `ck_*` secret, JWT or PEM block anywhere in them. Measured
under `cloud-logging`, which was this host's only behaviour at the time.

### Traces, metrics and logs

`OTEL_EXPORTER_OTLP_ENDPOINT` unset means **no exporter is registered**. Always exporting to a
default that is not reachable is a background thread retrying forever and a line about it every
minute, which is how observability becomes the thing being diagnosed.

Set it and three signals leave the process:

- **Traces** - ASP.NET Core instrumentation, `/health` filtered out. Nothing hand-rolled:
  `DESIGN.md` says "no custom tracing… no trace viewer or sampling policy".
- **Metrics** - ASP.NET Core's own `http.server.request.duration`, plus the `Boltway.Auth`
  and `Boltway.Storage` meters. Two meters because
  `Boltway.Storage.EntityFrameworkCore` cannot reference the authorization server; the
  dependency runs the other way, and that is what lets storage be replaced.
- **Logs** - every `ILogger` record, alongside the JSON already going to stdout.

**The logs are new, and they turn on for a deployment that has set nothing but this one
variable.** `UseOtlpExporter` enables all three signals, and logs - unlike metrics and traces -
need no source or meter enabled first, so records start leaving the moment the endpoint is set.
That is deliberate: Docker deletes a container's logs along with the container, so on a
compose host every deploy takes with it the evidence of whatever it was fixing. If you want the
other two signals and not this one, the endpoint variable is not the knob - use per-signal
`OTEL_EXPORTER_OTLP_*_ENDPOINT` variables and change this block back to per-signal exporters.

`IncludeFormattedMessage` is set, and it has to be. It is `false` by default - measured against
1.17.0 - and false means the exported body is the message template, `realm {Realm}`, with the
values only in the attributes beside it.

#### Pointing it at a vendor

The endpoint most vendors give you is a **base URL** with no signal path, e.g.
`https://otlp-gateway-<region>.grafana.net/otlp`. Two variables have to go with it, both read by
the exporter rather than by this host:

```
OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
OTEL_EXPORTER_OTLP_HEADERS=Authorization=Basic <base64 of instanceID:token>
```

The protocol is not optional decoration. The .NET exporter defaults to **gRPC**, so an `https://`
base URL pasted in on its own is sent to the wrong transport.

`UseOtlpExporter` appends `/v1/traces`, `/v1/metrics` and `/v1/logs` to that base URL. The
per-signal `AddOtlpExporter` does not - upstream's README: *"the full URL MUST be provided,
including the signal-specific path v1/{signal}"* - which is why this host uses the former.
Measured against a listener recording what it was called with: one base URL plus
`http/protobuf` produced POSTs to all three paths, each carrying the `Authorization` header.

Google's Telemetry API accepts OTLP at `https://telemetry.googleapis.com`, and per their
documentation an in-process exporter must attach Application Default Credentials to reach it.
**That auth header is not wired here** - `OTEL_EXPORTER_OTLP_HEADERS` carries a static header, not
a refreshed ADC token - so pointing this variable straight at Google still needs a collector
configured with `googleclientauth`. Any gateway authenticated by a static header works as-is.

### Who may use a client or a resource

Every account in the directory may sign in to every client unless something says otherwise, and the
role-based check this server already had cannot say it: `IScopeEntitlementPolicy` (what `ADMIN_ROLES`
turns on) narrows scopes per account and is never shown the client, so a client asking for nothing
but `openid email` - every ordinary relying party - is open to every account. Measured 2026-12-02 with
a third-party CMS signing in through this image: an account holding none of the roles the CMS was set
up for was signed in, and the CMS created a user for it.

`allowedRoles` closes that, on either side:

```
CLIENTS='{"cms":{"name":"Content editor","redirectUris":"https://cms.example.com/auth/callback",
          "secretSha256":"…","allowedRoles":"cms_editor cms_reviewer"}}'
RESOURCES='{"https://api.example.com":{"name":"API","scopes":"read write","allowedRoles":"staff"}}'
```

- **On a client**, it is who may sign in to that client at all, and, on a service account, which
  owner it may act as.
- **On a resource**, it is who may obtain a token for it, whichever client asks. That is the one to use
  for a resource that clients describing themselves by a metadata URL reach, because those have no
  `CLIENTS` entry to carry a list.
- **An account must hold any one listed role**, compared exactly, on every list that applies: the
  client's, and each resource's the request or the grant covers. Somebody who needs two applications
  with different lists holds a role from each (`set-roles`). A service account's grant covers the
  resources that define at least one of its scopes, so a resource none of its scopes are for neither
  issues to it nor gates it; only scopes no resource defines at all reach every resource.
- **Refused with `access_denied`** at `/authorize`, after sign-in and before the consent page, and at
  the consent POST; a grant the account already holds ends at its next refresh with `invalid_grant`,
  so removing a role takes effect within one `ACCESS_TOKEN_LIFETIME`. The client is told only that
  the account may not use it; the log line (X-45) names the list and what the account holds.
- **No list admits every account**, which is every existing entry. An empty list is refused at
  startup rather than read as "nobody", and so is a list on an introspection-only client, which signs
  nobody in.

### A resource named by a path under it

A resource server that serves an API at its origin and an MCP endpoint under it advertises the
origin in its RFC 9728 metadata, and its web and machine clients ask for tokens for the origin. An
MCP client authorizes with that origin too, then refreshes with the MCP endpoint's URL, which the
MCP authorization specification calls the canonical resource URI. The grant covers the origin only,
so every such refresh is refused with `invalid_target` (X-23) and the person signs in again.

```
RESOURCES='{"https://api.example.com":{"name":"API","scopes":"read write","aliases":"https://api.example.com/mcp"}}'
```

- **An alias resolves to its entry.** At `/authorize` and at `/token`, a `resource` exactly equal to
  an alias is the entry: the grant records the entry's URL and the token's `aud` is the entry's URL,
  so the resource server accepts what it accepted before. A refresh naming the alias on a grant for
  the entry is served.
- **An alias is not a resource.** It defines no scopes, is never a default, and is not counted when
  a service account that names no resource is given its audience. Registering the MCP URL as a second
  entry with the same scopes would make two candidates there, and that request would be refused.
- **A client asking for the alias gets a token for the whole entry.** The token is valid at
  everything the entry's URL serves, not only below the alias's path: wider than the URL the client
  named. That is the point, and it is why aliases are opt-in. Alias only a URL served by the same
  resource server under the same trust.
- **A grant never refreshes into a resource it does not record.** If a URL somebody consented to
  as an entry of its own is later made an alias of another entry, a refresh of that grant is refused
  rather than issued for the other entry.
- **Refused at startup, every problem at once:** an alias that is not canonical, is not `https`, has
  a query or a fragment, is on another origin, has no path, has a `.` or `..` segment, is not under
  its entry's own path when the entry has one, is itself an entry, or appears twice; and an `aliases` on an entry that does
  not exist.
- **None is the default**, and with none every refusal is what it was.

**A misspelling refuses startup.** `CLIENTS`, `RESOURCES`, `SEED_ROLES` and `FEDERATED_CLIENTS` are
read strictly: a member this image does not know stops the server with a message naming the setting
and the member, rather than being ignored - which, for `allowedRoles`, would have been an entry that
admits every account while looking restricted. Member names still match without regard to case.
Signing in once with an account that should be refused is still the way to see what is enforced.

**What this does not reach.** A session a relying party opened before the role was removed is the
relying party's: this server stops issuing to it, and cannot end a session it never held. A client
that keeps its own session for a day keeps it for a day; end it there too.

### `/userinfo`, and what it is for

Advertised and routed together, on by default. An OIDC client that is not a resource server has no
business reading an access token - it is not the audience - so a client that needs to know who
signed in has two channels: the ID token, and this.

The ID token deliberately carries neither the address nor the role, because a client "has no
business routing on somebody's role" out of a token whose job is to prove who signed in. The one
exception is a client registered with `"idTokenCarriesEmail":true`, whose ID token carries `email`
and `email_verified` under the same `email` scope: a relying party that never calls this endpoint has
no other way to learn the address. The role stays out of it. That argument does not reach here: this endpoint is called **with** the access token, which already
carries the role, so nothing is disclosed the caller was not already holding.

| claim | when |
| --- | --- |
| `sub` | always - OIDC Core §5.3.2 |
| `preferred_username` | always, if the account has a handle |
| `name` | if somebody has given the account a display name; never the handle in its place |
| `email`, `email_verified` | with `email` |
| `role` | always, if the account holds any - a JSON array, one element or several |

None of `preferred_username`, `name` and `role` is behind a scope, and that matches the access token,
which already releases the handle ungated and gates only the address. The asymmetry is deliberate: an address is personal data the
subject consents to release, while a role is what a client needs in order to decide what this person
may do at all. Behind a scope, a client that forgot to ask gets a login that succeeds and grants
nothing - which reaches a person as "my account is broken" rather than as a missing scope.

Everything is read **from the directory, not from the token**. A token is a snapshot up to half an
hour old, so a demotion would otherwise reach a client at the next token expiry rather than the next
sign-in.

Bearer only, like every other API here - `N-17`. Set `UserInfoEnabled` to false and the endpoint is
neither routed nor advertised.

### What an access token says about the caller

`iss`, `aud`, `sub`, `scope`, `client_id`, `gid`, `iat`, `exp`, `jti` - plus **`preferred_username`**,
and **`name` when the account has a display name**, because this host calls `AddSubjectClaimsFromAccounts()`.
The ID token carries `name` too, for any client that asked for `openid`, and a service account's
`client_credentials` token carries it as well.

Without that call the token names nobody. It is a correct library default: a resource server that
only needs to know a request is authorised should not be handed a name. It is a bad *deployment*
default, and the failure is silent - one connector had a whole attribution path,
and every commit it made came out authored by `01KZAWCB5XY91G8N9XG84WR1EN` the moment it moved off
static tokens. Nothing errored. The git history simply stopped naming people.

`email` and `email_verified` go out only when the grant covers the **`email`** scope, which a
resource asks for by listing it among its own scopes in `RESOURCES`:

```
RESOURCES='{"https://connector.example.com/mcp":{"name":"…","scopes":"docs:read docs:write email"}}'
```

A resource that does not list it gets the handle and nothing else. The handle is unscoped because
it goes into an audit trail rather than a mailing list, and it is already what the sign-in page
showed the user; an address is a way to reach them, so it is a thing they agree to on the consent
page.

**`principal_kind: "service"`** goes out for an account an administrator marked a service, on every
grant - `client_credentials`, a code exchange and a refresh alike - and a person's token leaves it
out rather than saying `"person"`. It is there so a resource server that creates a local profile the
first time it sees a subject knows whether it is looking at a process, without keeping its own list
of client ids. It authorizes nothing: scope decides what the token may do, as for every other token.
An account is marked with `"kind":"service"` on `POST /admin/users` or `PATCH /admin/users/{handle}`,
audited as `user.kind`, or by an approved `account.kind` proposal (`admin_propose_account_kind`), and nothing else sets
it. Creating an account's client does not, and since 0.9.0 it is refused for an account that is not marked a
service (`409 account_not_service`), because that client's tokens would carry no `principal_kind` and a resource
server would provision an ordinary user for it; rotating a client the account already holds is not refused. Accounts that existed before the upgrade read as people until
they are marked.

None of this can restate a protocol claim. `JwtTokenMinter` refuses `sub`, `aud`, `scope` and the
rest with an exception rather than a silent skip - which is what keeps the claims seam a
convenience rather than a way to mint a token for somebody else.

### A Google account is not an account here

With `refuse`, a Google identity nobody has linked is turned away. That is the right default
for a company that demos to prospects: under `provision`, anyone in the world holding an
account at the configured upstream gets one here - including the prospect who clicks through
your demo and lands in your production directory.

There is deliberately no match-by-email. Linking an upstream identity to an existing local
account because the addresses agree is the classic federated takeover: an attacker registers your
user's address at an upstream that does not verify addresses, signs in there, and is handed the
account. `email_verified` in somebody else's token is a claim about *their* users, not a proof
about yours.

**What holds that up is who may call the lookup, not the absence of one.**
`IUserStore.FindByVerifiedEmailAsync` exists - signing in with a verified address is a feature, and
the sign-in form needs exactly the lookup federation must not have. So the guard is
`StructuralRuleTests.Only_the_sign_in_form_resolves_an_account_by_address`, which reads the IL for
every caller of that method and fails the build on one outside a single named type.

The supported route is: create a local account, sign in with it once, then link Google through
`POST /external/{scheme}/link`, which requires a live session for the account being linked to.

## Commands, so the image is self-sufficient

The ones a first deployment needs are below. **`help` prints the full list**, and this heading
deliberately no longer counts them: it said *four* long after the usage string had grown past a
dozen, and a count kept by hand in a second place is a count that drifts. Run it with no subcommand
and it serves traffic; run it with one it does not know, or one missing an argument, and it prints
the usage and exits 2 rather than quietly booting a second authorization server against the live
database.

```bash
# Mint the first key, or start a rotation. Put the output in the SIGNING_KEYS secret.
… -- new-key 2026-08
… -- new-key 2026-11 pending

# Apply pending migrations, then exit.
… -- migrate

# Create the first account. Nothing else here creates one: there is no registration
# endpoint, and federated sign-in refuses an unknown identity by default - so without
# this the first deployment comes up healthy with no way in at all.
… -- new-user ada ada@example.com founder

# Change what an account's tokens claim it is. `-` clears. `set-roles` is the same
# thing for an account holding several, and it replaces the set rather than adding to it.
… -- set-role  ada employee
… -- set-roles ada employee on-call
```

The two trailing arguments of `new-user` are matched by shape, not by position: whichever has
an `@` is the address and the other is the role. Two optional positionals in a fixed order is
the shape where `new-user ada founder` silently creates an account whose email is `founder`.

### Accounts, and where a role comes from

**The first account is `new-user`, and there is no other way to get one.** With `ADMIN_API=true`,
`POST /admin/users` creates accounts too - but reaching it needs a token from an account that
already holds a role in `ADMIN_ROLES`, so the bootstrap is this command whatever else is turned on.
[`Boltway.AdminBff`](../Boltway.AdminBff/README.md) is the UI over that API, and it is a separate
deployable: nothing on this server serves an admin page, because `N-17` refuses a cookie principal
on `/admin/*` and a page authenticated any other way would be the exception that ends the rule.

There is still no registration endpoint and no match-by-email: no setting links an upstream identity
to a local account because the addresses agree, and federated sign-in refuses an identity nobody has
linked, by default. An upstream identity reaches an existing account exactly one way -
`POST /external/{scheme}/link`, submitted from a page that account is already signed in to.

That used to rest on `IUserStore` having no method that finds an account by an address at all.
It has one now - the sign-in form takes a verified address as well as a handle - so what holds the
rule up is that only the sign-in form may call it, checked in the IL by
`StructuralRuleTests.Only_the_sign_in_form_resolves_an_account_by_address`.

**Permissions come in two layers, and conflating them is the usual mistake.**

*Scope* is what the **client** may ask for - `docs:read`, `docs:write`, `email`. It is shown on the
consent screen, the subject approves it, and this server enforces it. That is an OAuth concept
and it is fully built.

*Role* is what the **person** is - `IReadOnlyList<string> Roles` on the account, emitted as the
`role` claim in the access token. This server never compares one to anything. `founder`, `admin`,
`tier-2` are all the same to it; deciding what a role permits is the resource server's job, and
a library that shipped a vocabulary would be shipping one customer's org chart to every other.

The claim name is `role` because that is what `ResourceServerAuthenticator.FromClaims` reads by
default. Those two live in assemblies with no compiler relationship between them, so the only
thing holding them to the same string is a test - `An_access_token_carries_the_role`.

**Multi-valued, and the claim is a JSON array even for one role.** It does not collapse to a
string, because a consumer that branches on the JSON type to read a claim is one that reads it
wrong the day somebody is given a second role - and that day is invisible from here. Assign with
`set-roles`, which replaces the set rather than adding to it; `set-role` is the one-role spelling
of the same thing, and `-` clears either.

**What a resource server reading with `FindFirst` will see is the first role and no sign that
there were others**, and that asymmetry is the thing to know before handing anybody a second role.
An array claim arrives as one `Claim` per element, so `FindFirst` succeeds, returns one value, and
drops the rest silently - no error, no empty result, just a caller who is `employee` and not
`on-call`. `FromClaims` uses `FindAll` for exactly this reason. It is also why the roles were a
single string for a year: widening the store while the only shipped consumer still read one value
would have been a rule existing on one surface and not the other, so both halves moved in one
change. **A deployment's own configuration counts as a consumer** - a proxy or a dashboard whose
role mapping matches on one value will pick whichever arrives first.

Alongside it, `permissions`: what those roles stand for, resolved from the role table at mint time
and space-separated like `scope`. Absent means this server publishes none - not that the caller
holds none - so a resource server with its own role table falls back to it. A role the realm no
longer defines contributes nothing rather than failing the mint.

**No tenants and no organizations.** An account is a subject, a handle, an address and whether it
is verified, a password hash, a disabled-at and a set of roles - and it may belong to groups, below.

### Groups

A group is a stable **name**, a display name, and members that are accounts or other groups. The
name is what a token carries and what a resource server matches on, ordinally and with no lookup,
so it never changes; only the display name can be reworded. Nesting is allowed and a loop is not:
adding a group that already contains this one is refused, and the refusal names the chain.

```bash
… -- new-group writers Người viết
… -- new-group staff
… -- add-group-member staff group writers
… -- add-group-member writers user ada
… -- group-members writers
… -- remove-group-member writers user ada
```

With `GROUPS_CLAIM=true` an access token carries every group its subject reaches, flattened -
`ada` above is in `writers` and, through it, `staff`. **A service account is put in a group the same
way**: it is an account (`kind=service`), its client acts as it, and its `client_credentials` token
is issued for that account's subject, so `add-group-member writers user <its handle>` is how the
client joins. **Removing somebody takes effect at their next token**, so up to one
`ACCESS_TOKEN_LIFETIME` late for a token already issued, unless the resource server checks
revocation (`IAccessTokenRevocationCheck`) or calls `/introspect`.

With `ADMIN_API=true` the same operations are `GET·POST /admin/groups`, `PATCH /admin/groups/{name}`,
`GET·POST /admin/groups/{name}/members` and `DELETE /admin/groups/{name}/members/users/{handle}` or
`/members/groups/{member}`, behind `users:read` and `users:write`. Every change, refused ones
included, is in the audit log.

**An account with no role gets a token with no `role` claim**, which a resource server answers
with whatever it treats as least privileged. `new-user` says so when it creates one, because the
alternative is discovering it as "nothing is readable" during a demo. `DEFAULT_ROLES` is how a
deployment changes that answer for every path at once - a named role still wins outright, and the
two are never unioned.

**Tokens already issued keep the old roles until they expire** - 30 minutes unless
`ACCESS_TOKEN_LIFETIME` says otherwise. Roles are copied into the token at issue, not looked up per
request, which is what makes the resource server able to validate offline.

The password is generated rather than taken as an argument, because an argument is visible in
the process list and in shell history, and printed once.

Migrations are a command rather than something startup does. Two replicas starting together
would race the same migration, and a half-applied schema is the one state neither a retry nor
a rollback fixes.

## Rotating a key

All three steps are edits to one secret, because the ring stores each key's **state** and not
just its material:

1. Add a second key with `"state":"pending"`. It appears in JWKS and signs nothing.
2. Wait out the lead time - the discovery document is served `max-age=300` and clients cache
   with their own staleness window on top. A key that signs before every verifier has seen it
   produces signature errors nobody diagnoses as a timing problem.
3. Flip the new key to `active` and the old one to `retiring`. Delete the old entry once every
   token it signed has expired; `retired` is not an accepted state, because carrying a dead key
   in the secret invites promoting it back.

**Nothing does any of this for you, and that is the part worth knowing before the day it matters.**
There is no rotation scheduler in this image. `SigningKeyRing` models the states and
`DurableSigningKeys` reads them out of the secret; advancing a key through them is the three edits
above, made by a person. So a `kid` named for a month is a name and not a schedule, and a ring
holding one key is a ring with no successor pending - which is what JWKS showing exactly one entry
means, since `Pending` keys are published too.

Two consequences. The first is that a key stays active until somebody moves it, however its `kid`
reads. The second is the expensive one: **the failure mode is not rotation day, it is a rotation
that skips step 2.** Adding a key straight to `"state":"active"` is the case
[`docs/CAPABILITIES.md`](../../docs/CAPABILITIES.md) records as having no cover -
`ProtectedResourceOptions.SigningKeySource` is synchronous and on the request path, so
`JwksKeySource` cannot react to a token naming a `kid` it has not seen. It serves the stale snapshot
instead, and every token signed by the new key is rejected as a bad signature until each resource
server's own `CacheLifetime` elapses. Nothing warns, on either side.

Checking is cheap and worth doing before you need it: `GET /.well-known/jwks.json` during step 1
should show **two** keys. If it shows one, the pending key is not published, and step 3 will be the
outage this sequence exists to prevent.

These two sections moved here from the root README. They are what an operator does, and an
operator is reading this file.

## Production checklist

Twelve things, in the order they bite. Each is a decision a deployment makes once; none of them has
a default that is right for everyone, which is why none of them has one.

| | What to do | Why, and what it costs to skip |
|---|---|---|
| 1 | **Durable storage.** `AddBoltwayPostgreSqlStores`, and migrate as a deploy step | With the in-memory stores a restart loses every refresh token (users re-authorize), every consent record (users are asked again), and any authorization in flight. Two replicas share none of it. Not the SQLite one - it is a development provider and [the reason is above](../../docs/CAPABILITIES.md#not-built-yet) |
| 2 | **A real signing key, with rotation.** Generate it outside the process, keep it across restarts, share it between replicas | `SigningKeyRing` models Pending → Active → Retiring: publish a key for at least `PublishLeadTime` (default 24h, floor 10 minutes) before it signs, and keep a retiring key published for at least one access-token lifetime after it stops. A key that signs before verifiers have seen its `kid` produces signature failures nobody diagnoses as a timing problem |
| 3 | **A durable replay store if you offer `private_key_jwt`** | `AddBoltwayPostgreSqlStores` registers one. The in-memory implementation is not a weaker version of it here the way it is for grants and consents - it is a per-process set, so *n* replicas admit *n* uses of one captured assertion, and nothing about that is visible from outside. Startup refuses the method with no store at all; it cannot tell a shared store from a per-process one |
| 4 | **A key source on every resource server, not a hand-filled list.** `JwksKeySource.CurrentKeys` assigned to `ProtectedResourceOptions.SigningKeySource`, or `AddJwksSigningKeys(issuer)` from `Boltway.ResourceServer`, which does that and primes it at startup | A host that fills `SigningKeys` by hand is a host whose rotation day is an outage, and item 2 guarantees there will be one. Keep `JwksKeySourceOptions.CacheLifetime` below the server's `PublishLeadTime` - the defaults, five minutes against a ten-minute floor, already are - and leave `AllowPrivateAddresses` clear on the client you hand it |
| 5 | **`RefreshTokenDerivationKey` stable across restarts and instances.** At least 32 bytes | Worth as much as every refresh token this server will ever issue, so store it where the signing keys live. A per-process key makes the refresh grace window work only when two racing requests land on the same node - which looks like flakiness rather than a bug |
| 6 | **TLS and HSTS** | The issuer must be `https`, path-less, and with no trailing slash. It is compared byte for byte by every client |
| 7 | **`ForwardedHeaders` behind a proxy** | So the scheme and client address are the real ones. The issuer itself is never derived from the request, so a misconfigured proxy will not corrupt it - but cookie `Secure` policy and logging both depend on getting this right |
| 8 | **Decide whether the per-process rate limits are enough**, and set `LoginThrottleOptions.ClientKey` if your proxy does not populate `RemoteIpAddress` | `/authorize`'s CIMD fetch and `POST /login` are bounded per process - `docs/DESIGN.md` §4.1, and [Before the second replica](#before-the-second-replica) for everything else that is per process. `/token` is not bounded at all. Without `ClientKey`, every user shares one per-source bucket and thirty attempts across all of them exhausts it |
| 9 | **`AllowPrivateAddresses` clear** | It disables the RFC 6890 special-use address check *entirely*, which turns `/authorize` into an unauthenticated port scanner. `AddCimdClientResolver` refuses to build such a fetcher outside `Development` - but measured, that refusal happens when the fetcher is first resolved, on the first `/authorize`, **not at startup**. The host binds and serves discovery first, then fails on the first client |
| 10 | **Name the meters, and alert on one of them.** `AuthorizationServerMetrics.MeterName`, `StorageMetrics.MeterName`, and on a resource server `ResourceServerMetrics.MeterName` | Nothing is published unless the host calls `AddMeter`, and an unnamed meter is not an error - it is silence that looks like a healthy system. The one alert to build first is `failed_open` on the revocation check, because `IntrospectionRevocationCheck` fails **open**: [Alerting on revocation](#alerting-on-revocation) has the expression and the one `reason` that deserves its own alert rather than a threshold |
| 11 | **Run the doctor** against the configuration you would actually start with - `docker run --rm --env-file .env ghcr.io/<owner>/boltway-auth doctor`, or `ConfigurationDoctor.Run(options, keyRing)` hosting the library yourself | It prints every check rather than stopping at the first, exits non-zero on any `Fail`, and distinguishes `NotMeasured` from `Pass` - a check that could not run is never rendered green. `Warn` does not fail the exit code: telling "wrong" from "worth a look" is the job, and collapsing the two makes it a thing people stop running |
| 12 | **Check what your discovery document promises.** Every URL in it should answer | That is the one failure mode this project has paid for most often, and the reason N-06 is the rule cited most in this repository |

## Before the second replica

**One replica is the configuration everything below is correct in.** Nothing here is a bug at *n* = 1
and every item changes meaning at *n* = 2, so this is the list to read on the day somebody scales the
deployment out - which is a day nobody plans as a protocol change.

The facts were already written down, each beside the thing it describes: `LoginThrottle` says a
second instance enforces twice its numbers, `CimdClientResolver` says everything it keeps is per
process, `ClientKeySource` says the same, and so on. Eleven files, each locally honest, and nowhere
to look on the day it matters - which is how the first draft of the table below came to be missing
`RecoveryThrottle`. A single-instance deployment makes the answer today *nothing to do*; the point
of the table is that the answer is written down before that changes.

| Per process | *n* replicas cost | What to do |
|---|---|---|
| **Client-assertion replay store**, when it is the in-memory one | **The property, not a bound.** Each replica holds its own set, so one captured assertion authenticates once *per replica* - and with `FEDERATED_CLIENTS` set, so does one federated token, which is single-use only through this store | Use `AddBoltwayPostgreSqlStores`. This is the only row where *n* > 1 breaks a security guarantee rather than loosening a budget, and startup cannot detect it - it checks that a store is registered, not that it is shared |
| `POST /login` throttle | *n* × the attempts before backoff, per account and per source | Accept, or put a shared limiter in front. Note `LoginThrottleOptions.ClientKey` if the proxy does not populate `RemoteIpAddress` |
| `/forgot` recovery throttle, when `PasswordRecoveryEnabled` is on | *n* × the reset mail one address can be made to receive - the abuse here is aimed at a person's mailbox rather than at this server | Accept, or front it. Off by default, so this row applies only to a deployment that turned the flow on |
| `/authorize`'s CIMD fetch budget and its negative-result breaker | *n* × the outbound fetches one `client_id` can provoke | Accept: the per-host limiter below is the bound that protects the stranger |
| `SafeHttpFetcher` per-host budget (60/min) | *n* × 60/min against any one origin | Accept, or front it. LESSONS #9's conduct point lives here |
| `ClientKeySource` cache, its memory of a failed fetch, and its unknown-`kid` refresh floor | *n* × the refetch rate against a client's `jwks_uri`, and against a trusted federated issuer's; *n* independent staleness windows, so a key an issuer retired can verify on one replica for up to `MaximumCacheLifetime` plus `StaleTolerance` after another has dropped it | Accept |
| `CimdClientResolver` cache | *n* × the fetches, and *n* windows in which a retired client document is still trusted | Accept |
| `JwksKeySource` cache (resource server) | *n* × the fetches against the authorization server's own JWKS | Accept |
| `UpstreamEndpointClient` per-host budget (federation) | *n* × the requests to an upstream identity provider | Accept |
| `UpstreamEndpointClient` per-host budget (the broker's GitHub mint, 600/min) | *n* × the mint requests one GitHub host receives from the broker | Accept. The broker caches no secret; what it keeps for approvals is in the three rows below |
| The broker's pending approvals and their challenges (`IApprovalStore`, in memory by default) | **Approvals break, not a budget.** A request held on one replica is unknown to another, so the approver's page, the signature and the client's pickup must all reach the replica that holds it, and a restart drops every waiting request (the client asks again). The ten-per-client cap is per replica too | Register a shared `IApprovalStore` before `AddBoltwayBroker`, whose `ReplaceAsync` is a compare-and-set across replicas; none is built. Until then, one replica, or every approval path routed to one |
| The broker's approver sign-ins and sign-ins in progress (in memory, no seam; at most 10 000 in progress) | An approver signed in on one replica is not signed in on another, and a sign-in started on one cannot finish on another | Sticky sessions for the browser paths, or one replica |
| The broker host's passkey file (`PASSKEY_FILE`, `FilePasskeyStore`) | Every write takes an exclusive handle on a sibling `.lock` file, so the server and the host's commands on one machine see each other's writes (`FilePasskeyStoreTests`, two stores over one file); over a network file system that lock is not measured. Replicas on two hosts each have their own file, and a passkey enrolled on one does not exist on the other | One host, or register a shared `IPasskeyStore` before the host does; its `AdvanceCounterAsync` must be a compare-and-set, or a cloned passkey's counter check is per replica |
| `AdminBff`'s in-memory `ITicketStore` | An operator is signed out whenever the load balancer moves them | Shared `ITicketStore`, or sticky sessions |

**Three things are not on this list because the production checklist already forces them**: durable
storage, a signing key shared between replicas, and a `RefreshTokenDerivationKey` that is stable
across instances. A per-process derivation key does not fail loudly - it makes the refresh grace
window work only when two racing requests land on the same node, which presents as flakiness.

## Alerting on revocation

`IntrospectionRevocationCheck` - how a resource server finds out that a grant behind a still-valid
access token has been revoked - **fails open**. When it cannot reach this server, the request is
allowed through and a warning is logged.

That is the right default: failing closed would turn one server's outage into an outage for every
resource server that trusts it. What it means is that revocation silently stops working for as long
as the two cannot talk, and nothing about the traffic looks wrong. So it needs an alert rather than
a dashboard.

Alert on `boltway.resource.revocation.check` where `outcome="failed_open"`, as a fraction of the
decisions that actually asked:

```
failed_open / (live + revoked + failed_open)
```

**`outcome="cached"` is excluded on purpose.** Including it makes the denominator a cache hit rate,
and the number then moves with traffic rather than with reliability - busy periods would look
healthier than quiet ones for no reason connected to whether revocation works.

**One `reason` deserves its own alert rather than a threshold.** `credential_rejected` is this
resource server's own introspection secret being wrong. It never recovers on its own, it does not
improve with a retry, and it presents as revocation quietly doing nothing forever. A percentage
threshold tuned for network trouble will not fire on it quickly, because it is 100% from the first
request and stays there.

The meter is off until the host names it - `AddMeter(ResourceServerMetrics.MeterName)` - and an
unnamed meter is not an error. It is silence that looks like a healthy system, which is the failure
this whole section is about, one layer down.

## Verified, not assumed

```
new-key 2026-08          → kid=2026-08 state=active alg=RS256
migrate                  → Applied 1 migration(s): 20260805023325_InitialSchema
GET /.well-known/jwks.json    kid=[2026-08]  n=oUEga_ROJCYxhdrl…
<restart>
GET /.well-known/jwks.json    kid=[2026-08]  n=oUEga_ROJCYxhdrl…   ← same key
```

That last line is the whole reason this host exists.

And the whole flow, against this host, with the `client_id` Claude publishes - dereferenced over
the network by the server, not stubbed:

```
GET  /authorize   client_id=https://claude.ai/oauth/mcp-oauth-client-metadata  → 303 /login
POST /login                                                                    → 303 /authorize
GET  /consent     "See your email address. | Read the knowledge base. | Write to it.
                   | Stay connected without asking you again."
POST /consent     decision=approve  → 303 https://claude.ai/api/mcp/auth_callback
                                        code=bw_ac_j4Y5mI…  state ok  iss=…
POST /token       → 200  scope="email docs:read docs:write offline_access"
                    sub=01KZB0MH1074XVDAQEJH924RBM  preferred_username=ada
                    email=ada@example.com          email_verified=false
POST /token       grant_type=refresh_token → same preferred_username, same email
```

`email_verified` is `false` because `new-user` does not verify an address and nothing else has -
which is the honest answer, and the reason the claim ships beside the address rather than instead
of it.

The resource server on the other end of that token attributed its commit to
`ada <ada@example.com>`. The same write, in the same run, with a token differing only in
those three claims:

```
author  = null
message = "…\n\nActor: 01KZB0MH1074XVDAQEJH924RBM"
```

Same key, same subject, same request. The difference in what git records is the claims.

## How long it takes to start

Measured before this mattered, and kept because it is a fact about the host rather than about
any one platform: process start to the first `200` from `/health`, Release build, against a real
PostgreSQL, five runs.

```
2468 ms   cold page cache, nothing JITted
 546 ms   577 ms   586 ms   547 ms   warm
```

So the application contributes about half a second warm and two and a half seconds on a genuinely
cold start. It is what a healthcheck's `start_period` has to clear, and it is what to weigh
against keeping an instance warm on a platform that scales to zero.

This number was written down inside a Cloud Run deploy workflow that no longer exists. It moved
here rather than going with it, because a measurement is the expensive part and the deployment
target is not.
