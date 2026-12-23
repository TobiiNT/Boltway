# Capabilities

Four states, and keeping them apart is the whole point of this file.

| State | Where |
|---|---|
| **On, with no flag** | The table in [`README.md`](../README.md#what-you-get) |
| **Built, off by default** | [below](#built-and-off-by-default) |
| **Absent on purpose** | [below](#absent-on-purpose) |
| **Not built yet** | [below](#not-built-yet) |
| *(built, on, and not advertised)* | [a fifth state, found and closed](#a-fifth-state-found-by-looking--closed-2026-08-23) |

**Off is not absent, and unbuilt is not refused.** Two categories - absent on purpose, and absent
because nobody wrote it - leave no room for *present, and not switched on*. A capability that grew
a default therefore got filed as one of the two and stayed there: `client_credentials` sat under
"deliberately not implemented" for a release after it was implemented. Under-claiming is the safe
direction to be wrong in, which is exactly why it survived - nothing breaks, and nobody looks.

The rule underneath all of it is **N-06: never advertise a capability you do not have.**
`MetadataHonestyTests` enforces it on the metadata document. This file is the prose half, and a
person reading is what keeps it true.

---

## Built, and off by default

**This section exists because its absence made the next one wrong.** Two categories - absent on
purpose, and absent because nobody has written it - have no room for *present, and not switched on*,
so a capability that grew a default got filed as one of the two and stayed there.
`client_credentials` sat under "deliberately not implemented" after it was implemented.
Under-claiming is the safe direction to be wrong in, which is exactly why it survived: nothing
breaks, and nobody looks.

Off is the right default for every row here. The point is that "off" and "absent" are different
words.

| Capability | Turned on by | Why off |
|---|---|---|
| `client_credentials` grant | adding the name to `GrantTypesSupported` | `Token/ClientCredentialsGrant.cs`, and an arm in `TokenEndpoint`'s dispatch. Narrowed on purpose: the client names an **owner** and the token is issued for that account. A client acting purely for itself is refused with `ReasonCode.ClientHasNoOwner`, because a `sub` that is a client id resolves against no account, so roles and attribution have nothing to read |
| `/introspect` | `IntrospectionEnabled` | it answers questions about somebody else's token, so an unnecessary one is a surface that exists to be probed |
| `private_key_jwt` client authentication | adding `ClientAuthMethod.PrivateKeyJwt` to `TokenEndpointAuthMethods` | RFC 7523. The client signs an assertion with its own key and this server verifies it against the `jwks_uri` in the client's metadata - an outbound fetch to a URL the client chose, which is why it goes through the guarded fetcher and why enabling it is a decision rather than a default. Both vendors currently offer `none` beside it and this server prefers `none`, so switching it on changes nothing for them; it changes what a client that offers **only** assertions gets. Startup refuses the method without an `IClientAssertionReplayStore` |
| Federated client credentials | `FederatedClientCredentials.Enabled` plus a trusted issuer per client (`FEDERATED_CLIENTS` in the host image) | A service account authenticates at `/token` with a short-lived JWT from an external issuer the deployment trusts for it - a CI system's per-run identity token - so no long-lived secret is stored where the job runs. `client_credentials` only, and the token is exactly what the account's secret would obtain. Off because trusting an issuer is a decision about somebody else's key set: every trusted issuer needs at least one exact claim constraint, refused at startup without one, because a shared issuer signs every tenant's tokens alike. **Advertises nothing**: no registered metadata value names it, and `private_key_jwt` would be a false claim. Single-use through the assertion replay store, so read the first row of *Before the second replica*. `spec/REQUIREMENTS.md` §12 |
| `/revoke` | `RevocationEnabled` | RFC 7009. Confidential clients only - `none` is never advertised for it, because an endpoint that accepted an unauthenticated caller would revoke on anyone's say-so. Revoking either token type revokes the grant behind it: the denylist is keyed on the grant and access tokens are signed rather than stored, so "revoke this access token and leave the session running" is not a state this server can represent |
| `/logout` | `EndSessionEnabled` | routed by `MapInteraction`, not by `MapBoltwayAuthorizationServer` - it is a page |
| Administration API and CLI | `AdministrationEnabled` | one `UserAdministration` behind both callers, with `RealmId` threaded through every lookup. CLI verbs over accounts (`new-user`, `set-role`, `set-password`, `disable`/`enable`, `set-email`, `revoke-sessions`, `anonymise` and more), roles, groups and service accounts, uncounted here because a count kept by hand drifts (the host's `help` prints the full list) - and `/admin/users` list-create-read-patch plus password reset, session revocation and anonymise, and `/admin/audit` over an append-only audit log. Bearer-only: an architecture test over the routing table refuses a cookie principal on it (N-17) |
| A narrow scope for reading who is in one group (`E-57`) | `groups:members:read`, on when `AdministrationEnabled` is, advertised with the other administrative scopes (`ADMIN_API` in the host image) | `GET /admin/groups/{name}/members/flattened` answers `{"group", "members": [{"handle", "active"}]}`: nested groups opened, each account once, ordered by handle, a disabled account flagged and not removed. No subject, address, role or group name, so a resource server can ask who is in a group without a credential that reads the directory. `users:read` is accepted on the same route and nothing else is: the scope is refused on every other `/admin` route, which a test walks from the routing table. Gated like `users:*` and `roles:*`: `AdminRoleScopePolicy` withholds it from an account whose role is not one the deployment named. A disabled account is flagged `active: false`, an anonymised one appears under its tombstone handle, also inactive, and an account the directory no longer holds or one from another realm is left out, not listed blank. Not audited, like every `/admin` read. Measured only against the in-memory stores and a stubbed principal in this repository's tests, not against PostgreSQL or a live token |
| Administration over MCP (`E-51`, `E-53`, `E-55`) | `AddBoltwayAdministrationMcp` and `MapBoltwayAdministrationMcp` from `Boltway.AuthorizationServer.Mcp` (`ADMIN_MCP` in the host image, which requires `ADMIN_API`) | the account directory in the hands of a model, which may be reading strangers' documents through another connector in the same session. Reads, and only the writes that are cheap to undo, on the admin API's own resource and scopes. Writes never touch a role in `ProtectedRoles`, an account holding one, or the caller's own account, and are all refused while `ProtectedRoles` is empty. Everything else - a protected role, a role's permissions, a credential - can only be proposed (E-55) for a person to approve from another client (E-54, the admin UI's `/proposals`). **Not on NuGet**: `IsPackable=false` until somebody decides the shape is worth an id that cannot be taken back; the host image carries it |
| Self-service API (`/account/*`) | `SelfServiceEnabled` | `E-33`–`E-38`, bearer-only. A person reads their own account, changes their own password with the current one, sees and ends their own sessions, and sees and withdraws what they have approved |
| Self-service pages (`/me`, `/me/password`, `/me/sessions`, `/me/consents`) | `SelfServicePagesEnabled` | `E-46`, the same actions as a browser page, with one difference in what is listed: `/me/sessions` is a narrower view than `/account/sessions` (it leaves out grants that have lapsed and folds grants written seconds apart that read the same, `SessionMergeWindow`; `docs/USER-MANAGEMENT.md` says how, and that ending everything still reaches what it leaves out). Cookie-authenticated with antiforgery, and refuses a bearer - the mirror of the row above, on purpose |
| Password reset by email (`/forgot`) | `PasswordRecoveryEnabled` | `E-39`–`E-44`. Startup refuses it without an `INotificationSender`, and the sign-in page draws the link only when it is on, because a dead link is worst for the one person least able to recover from it. `/forgot` is a page rather than a link to `E-39`, which answers JSON - pointing a browser at the endpoint would have shown somebody a line of JSON |
| Access-token revocation actually taking effect | `IAccessTokenRevocationCheck` on the resource server, plus `/introspect` here | signed tokens are not looked up, so without it a revoked grant lags by one access-token lifetime |
| Durable storage | `AddBoltwayPostgreSqlStores(...)` instead of the in-memory call | see the next section for the sample's wiring and for why not the SQLite one |
| Remembered consent | registering `RememberedConsentPolicy` (`REMEMBER_CONSENT` in the host image) | a repeat authorization completes with no page in front of the user, which is the point and also what makes it a decision. Reaches confidential clients, and public ones only where the next row applies; every client that describes itself is still asked every time (N-14) |
| A public client remembered because its redirect proves who it is | `RedirectProvesIdentity` on a client registered by hand (`"redirectProvesIdentity": true` in `CLIENTS`) | RFC 8252 §8.6's own exception, and OAuth 2.1 -18 §7.3.2's for a browser-based application, taken on an operator's word and refused at startup unless every redirect URI is `https`. Does nothing without the row above |
| A browser application's refresh tokens that stop on a fixed date | `RefreshTokenExpiryIsFixed` on a client registered by hand (`"refreshTokenExpiryIsFixed": true` in `CLIENTS`) | OAuth 2.1 -18 §9.3.2: a rotated refresh token keeps the expiry of the one it replaced, so a family never outlives the first token. Off, rotation slides the expiry forward, which every other kind of client keeps |
| The address in a client's ID token | `IdTokenCarriesEmail` on a client registered by hand (`"idTokenCarriesEmail": true` in `CLIENTS`) | the address goes out on `/userinfo`, which is where OIDC Core §5.4 puts a scope's claims when an access token is issued. On, for a relying party that reads only the ID token, such as an identity-aware proxy: `email` and `email_verified` in the ID token when `email` is granted |
| Sign-in sessions that survive a browser restart | `PersistentSessions` (`PERSISTENT_SESSIONS` in the host image) | off, closing the browser is a sign-out, which is the answer a shared machine needs. On, only signing out is, and revalidation is what still ends a session from elsewhere |
| Which accounts may use a client, or obtain a token for a resource, at all | `AllowedRoles` on a client registered by hand or on a `ResourceRegistration` (`"allowedRoles": "role-a role-b"` on an entry in `CLIENTS` or `RESOURCES`) | off, every account in the directory may sign in to every client, which is what a single-application deployment wants. On, an account holding none of the listed roles is refused with `access_denied` at `/authorize`, before consent, and a grant it already holds ends at its next refresh. The resource's list is the one that reaches a client describing itself by a metadata URL, which has no entry to carry one. `IScopeEntitlementPolicy` cannot do this: it never sees the client, and a bare `openid` sign-in leaves it nothing to remove. X-45 |
| A resource named by a path under it as well as by its own URL | `ResourceRegistration.Aliases`, or `aliases` on a `ConfiguredResourceRegistry.Create` entry (`"aliases":"https://api.example.com/mcp"` on an entry in `RESOURCES`) | for a resource server whose RFC 9728 metadata names its origin while an MCP client refreshes with the MCP endpoint's URL under it, which was refused with `invalid_target` and sent the person back to sign in. A `resource` exactly equal to an alias resolves to its registration at `/authorize` and `/token`: the grant and `aud` carry the registration, and a refresh naming the alias on a grant for the registration is served. Not a resource of its own: no scopes, never a default, not counted in a service account's audience. A client that asked for the alias receives a token valid at everything the registration serves, wider than the URL it named, so an alias is for a URL served by the same resource server under the same trust; a grant never refreshes into a registration it does not record, and an alias is served only to a client the registry's `ResolveAsync` serves the registration itself. Off because a second name for a resource is a decision about which URLs mean the same server; refused at startup unless it is a canonical `https` path on the registration's origin and under its path, with no query and no `.` or `..` segment, not a registration and not repeated, every problem named at once. X-23 |
| A `groups` claim: every group the subject belongs to, nested ones flattened | `GroupsClaim.Enabled` (`GROUPS_CLAIM` in the host image), with `ClaimName` (`groups`), `MaxGroups` (100) and `IncludeInIdToken` (off) | off so that an upgrade changes no token anybody issues, and because the claim says something true only once a deployment has populated its groups. Groups are realm data with a stable name, a display name, and members that are accounts or other groups; a loop is refused when it is written, naming the chain. The claim carries **names**, matched ordinally by a resource server with no lookup. Over the limit the token is refused (`invalid_grant`, X-44), before a code is redeemed or a refresh token rotated, and never truncated. A `client_credentials` token carries the groups of the account its client acts as. Removing a member reaches their **next** token, up to one access-token lifetime late, unless the resource server checks revocation. Managed through E-56 and the host's group verbs whether the claim is on or not; `IGroupStore` in every storage package |
| Roles for a provisioned account, chosen by one upstream claim | `ExternalLoginOptions.ProvisioningRules` (`EXTERNAL_PROVISION_ROLES` in the host image), under `UnknownIdentity = Provision` | an exact claim value - Google's `hd` is the case it was built for - gives a first federated sign-in its own roles instead of `AccountDefaults`. Off because it widens what a stranger is born holding, on the strength of an upstream's assertion. At account creation only, first match wins, exact and whole. Startup refuses a rule under `Refuse`, on a scheme no provider serves, or on a claim the provider says it never surfaces (`IExternalIdentityProvider.SurfacedClaims`) |

`/userinfo` is **on** by default, so it is in [What you get](../README.md#what-you-get) rather than here. It is
the one endpoint of this kind that discloses only what the caller's own access token already

## Absent on purpose

These are absent on purpose. The rule is N-06 - never advertise a capability you do not have - and
each of these was measured returning `404` while the discovery document promised it.

- **The jwt-bearer assertion grant** (`urn:ietf:params:oauth:grant-type:jwt-bearer`). It and
  `client_credentials` were both once accepted by configuration with no handler behind them.
  `KnownGrantTypes` now lists exactly the grants `TokenEndpoint`'s dispatch has an arm for, so
  enabling a name with nothing behind it is a startup failure rather than a runtime surprise, and
  `MetadataHonestyTests.Every_advertised_grant_has_a_handler` drives every listed name through
  `/token`. `client_credentials` has since grown an arm and moved to the table above; this one
  has not.
- **A second `authorization_servers` entry on the resource server.** RFC 9728 permits an array;
  Claude reads only the first. A second entry would be advertised and then refused.
- **Persisting a CIMD client.** A hundred sequential CIMD connections leave the client table
  unchanged, by design. The cache is in memory, bounded and expiring.
- **Pairwise subject identifiers**, and now with no seam pretending otherwise.
  `ISubjectIdentifierService` used to sit under *not built yet* as "exists and nothing on the token
  path calls it", which was true and was the wrong thing to keep: its signature took a `UserAccount`
  and a `ClientRecord`, while the token path carries a `SubjectId` off the grant and never loads an
  account. Wiring it would have meant a store read per token issuance, so it would not have saved
  the hunt through call sites it existed to prevent - a seam that did not fit its own seam. A seam
  nothing can call is a claim that a decision has been made, and deleting it is how the claim stops
  being made. Pairwise, if ever wanted, is `(subject, client)` threaded through `TokenIssuer` and
  `UserInfoEndpoint` plus a salt that is permanent once set.

`/revoke` and `private_key_jwt` are **not** on this list any more; both are built and both are in
the table above. That closes the set that started it - `/userinfo`, `/logout`, `/introspect` and
`/revoke` were the four endpoints this server advertised and did not serve, and each one now routes

## Not built yet

Not decisions. Gaps. [`ROADMAP.md`](../ROADMAP.md) is the wider version of this list - what an
authorization server gets judged on, measured against Keycloak on a named commit - and says plainly
that nothing in it is committed to. What is here is narrower and closer to the code.

- **A credential broker: mints GitHub installation tokens over HTTP and MCP, with approvals signed by a passkey; revoking a wider token is not built.** A third
  deployable that gives a client holding only this server's token a short-lived, narrowed
  credential to a third-party service (a GitHub App installation token first), from rules the
  deployment owns, with a WebAuthn-signed approval for what a rule marks. Design:
  [`decisions/credential-broker-2026-12.md`](decisions/credential-broker-2026-12.md) and
  `spec/REQUIREMENTS.md` §13.

  **What exists:** `hosts/Boltway.Broker.Host` over `src/Boltway.Broker`. It validates access
  tokens this server issued for the broker's own resource, through `Boltway.ResourceServer` (S-71),
  and takes the client from the token's `client_id` claim, the one this server writes; `/health`
  and the protected-resource metadata are anonymous and every other path needs a valid token. It
  reads a rule file at startup and refuses to start on any problem with it, or with its settings,
  naming all of them at once (S-76, S-83). The matcher decides a request - default deny, a subset
  of one rule, strictest wins in any order, exact strings (S-72 to S-75) - and logs one attributed
  line per decision (S-79). `SecretValue` is the one type that holds a secret, with an
  architecture test naming the one type that may read it, the JWT signer (S-77). `ISecretSource`
  is the seam secrets are read through, with no default in the library: a host that registers none
  refuses to start (S-83). `FileSecretSource` reads each secret from a file named by its id in one
  directory, as Docker and Compose mount them, refusing an id that could name another file and, on
  Unix, a file its group or other users can access; the host registers it from `SECRET_DIRECTORY`
  (decision record section 4.4).

  `POST /v1/github/token` with `{"repositories": [...], "permissions": {...}}` mints a GitHub App
  installation token for exactly that request when one `allow` rule for the client covers it: the
  App's JWT is signed RS256 with its private key, read through `ISecretSource` on every mint, and
  the request goes through the guarded transport to the installation's `access_tokens` endpoint
  with the request's repositories and permissions and nothing else (S-73, S-78). The answer is
  `{token, expires_at, repositories, permissions}` with `Cache-Control: no-store`. An answer from
  GitHub that covers more than was asked, or that could not be checked, is refused with `502` and
  the token is not handed out (S-73); a status other than `201`, a redirect, an answer over the cap
  or a malformed body is `502` naming the status and never the body (S-78). Every mint, refused or
  not, logs the client, the rule, the request and the outcome, never the token (S-79). The App,
  its installation and the key's secret id are settings; the API's base URL defaults to
  `https://api.github.com` and can name a GitHub Enterprise Server. What GitHub accepts and answers
  is from its documentation, not measured against GitHub.

  `/mcp` is an MCP endpoint (Streamable HTTP, `Boltway.Mcp` over the SDK) behind the same token
  check (S-84). `github_token` takes the route's two arguments and goes through the same type the
  route does, `GitHubTokenIssuer`, so the client, the decision, the mint, the refusal codes and the
  log lines are one implementation rather than two that agree; a refusal is a tool error carrying the
  code and the rule's id. `list_rules` answers the calling client's own rules, read-only. The SDK
  logs whole messages at `Trace`, the minted token included, so the broker keeps its log categories
  out of `Trace` whatever the configuration says, and never logs them at a lower level than the
  configuration asks for (S-77, measured 2026-12-04).

  The emergency lock (S-82): one setting, `EMERGENCY_LOCK=true` (`BrokerOptions.EmergencyLock`),
  makes the broker refuse every credential request and every tool call as `broker_locked` with one
  sentence, `423` on the route before its body is read and a tool error on every MCP tool,
  `list_rules` included, before its arguments are read, any rule decided or GitHub asked (MCP's own
  `initialize` and `tools/list` still answer, and mint nothing); each refused call logs one line naming the client and the call. The token check
  still answers first, and `/health` still answers `200`, as `{"status":"locked"}`. It is read at
  startup, so turning it on or off is a restart. It is checked at the two doors rather than in the
  mint path, so the approval routes and `approval_status` are covered because they are mapped in
  the group the lock guards; a test reads the routing table and the tool listing to hold that. A
  token minted before the lock is not revoked.

  Approvals (S-80, S-81), on when the `APPROVAL_*` settings are (`BrokerOptions.Approval`); a rule
  file with an `approve` rule and approvals off is a failed start. A request an `approve` rule
  covers and touches (at or above its levels; below them only an `allow` gives anything) is stored with the SHA-256 of its canonical form for ten minutes and answered `202
  {approval_id, approval_url, expires_at, rule_id}`, or over MCP a tool error `approval_required`
  carrying the same; `IApprovalNotifier` is told, and has no way to answer. The approver opens
  `/approve/{id}`, signs in at this authorization server as a public client with PKCE (the ID
  token's nonce, audience, issuer, signature, expiry and type each refused under its own code, the
  `state` taken once), and signs a
  WebAuthn challenge made of random bytes and the request's hash, single-use and at most three
  minutes old. The broker checks the type, challenge, origin, RP ID hash, user presence and
  verification, the signature (ES256 or RS256), a counter that must advance where the passkey keeps
  one, that the passkey is enrolled to the signed-in subject, and that the rule's `approvers` name
  that subject; each failure is its own code. The token is minted when the client that asked
  collects it, at `POST /v1/approvals/{id}/token` or with the `approval_status` tool, exactly as
  stored and once, under the rule and approvers it was held with; a pickup that mints nothing, an
  abandoned one included, leaves it approved for another try. A first passkey is enrolled only through a one-time link the host command
  `enrol-passkey <subject>` prints, fifteen minutes (checked again when the passkey is stored), for
  that subject; a later one needs an
  assertion from one the person already has. The seams are `IApprovalStore`, `IPasskeyStore` and
  `IApprovalNotifier`, with in-memory stores and a notifier that logs; the host registers a file
  passkey store from `PASSKEY_FILE`, which its commands share. A translation of the approval pages
  (`IStringLocalizer<ApprovalTextResources>`) whose placeholders differ from the English is a failed
  start. **Measured with software
  authenticators and fixed vectors only**: no real phone, security key or browser has been through
  it.

  The host ships as an image, `ghcr.io/<owner>/boltway-broker`, built and tagged by the same CI
  matrix as the other two hosts; it runs as uid 1654, the owner a secret file must have
  (`hosts/Boltway.Broker.Host/README.md`).

  **What does not:** pending approvals and approver sign-ins are per process, so a second replica
  needs a shared `IApprovalStore` and sticky sign-ins (the host README's *Before the second
  replica*); no shared store is built. A token GitHub minted wider than the request is refused but not revoked, so it lives at
  GitHub until it expires; revoking it is not built. The Bitwarden adapter the design first named
  was measured and not built: its native library does not load on the Alpine image the other hosts
  use, and its licence is not open-source (`spec/bitwarden-sdk-native-2026-12-04.md`). The owner
  chose mounted files instead, which keep the same trust root and give up the store's audit trail
  and rotation (decision record section 4.4).
  **Not on NuGet**: neither project packs, by the decision record's section 4.8.
- **Dynamic client registration (RFC 7591).** `ClientRegistrationProfile.DynamicRegistration` exists
  and **selecting it is a startup failure**, with a message naming CIMD as the way out. Nothing
  routes `/register`. Refusing at startup rather than quietly not advertising is deliberate: a
  deployment that asked for dynamic registration wants it, and publishing a document without it and
  starting anyway answers a different question than the one the operator asked.
- **SQLite does not meet the concurrent-redemption requirement.** It is a supported provider for
  development and is not one for a deployment. Under concurrent load
  `Redeeming_many_times_in_parallel_still_succeeds_exactly_once` intermittently fails with
  `SQLite Error 1: 'cannot start a transaction within a transaction'` - reproducible in roughly a
  third of runs of the storage contract, one worker in sixteen, and **undiagnosed**. What is known,
  what was wrongly recorded as ruled out, and what is now measured is on
  `SqliteRelationalStoreBehavior`. Pooling is off for a SQLite file database because a pooled handle
  is the one poisoning route that has been demonstrated; that removes a route, not the cause, and is
  not recorded as a fix. PostgreSQL is unaffected and runs the same contract.
- **The samples still wire the in-memory stores**, so a sample loses everything on restart. Durable
  storage itself is built: call `AddBoltwaySqliteStores(connectionString)` or
  `AddBoltwayPostgreSqlStores(connectionString)` instead of `AddBoltwayInMemoryStores()`, and run
  `dotnet ef database update` as a deploy step - neither call creates or migrates the database,
  deliberately.
- **Rate limiting beyond `/authorize`'s CIMD fetch and `POST /login`.** Those two are bounded (X-31,
  and `DESIGN.md` §4.1 gives the numbers and the measurements). Nothing else is: there is no
  ASP.NET Core rate limiter, no per-subject budget, and no load shedding at `/token`. **And every
  limit that does exist is per process** - each instance counts only its own traffic, so a fleet of
  *n* replicas admits *n* times each number and a caller spread across the fleet is counted
  separately by each. They bound what one instance can be made to spend; they are not an account
  lockout and not a fleet-wide quota. Put a shared limiter in front if you need one, and read
  [Before the second replica](../hosts/Boltway.AuthorizationServer.Host/README.md#before-the-second-replica) first - the limiters are one row of a
  longer list, and one of the others is a security property rather than a budget.
- **A kid-miss trigger on the resource server's key source.** `JwksKeySource` fetches the
  authorization server's discovery document, checks its `issuer`, reads `jwks_uri`, and refreshes in
  the background as the snapshot ages, so a rotation no longer stops a resource server dead. What it
  does **not** do is react to a token naming a `kid` it has not seen:
  `ProtectedResourceOptions.SigningKeySource` is synchronous and on the request path, so there is
  nowhere to await a fetch, and `CurrentKeys` deliberately returns the stale snapshot rather than
  blocking.

  That is survivable because of `PublishLeadTime`, not because it does not matter. A key ring
  publishes a key at least `PublishLeadTime` before it signs - 24 hours by default, floor ten
  minutes - and `CacheLifetime` defaults to five, so an ordinary rotation is seen long before it is
  used. **An emergency rotation that skips the lead time is the case with no cover**, and there the
  first token signed by the new key is rejected and the ones after the next refresh are not.

  Assign `JwksKeySource.CurrentKeys` to `SigningKeySource`, not to `SigningKeys` - the list is
  mutable state a request enumerates while a refresher writes it, which is a rotation-day failure of
  its own. `services.AddJwksSigningKeys(issuer)` from `Boltway.ResourceServer` wires the source,
  primes it at startup, and refuses to start without keys. It lived in `Boltway.Mcp` until 0.4.0,
  where a resource-server author did not find it and wrote it again by hand; that call still works
  and is obsolete.
- **Upstream identity providers other than one.** Federated sign-in ships -
  `Boltway.Federation.Oidc` is a generic OpenID Connect relying party and
  `Boltway.Federation.Google` is configuration over it - but only one has been driven against
  a live provider's real behaviour, and that one is a fake this repository hosts. Nothing here has
  talked to Google, Entra or Okta; the discovery form probed is OIDC Discovery's append spelling
  only, and an upstream that omits the `typ` header on its ID tokens is refused. D-10's
  `sub`-disambiguation concern is unchanged: a second issuer is the point at which it starts to
  matter.
- **Multi-target for the resource server package.** `DESIGN.md` calls for `net8.0;net10.0`. It is
  `net10.0` only, and [the README](../README.md#running-it) has the measured
  reason and what it would cost.

- **Four protocol surfaces the token endpoint and `/authorize` do not have.** Each is absent
  because nobody built it, not because anything decided against it, and each is written here with
  what it would buy rather than as a to-do:
  - **The device authorization grant.** There is no second endpoint issuing a user code for a
    client that cannot open a browser. Every flow here assumes a redirect, which is true of the
    clients measured so far and stops being true the moment one runs somewhere without a browser
    at all - a terminal, a headless agent, a device.
  - **Pushed authorization requests.** An authorization request arrives entirely in the query
    string, so its parameters cross the user's browser and land in logs and history. Pushing them
    to a back channel first and passing a reference instead is the mitigation, and it is also the
    only way to make a request that is too large for a URL work at all.
  - **Token exchange.** There is no way to trade one token for another, so a service that holds a
    token for one audience and needs one for a second has to send the user back through
    `/authorize`. That is the delegation case, and it is the shape a chain of agents acting for one
    person takes.
  - **Encrypted ID tokens and userinfo responses.** Both are signed and readable. Signing proves
    who wrote a token; it does nothing to stop whoever holds it from reading the claims inside.
    Every claim this server puts in an ID token is therefore visible to the client, which is
    correct today because the client is the audience - and would not be if a token ever had to
    pass through a party that must forward it without reading it.

  None of the four is required by the client behaviour captured in `spec/`, which is why the
  absence has cost nothing yet. That is a measurement of the clients this has met, not a property
  of the protocol.

- **`acr` is neither emitted nor advertised, and the two agree.** No authentication-context class
  reaches a token and the metadata document claims none. Listing this under a gap rather than under
  *absent on purpose* is deliberate: nobody has decided it, and a deployment that federates to an
  upstream carrying step-up context has nowhere to put it.

**Two things landed narrower than their design and say so here as well as in code.** The
administrative audit entry is written *immediately after* the change rather than in the same
transaction, because every relational store here creates its own `DbContext` per call. And revoking
sessions kills refresh chains but reaches **access tokens already issued** only where a resource
server asks: those tokens are signed rather than looked up, so nothing about them changes when a
grant is revoked. `IGrantStore.IsRevokedAsync` is the denylist, `/introspect` is how a resource
server reads it, and `IAccessTokenRevocationCheck` is what calls it on the way in - all three off
unless a deployment turns them on, and a deployment that has not is back to one access-token
lifetime of lag. Designed in [`docs/USER-MANAGEMENT.md`](USER-MANAGEMENT.md), requirements in
`spec/REQUIREMENTS.md` §11.

## A fifth state, found by looking - **closed, 2026-08-23**

The four states above are what a capability can be *in*. There was a fifth this file had no box
for, and it took measuring the discovery document against the code to see it: **built, on, and not
advertised.**

`/authorize` honours four values of `prompt` - `none`, `login`, `select_account` and `consent` -
and the metadata document named none of them. A client reading discovery to decide whether it may
ask for a silent refresh found no answer and had to conclude it may not, so a capability that
existed was one nobody could discover.

**Fixed in the same pass that found it.** `prompt_values_supported` is published, and
`The_advertised_prompt_values_are_exactly_the_ones_authorize_acts_on` pins the list to the code
that reads the parameter rather than to a second list written by hand - so a fifth value honoured
without being advertised fails, and so does advertising one nothing reads. The entry stays because
the reasoning below is why the test exists, and because the state it names can recur on any other
field the document could carry.

**This is N-06 pointing the other way.** That rule refuses to advertise what is not served, and the
whole of `MetadataHonestyTests` runs in that direction: every advertised endpoint answers, every
advertised grant has a handler, the sweep catches a promise with a `404` behind it. Exactly one of
its four assertions runs both ways - the advertised claims are *exactly* what the two token
surfaces emit - and that one exists because a claim list that under-states is as wrong as one that
over-states. Nothing extends the same reasoning to anything else the document could name.

Over-advertising is the expensive direction and is guarded. Under-advertising is the cheap
direction, which is why it went unseen for a release: nothing breaks, no test goes red, and the
only cost is a client taking the long way round. There are now two assertions running
served-to-advertised rather than one, and no reason to think four is the end of the list.
