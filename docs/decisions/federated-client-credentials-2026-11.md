# Federated client credentials

**Date:** 2026-11-30 · **Status:** decision record · **Scope:** the authorization server's token
endpoint and client authentication. Requirements: `spec/REQUIREMENTS.md` §12, `S-63` to `S-70`.

A confidential client authenticates at `/token` with a short-lived JWT minted by an external issuer
the deployment trusts for that client, instead of with a secret or a key of its own. The motivating
case is a CI system that mints an identity token per run: the run obtains an access token through
`client_credentials`, and no long-lived secret of this server's is stored in the CI system at all.

**Nothing in this record is a measurement of any real issuer.** The design is written against the
shape such tokens commonly take - an `iss` per platform, a `sub` naming the job's origin, a few
minutes of lifetime - and is tested against a fake issuer this repository runs. Which claims a
given platform emits, and what they contain, is the deployment's to read from that platform's own
documentation; this server compares strings and assumes nothing about them.

## 1. What it is, in one request

```
POST /token
grant_type=client_credentials
client_id=ci-deployer
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<the external issuer's token>
resource=https://connector.example.com/mcp
```

The token that comes back is the one the client's service account would receive with its secret:
same owner, same scopes, same audience, same lifetime, no refresh token. Federation changes how the
client proves itself, never what it gets.

## 2. The readings considered

### 2.1 Where it lives: a new method, or a mode of the assertion authenticator

**Chosen: both halves of it, separately.** A new verifier, `FederatedClientAssertionAuthenticator`,
beside `ClientAssertionAuthenticator` rather than inside it; and a new `ClientAuthMethod` value,
`FederatedClientAssertion`, with two narrow roles.

- **A separate verifier, because every check means something different.** For `private_key_jwt` the
  issuer is the client, the keys come from the client's own `jwks_uri`, and accepting two audience
  spellings is harmless because the client minted the assertion for nobody else. For a federated
  credential the issuer is a third party, the keys are the deployment's choice, and the token was
  minted by a platform that mints the same shape for thousands of other subjects - so audience must
  be exact and claims must be constrained. One code path would give each check two meanings
  selected by a branch, and a confusion between the two methods would live in that branch.
- **The enum value exists because "no secret" would otherwise mean "public".** A configured service
  account with no secret hash resolves as a public client, the authenticator correctly accepts a
  public client presenting nothing, and `client_credentials` then mints the owner's token for anyone
  who knows the id. Registering such a client as `FederatedClientAssertion` makes it confidential
  and gives it exactly one method, so the existing rule - a client uses only the method it
  registered - refuses a secret, a self-signed assertion and nothing at all, with no new rule.
- **A client registered for anything else keeps its method beside federation.** A stored service
  account has a secret; trusting an issuer for it as well lets it use either, each configured
  separately. That is the migration path off a stored secret, and it is the reading of "unless
  separately configured" in the brief.

**Rejected: a mode of `ClientAssertionAuthenticator`**, for the reason in the first bullet.
**Rejected: federation as the only meaning of the enum value** (trust implied by the registered
method alone), because a stored client cannot carry that method - the relational stores derive the
method from whether a secret hash exists - so it would have made federation unreachable for every
service account created through the administration surface.

### 2.2 Where the trust lives

**Chosen: `AuthorizationServerOptions.FederatedClientCredentials`, keyed by client id**, bound by
the host from `FEDERATED_CLIENTS`. Not on `ClientRecord`, and never from anything a client sends or
publishes. A client that could name its own trusted issuer could name one it controls; a CIMD
document is exactly such a thing, and the record type is what a CIMD resolver produces. Options
also keep it out of storage, so there is no schema change and no administrative write path that
could widen trust at runtime.

**Rejected: a field on `ClientRecord` and a column in the clients table.** It would have needed a
migration in two providers, an admin API to set it, and an argument for why a CIMD resolver could
never fill it - three things to get right instead of zero.

### 2.3 The wire: client assertion, or token exchange

**Chosen: RFC 7521/7523 client authentication** - `client_assertion_type` jwt-bearer, the external
token as `client_assertion`, the client's own `client_id`, at `grant_type=client_credentials`.

**Rejected: RFC 8693 token exchange.** Token exchange trades a subject token for a token about that
subject; here the external token is not the subject of anything issued - the issued token's subject
is the service account's owner - it is the *client's credential*. Modelling it as exchange would
have issued a token whose subject was chosen by a request parameter, opened a second grant to
secure, and contradicted `D-04`, which defers token exchange for reasons that still hold. The
client-assertion form also changes nothing for a client library that already supports
`private_key_jwt`: the only difference is who minted the assertion.

### 2.4 What metadata says

**Chosen: nothing.** No `token_endpoint_auth_method` value naming this was found (searched
2026-11-30; not finding one is not evidence there is none). Advertising `private_key_jwt` - the
method whose wire it shares - would tell every CIMD client declaring `private_key_jwt` that it can
authenticate with its own key, which is false wherever that method is off: `N-06`. An invented
value would be a claim no client could act on. And no client can discover its way into federation
anyway, because the trust is configured for it in advance.

The brief asked that the capability be "advertised only when enabled, and honest when enabled".
This reads that as: when off, the document mentions it nowhere; when on, nothing the document says
becomes false. `MetadataHonestyTests` holds the document byte-equal across the switch. **This is a
reading, and it is flagged as one in the pull request.**

## 3. The decisions inside it

- **An issuer with no constraint is refused at startup.** A shared issuer signs every tenant's
  tokens with the same keys, and where a tenant chooses the audience its tokens carry, the audience
  narrows nothing either - so the issuer alone identifies a platform, not a service account. The constraint is the boundary. At least one is
  required - a required claim or an allowlisted one - and `sub` is the usual choice; it is not
  mandated, because some deployments constrain a claim that is narrower than `sub`.
- **Exact string matching only.** No trimming, case folding, prefix, wildcard or pattern; a
  non-string JSON value never matches; a configured value containing `*` is refused rather than
  compared literally, because an operator who wrote one meant a wildcard. One claim may carry an
  allowlist, for "these three branches". Prefix matching was considered and not added: on a claim
  like `repo:org/app:ref:refs/heads/main`, a prefix of `repo:org/app` also matches
  `repo:org/app-fork`, and every prefix rule over somebody else's claim vocabulary is a place for an
  unintended subject to fit.
- **Audience is exact and single.** Default: this server's issuer. A token naming this server and
  another was minted for both.
- **Lifetime is bounded at both ends.** `exp - iat` and `exp - now` must each be within
  `MaxTokenLifetime` (10 minutes, at most an hour), so neither a long-lived token nor a misleading
  `iat` gets through. `iat` is required for the same reason.
- **Time is judged against the injected clock.** The JWT validator reads the system clock, and
  `TokenValidationParameters.TimeProvider` is not public in Microsoft.IdentityModel 8.23.0 (checked
  2026-11-30), so lifetime is checked by this code rather than by the validator.
- **Replay is keyed on the external issuer.** A `jti` is unique per issuer, so one token is
  single-use on this server whichever client presents it. The key is a tab-separated hash of the
  issuer, which no request `client_id` can equal (VSCHAR), so it cannot collide with a client's own
  `private_key_jwt` rows. It reuses `IClientAssertionReplayStore` with no schema change. With the
  in-memory store and several replicas, a token is single-use per replica - the existing first row
  of *Before the second replica*, now naming this too.
- **The cheap refusals run before the key fetch** - grant, configuration, client type, shape,
  issuer, algorithm, type - so a request that could never succeed costs the issuer's origin nothing.
  Claim constraints run after the signature, so nothing unverified is compared. The replay claim is
  last, so a refused token does not burn its `jti`.
- **`client_credentials` only.** The token endpoint is the one caller that permits a federated
  credential, and only for that grant; `ClientAuthenticationContext.AllowsFederatedCredentials`
  defaults to false, so `/revoke`, `/introspect` and anything added later refuse one by omission.
- **The external token's own access tokens are refused** (`typ` `at+jwt`), the cross-JWT confusion
  `N-09` names, from the other side.
- **Audit is a log line, not an audit-store row.** `FederatedClientAuthenticated` at Information
  carries the client, the issuer and the token's `sub`, and never the token. `IAdminAuditStore` is
  the record of administrative acts; a token request is not one, and no other grant writes there.

## 4. Left out, deliberately

- **Issuer discovery.** The key set URL is configured. Discovery is one more outbound fetch from
  configuration and one more document whose contents decide what is trusted.
- **Federation-only stored clients.** A stored service account has a secret; it may use federation
  beside it. Making one federation-only needs a stored method, which the stores do not carry.
- **Pattern or prefix matching**, for the reason in §3.
- **Any statement about a particular platform's tokens.** If one is ever written down, it is dated,
  attributed, and captured under `spec/` with the date in the file name.
