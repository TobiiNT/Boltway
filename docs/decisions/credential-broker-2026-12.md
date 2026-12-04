# Credential broker

**Date:** 2026-12-04 · **Status:** decision record, **partly built**: the host, token validation,
the rule file and the matcher (sections 4.2 and 4.3), and the secret source seam with no adapter
(section 4.4); minting and approvals are not · **Scope:** a third deployable
beside the authorization server and the admin BFF. Requirements: `spec/REQUIREMENTS.md` §13, `S-71`
to `S-83`.

A client that holds only a token from this authorization server asks the broker for a credential
to a third-party service, and the broker answers with a short-lived credential narrowed to exactly
what a rule allows, or refuses and says which rule refused. The client never holds the long-lived
secret the credential was made from. The motivating client is an automated agent: a process that
reads text written by strangers, can be talked into things by that text, and should therefore hold
nothing it could be talked into handing over.

**Nothing in this record is a measurement.** It is written before the code. Every statement about a
third party's API below is from that party's documentation as read on the date above, not from a
capture, and is marked where it matters. Each becomes a dated capture under `spec/` when the code
that relies on it is written.

## 1. What it is, in one request

```
POST /v1/github/token
Authorization: Bearer <access token issued by this server, audience = the broker>
{"repositories": ["service-a"], "permissions": {"contents": "write", "pull_requests": "write"}}
```

```
200 OK
{"token": "<installation access token>", "expires_at": "2026-12-04T13:00:00Z",
 "repositories": ["service-a"], "permissions": {"contents": "write", "pull_requests": "write"}}
```

The broker checked that a rule for this client allows those repositories and those permissions,
signed a JWT as the GitHub App with a private key it read from a secret source, and asked GitHub for
an installation token restricted to the same repositories and permissions. GitHub documents such a
token as living one hour (documentation, not measured here).

A request a rule marks for approval answers `202 {"approval_id": ...}` instead, and nothing is
minted until a person signs that exact request (section 4.5).

## 2. Why it lives in this repository

Three things the broker needs most are already here, and each was paid for:

- **An outbound client with a guard.** The broker's whole job is making requests on someone else's
  behalf. `GuardedTransport` already refuses private addresses, does not follow redirects, and is
  the only type the architecture tests allow to touch `System.Net.Http`. A broker written elsewhere
  would start without that rule and without the test that once found a fetch nobody knew about.
- **Token validation and an MCP surface.** `Boltway.ResourceServer` validates this server's tokens
  and `Boltway.Mcp` puts tools behind them. The broker is a resource server of this authorization
  server, so a client is identified, and revoked, in the place clients already are.
- **The architecture tests.** A project inside the tree is scanned; one outside it is not, and
  nothing says so.

What it costs: the repository's scope grows from "an authorization server and a resource-server
toolkit" to include a deployable that holds third-party secrets. The README and
`docs/CAPABILITIES.md` say so in the same change that ships it.

## 3. Threat model

| Who | Can | The broker's answer |
|---|---|---|
| A client that was talked into something | Ask for anything, repeatedly, in well-formed requests | Default deny; a request is a subset of one rule or nothing (S-72, S-73); approval for what cannot be undone (S-80) |
| A client acting under a person's identity elsewhere | Answer a ticket, a chat message or a form as that person | None of those is an approval; only a signature from an authenticator bound to the approver is (S-80, S-81) |
| Anyone who reads the logs | Read every line the broker writes | No secret and no minted credential is ever logged (S-77) |
| An upstream that misbehaves | Redirect, stall, answer huge, answer to a private address | Guarded transport, no redirects, bounded size and time (S-78) |
| An operator who misconfigures | Start the broker with a hole in it | Startup refuses and names every problem at once (S-76, S-83) |
| Whoever controls the host | Read the secret source's credential from the process | Out of scope. The broker narrows what a client can obtain; it is not a defence against its own host |

## 4. The readings considered

### 4.1 Mint, or call on the client's behalf

**Chosen: mint only, in this version.** A broker can return a narrowed short-lived credential, or it
can make the upstream call itself, attach a static secret and scrub it from the response.

Minting is the stronger shape when the upstream supports it: the credential is narrower than the
secret, it expires without anyone revoking it, and the broker is not in the path of every request.
Calling on the client's behalf is the only shape for an upstream that has nothing but a static
secret, and it brings a response scrubber that must catch every encoding of the secret. The first
deployment this was written for had exactly one static-secret upstream, and that upstream can
validate this server's tokens itself, which needs neither. A call-on-behalf path is a change for the
day a second such upstream exists; it keeps every rule in section 4.3.

### 4.2 Where the rules live

**Chosen: a file the deployment owns, read at startup.** Not a database, not an API. A rule changes
through whatever review the deployment already has for its configuration, and the broker never
offers a way for a client to widen its own rules. A rule file that does not load is a startup
failure, not an empty rule set.

### 4.3 How a request matches

- **Default deny.** A client with no rule is refused, and the refusal says no rule covers it.
- **Subset of one rule.** Every repository and every permission requested must be allowed by the
  same rule. An empty request is refused rather than read as "everything".
- **Strictest wins, whatever the order.** Each rule's effect is `deny`, `approve` or `allow`. When
  several match, `deny` beats `approve` beats `allow`; the order rules appear in the file changes
  nothing. `unless` narrows a rule (an `allow` for a set of repositories unless the permission is
  `administration`, say) and is evaluated as a separate `deny`.
- **Exact strings.** Repository names, permission names and levels compare ordinally. No prefix,
  wildcard or pattern; a value containing `*` is refused at startup rather than compared literally.
  This is `S-68`'s reasoning applied again: a pattern is the place a boundary leaks.
- **Never wider than asked.** The upstream request carries exactly the requested set, even when the
  rule would allow more.

Three things the list above left open were settled when the matcher was built (`RuleMatcher` and
`RuleFileLoader` carry the full text):

- **Which relation "applies" means.** An `allow` applies when it *covers* the request: every
  repository and permission inside that one rule. A `deny`, an `unless` and an `approve` apply when
  they *touch* it: the request names one of their repositories and asks one of their permissions at
  or above the given level. Testing those three by "covers" would let a client step around one by
  asking for more - a deny on `service-a` does not cover a request for `service-a` and `service-b`,
  and an allow naming both would then hand over `service-a`. A request must still be covered by one
  rule that is not a deny before an `approve` can hold it.
- **Levels.** `admin` covers `write` covers `read`. In a deny or an `unless` the level is the lowest
  one refused, so a deny on `contents: write` leaves reads alone.
- **An `unless` without `repositories`** is about its own rule's repositories, and one without
  `permissions` is about any permission. With both, both must be touched. An `unless` is refused on
  a `deny`, where it would read as an exception that allows.

### 4.4 Where secrets come from

**Chosen: a seam, `ISecretSource`, registered with `TryAdd`, with no default.** A host with no
source refuses to start and says so. One adapter ships beside it, for Bitwarden Secrets Manager,
as its own project so a deployment that uses something else does not take the dependency.

The adapter caches values in memory for a bounded time and never serves a value past it: a source
that fails answers a refusal, not yesterday's secret.

**Built: the seam.** `ISecretSource` in `Boltway.Broker`, one method that reads a secret by id and
throws on any failure. `AddBoltwayBroker` adds no default and refuses, in the same list as every
other configuration problem, when none was registered before it (S-83). The host has no adapter to
register, so started on its own it refuses and says that no secret source is built in. Nothing
reads a secret yet; the seam is first so the startup rule and an adapter's obligations are settled
before the mint path depends on them.

**Measured 2026-12-04, and the adapter not built.** `spec/bitwarden-sdk-native-2026-12-04.md` has
the evidence. `Bitwarden.Secrets.Sdk` 1.0.0 ships its native library for `linux-x64` (glibc 2.34 or
later), `osx-x64`, `osx-arm64` and `win-x64`. On linux-x64 with glibc it loads, and a login with a
token of the right shape reaches an HTTPS request to the configured identity URL. On
`mcr.microsoft.com/dotnet/aspnet:10.0-alpine`, the base image of the other two hosts here, the
client's constructor throws `DllNotFoundException`: the library is linked against glibc and there
is no musl build. There is no `linux-arm64` build either.

Two findings each stop the adapter here, and both are the owner's to settle:

- **The licence.** The package is under the vendor's SDK licence, not an open-source one. Its
  section 3.1 allows use for an organisation's internal operations with a paid server licence and
  never for an application offered to a third party; section 3.4 forbids redistribution. This
  repository is Apache-2.0 for strangers to build products on, and `Directory.Packages.props` holds
  every package to MIT or Apache-2.0 as a hard constraint. Adding the package would make that
  sentence false. A reading of the text, not legal advice.
- **The image.** A broker image on the hosts' Alpine base cannot load the library. A glibc base
  (`aspnet:10.0`, measured working) would; the broker host has no Dockerfile yet, so nothing has
  to move, but it would be the one host on a different base.

**And one property the adapter would have had, recorded for whichever is built.** The SDK makes its
HTTPS calls from native code, outside `GuardedTransport`, where the architecture tests cannot see
them. The SSRF argument behind the guard does not apply to fixed vendor endpoints configured by the
deployment rather than supplied by a client, but S-78 is written as "upstream calls through the
guarded transport only", so an adapter like that has to be named in S-78 as an exception with its
reason, and its endpoint URLs have to be options with documented defaults, never request input.

What remains open: the fallback named when this was planned is a source over files encrypted with
sops and age, read through the same seam; a source that calls the vendor's HTTP API directly through
`GuardedTransport` would avoid both findings and was not investigated. Neither is chosen here.

### 4.5 Approval: what counts as a person saying yes

**Chosen: a WebAuthn assertion over the request's hash, on a page the broker serves.**

The obvious alternatives all fail the second row of the threat model. An approval recorded by
answering a ticket, replying in chat or submitting a form is an approval any process holding the
approver's session can produce, and the client this exists for is such a process often enough. A
TOTP code is not bound to an origin or to the request: it is six digits a client can ask the person
to read out, and then use for anything. A passkey assertion is bound to the broker's origin by the
browser and, through the challenge, to one request.

What the broker checks, each refused on its own reason code:

- the pending request exists, is unexpired (ten minutes by default) and has not been decided;
- the challenge was issued for that request's hash, is single-use, and is at most three minutes old;
- `clientDataJSON` carries the expected type, the challenge and the broker's origin;
- the authenticator data carries the RP ID hash, user presence and user verification;
- the credential belongs to the signed-in approver, and its signature counter did not go backwards
  where the authenticator keeps one;
- the signature verifies.

Then the broker mints exactly the stored request and hands the result to the client that asked, once.
Telling the approver that something waits is a separate seam: a notification is not evidence of
anything and is never read back as an answer.

**Enrolment is the other half of the boundary.** If the page that accepts approvals also let a
signed-in person register a new authenticator, a process holding that person's session could
register its own and approve itself. So a credential is added only by an assertion from a credential
the person already has, or through an out-of-band path the deployment runs on the host. There is no
web enrolment for a person with no credential. A second authenticator, or a synced passkey, is the
recovery path; TOTP is not offered at all.

### 4.6 WebAuthn: a library, or a narrow verifier of our own

**Chosen: our own, narrow.** The broker verifies assertions and registers credentials with
attestation `none`, for ES256 and RS256. Trust in a credential comes from how it was enrolled
(section 4.5), not from attestation, so attestation formats, metadata services and certificate
chains are not needed. What is needed is CBOR decoding of a COSE key (`System.Formats.Cbor`),
signature verification (`System.Security.Cryptography`) and a handful of byte comparisons, each of
which gets a test with a fixed vector. A general library's breadth is mostly the part this design
refuses, and a metadata service that fetches over the network would sit outside the guarded
transport. **Not measured:** the current dependency graph of any particular WebAuthn library; this is
a judgement about breadth, not a finding about a package.

### 4.7 State, and the second replica

Pending approvals and challenges are held behind a seam whose default is in memory, so a restart
drops them and the client asks again. With two replicas, an approval signed on one is unknown to the
other. That is a row of *Before the second replica* in the same change that builds it.

### 4.8 Packaging

A project in `src/` for the broker and one in `hosts/` for the deployable, both covered by the
architecture tests. Neither is added to `StructuralRuleTests.PackableProjects` until its surface has
settled: a package id on NuGet cannot be taken back, and nothing outside the host needs to compile
against the broker yet.

## 5. What it is not

- Not a secret store and not a secret reader: no endpoint returns a stored secret.
- Not a proxy, in this version (section 4.1).
- Not a policy editor: no endpoint changes a rule, and no client can widen its own.
- Not a judge: no model decides whether a request looks reasonable. A rule allows it, a rule refuses
  it, or a person signs it.
- Not an emergency brake by itself: a single option makes the broker refuse every request with
  `423` until it is turned off (S-82), and disabling the client at the authorization server stops it
  within one access-token lifetime.
