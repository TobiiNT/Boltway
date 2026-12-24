# Changelog

Notable changes to Boltway, in [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) form.
[`VERSIONING.md`](VERSIONING.md) says what a version number here promises and what it does not.

Three conventions, because a changelog nobody can rely on is worse than none:

- **Every package moves together on one number.** There is a single `<Version>` in
  `Directory.Build.props`, so an entry below applies to the whole family whether or not the package
  you reference has a line in it.
- **The top section is headed with the number `<Version>` already reads**, and gets a date when the
  tag is cut. It is not `Unreleased` with a number assigned later: the version moves in the commit
  that moved the surface, so by the time there is anything to write down the number is decided.
- **Breaking entries say so, in bold, at the front.** The 0.x line permits breaking changes, and
  the whole point of permitting them is that they are announced rather than discovered. A deleted
  method announces itself at the consumer's next build; a renamed class in the rendered markup and
  a changed default in the container never do, so they carry the same marker.

## [0.9.0]

0.9.0 rather than 0.8.1, because a consumer that pins one of the packages below under the floor
these entries raise can be broken at restore (the entries marked Breaking below say which); no
Boltway public signature was removed or changed, so code that uses only Boltway types links
unchanged (`SessionsPageModel` and `SessionLine` gain a property each, `InteractionText` four
constants, `AuthorizationServerOptions` and `JwksKeySourceOptions` one option each and
`InteractionRendererContract` six public test methods); code compiled against 0.8.0 that also used MimeKit or MailKit types through this
package's transitive references needs a rebuild and may need changes (see the first entry; assumed
from how the assemblies are split, not built against a consumer project). One page draws fewer rows
than before, which a deployment that themed it or tested it by counting rows can notice. A
deployment that runs `InteractionRendererContract` against a `RenderSessions` of its own can see its
suite fail on upgrading to 0.9.0, because the contract now holds that page to the two properties
it gained, `HiddenSessions` and `Grants` (first entry under Added). Creating a service client for an account that is not marked a
service is now refused, which is a change of behaviour and not of signature: see the first entry under
Changed.

### Added

- **`JwksKeySourceOptions.RequireKeysAtStartup`: `AddJwksSigningKeys` can start a host whose first
  key fetch found no keys, with a warning instead of a startup failure.**
  The primer that `AddJwksSigningKeys` always registers throws when the first fetch yields no
  signing key, and there was no way to turn that off, so a host that serves webhooks next to an MCP
  endpoint lost its webhooks whenever the authorization server was unreachable at boot (found
  2026-12-15 on 0.5.1 by a consumer that had to re-register the key source, its fetch client and
  the options hook by hand to get around it). Set it to `false` and the primer logs one warning
  (event id 201, `JwksSigningKeysMissing`) carrying the refresh outcome, and the host starts. Token
  validation answers 401 until a refresh finds keys, and the key source starts one on the next
  request that finds it empty, bounded by `MinimumRefreshInterval`, so it recovers without a
  restart. The default is `true`, the behaviour of every earlier version. Measured 2026-12-15 with
  `JwksSigningKeysTests`: a key set that parses to nothing and a 503 both start with the option
  off and throw with it on. Not measured: a host in production, or what a deployment's health check
  should say in the window before the first refresh succeeds.

- **`InteractionRendererContract` holds a renderer to the `/me/sessions` additions of this release:
  six new checks, for a deployment that replaced `RenderSessions`.**
  The contract had no case for `RenderSessions` at all, so a custom renderer was asserted on every
  other page and not on this one, and `SessionsPageModel.HiddenSessions` and `SessionLine.Grants`
  were checked only against `DefaultInteractionRenderer`. A renderer written against the 0.8.0
  model compiles unchanged and draws a page that looks complete while it leaves out how many grants
  it does not list and which row ends several. The checks are
  `Sessions_offer_to_end_everything_when_no_row_is_drawn_but_grants_are_hidden`,
  `Sessions_offer_nothing_to_end_when_nothing_is_listed_and_nothing_is_hidden`,
  `Sessions_with_no_row_say_how_many_grants_are_not_listed`,
  `Sessions_confirmation_says_how_many_hidden_grants_it_also_ends`,
  `Sessions_row_says_how_many_grants_it_stands_for` and
  `Sessions_with_rows_say_that_other_grants_are_not_listed`. Like the rest of the contract they
  assert no wording: each compares two renders that differ in one field, the counts are looked for
  as whole runs of digits, and the one name and value asserted (`all`, `ask`) are what `POST
  /me/sessions` reads. **What they cannot ask is whether a sentence beside a count is true:** a
  renderer that tells somebody whose every grant is hidden that no application has access, and then
  prints the count, passes. A check that refused it without reading the words would also refuse a
  neutral "nothing is listed" with the count beside it, which is correct.
  **Public surface added, nothing removed or re-signatured:** the six methods above on
  `InteractionRendererContract`. The version does not move for it: 0.9.0 is not on the feed
  (`https://api.nuget.org/v3-flatcontainer/boltway.interaction.testing/index.json` lists up to
  0.8.0, read 2026-12-15), and the baseline stays 0.8.0, against which the change is additions only.
  **A deployment that derives `InteractionRendererContract` and writes its own `RenderSessions` can
  see these fail after it upgrades, and `VERSIONING.md` says that is the package working rather than
  a break;** each failure names the property the page left out. One that does not write it inherits
  the library's page, which passes, because `RenderSessions` is a default member.
  Measured here, 2026-12-15: `DefaultInteractionRenderer` and its themed form pass all six, and
  `ContractCatchesDefectsTests` runs each against a renderer written to break exactly one of them
  (an end-everything control only beside a row, one drawn with nothing to end, the hidden count
  dropped from the empty page, from the confirmation and from the note beside the rows, and
  `SessionLine.Grants` ignored) and requires that it fail; a renderer with a neutral "nothing is
  listed" and the count beside it is the control that passes. Not measured: any deployment's own
  renderer, or how many deployments have one.

- **`admin_propose_account_kind` and the `account.kind` proposal: an administrator, or an agent asking
  for one, can mark an existing account a person or a service, and a person approves it.**
  `PATCH /admin/users/{handle}` already set the kind directly, but nothing on the admin MCP surface
  or in the proposals the console decides could, which is the path an agent has. The payload is
  `{"kind":"person"|"service"}` and the proposal is refused when made with `not_found`,
  `invalid_request` (anything but exactly `person` or `service`) or `no_change`. Approving carries it
  out through the same `UserAdministration.SetKindAsync`, so the audit line is the `user.kind` one.
  Tokens already issued keep what they said until they expire. `AdminProposalActions.AccountKind`,
  `AdministrationProposalTools.AccountKind` and `AdministrationStatus.NotAService` are the new
  public names; a `switch` over `AdministrationStatus` with no default arm gets a warning for the
  new member. Measured 2026-12-15 in `AdminSurfaceTests` and `ProposalToolsTests`: a proposal waits,
  the client that asked cannot approve it, approving marks the account and audits it. Not measured:
  the admin console against a real browser; it lists the action by name as it does every other.

### Changed

- **Breaking, for a caller that creates a service client for an account that is not marked a service:
  `POST /admin/users/{handle}/service-account`, `admin_propose_service_account_issue` and
  `UserAdministration.CreateServiceAccountAsync` now refuse it.** The REST call answers `409`
  with `account_not_service`, the proposal is refused when it is made with the same code, and the
  library returns `AdministrationStatus.NotAService` and audits a refused `client.create`. Mark the
  account a service first (`PATCH /admin/users/{handle}` with `"kind":"service"`, or
  `admin_propose_account_kind`). Why: a token's `principal_kind` is read from its owner's kind, so a
  client issued to a person's account obtained tokens that did not say they were a machine, and a
  resource server that creates a profile on the first sight of a subject created an ordinary user
  for it. Measured 2026-12-08 on a deployment: the account was created without a kind, its client
  was accepted, and the first token it obtained was provisioned as a standard user. **Rotating a
  client an account already holds is not refused**, whatever its owner's kind is now, so a leaked
  secret can still be replaced; that is a choice, and the refusal is easy to extend to rotation if
  it should be. This reverses the documented decision that issuing a client leaves its owner alone
  in one direction only: it still never marks the owner, it just no longer issues for one that is
  unmarked. Not measured: any deployment other than the one above that holds a client for a
  person-kind account, which this change leaves working and cannot find.

- **A service account authenticates at `/token` with its secret in the request body (`client_secret_post`) as well as in a Basic header, and the discovery document now says so.**
  `TokenEndpointAuthMethods` defaults to `none`, `client_secret_basic` and `client_secret_post`,
  so `token_endpoint_auth_methods_supported` gains `client_secret_post` on a deployment that did
  not set the list. Why: a client-credentials proxy that holds only a client id and a secret sends
  them as form fields (measured 2026-12-07 on a deployment, where every request answered
  `invalid_client` / `ClientCredentialsMissing` against an account registered for the header
  alone), and RFC 6749 §2.3.1 and OAuth 2.1 §2.4.1 make the body form the one a server must
  accept. The method was withheld from the default while no registration path could produce a client
  that used it (N-06); this is that path, and the claim and the handler land together
  (`ServiceAccountEndToEndTests`, `MetadataTests`).
  **Scope is every service account, not a per-client choice**, and that is a choice: the stored
  client record has no authentication-method column (`EfClientStore` derives the method from the
  secret hash), so a per-client setting would be a migration in two storage providers and an admin
  surface for a difference in where one secret travels, over the same TLS. A service account here is
  a stored client with an owner; a client with no owner, a configured client and a CIMD client are
  unchanged, and a request carrying both a header and a body secret is judged as the header form,
  as before. Not measured: any caller other than the test host. A deployment that wants the header
  alone removes `ClientSecretPost` from the list, which also removes the claim.

- **Breaking, for a consumer that pins `MailKit` below 5.1.0, references `MimeKit` 4.x itself,
  calls MailKit's own API through this package, uses through it the cryptography types `MimeKit`
  brought, or sends to an address with no domain: `Boltway.Notifications.Smtp` now requires
  MailKit 5.1.0, a major version, from 4.18.2.**
  The nuspec declares `MailKit` 5.1.0 and `Boltway.Notifications` (read from a local pack,
  2026-12-15). For net10.0, MailKit 5.1.0 declares `MimeKit.Core` 5.1.0 and `System.Formats.Asn1`
  10.0.0 where 4.18.2 declared `MimeKit` 4.18.2 and `System.Formats.Asn1` 10.0.13, so that floor
  goes down.
  **The assembly `MimeKit` is no longer brought in**, and with it go the two packages it declared
  for net10.0, `BouncyCastle.Cryptography` 2.7.0 and `System.Security.Cryptography.Pkcs` 10.0.13:
  `MimeKit.Core` declares none. It carries the same message types (`MimeMessage` is in both) and
  almost none of the S/MIME, PGP and DKIM types, which live in the `MimeKit.Cryptography` package
  that the `MimeKit` meta-package brings (read from the nuspecs and the XML documentation in the
  local package cache, 2026-12-15). A consumer that also references `MimeKit` 4.x directly should
  expect duplicate types at compile time; one that used those cryptography types through this
  package should reference `MimeKit.Cryptography`, or `MimeKit` 5.x, and the packages above
  itself.
  Code that calls MailKit's own API through this package's transitive reference meets MailKit 5's
  changes: `SmtpClient.SendAsync` now takes an `ISendRequest` (such as `SmtpSendRequest`), and the
  overloads that take a `MimeMessage` remain only as extension methods in
  `MailKit.IMailTransportExtensions`, which need `using MailKit;` and are not binary compatible
  (read from MailKit 5.1.0's XML documentation, 2026-12-15, and from a compile error in this
  repository's sender, which has no such `using`). The sender's one change is `SendAsync(new
  SmtpSendRequest(mail), ...)`.
  **A mailbox address with no domain is, by MimeKit.Core's release notes, now refused when it is parsed (stated there; measured only on 5.1.0).** MimeKit.Core 5.1.0's
  release notes say bare mailbox addresses without a domain are rejected by default; measured
  2026-12-15 against the 5.1.0 packages, `MailboxAddress.Parse("someone")`, which the sender uses
  for the recipient, throws `ParseException` while `someone@localhost` parses, and `new
  MailboxAddress(name, "someone")`, which the sender uses for the sender, accepts it. Whether
  4.18.2 accepted a bare recipient was not measured. A deployment that mails a recipient with no
  domain, such as an internal relay that delivers to local names, should expect those sends to
  fail.
  No Boltway signature changed: `SmtpNotificationOptions.SocketOptions` still returns MailKit's
  `SecureSocketOptions`, which the build compiles against unchanged. A consumer that pins
  `MailKit` 4.x should expect a downgrade error (assumed from NuGet's documented behaviour). None
  of the consumer effects above was built against a consumer project.
  **STARTTLS was not measured against a live server.** MailKit's notes say SMTP now requires a
  fresh capability exchange after STARTTLS (RFC 3207 already asks for one, so 4.x probably did it
  too; the in-process test in `SmtpSendTests` was not run against 4.18.2). That test, against a
  mail server inside the test process, pins that MailKit 5.1.0 upgrades before it offers the
  credential and asks again afterwards (EHLO, STARTTLS, EHLO, AUTH), which says nothing about how
  a provider answers. A test of `SmtpNotificationSender` over STARTTLS was not written, because
  the sender has no way to say which certificate to trust and should not gain one.
- **Breaking, for a consumer that pins one of these below the new floor: dependency floors rise in
  fifteen packages, with no public signature change.** The nuspecs of 0.9.0 declare
  `Microsoft.IdentityModel.Tokens` and `Microsoft.IdentityModel.JsonWebTokens` 8.25.0 (from 8.23.0)
  in fourteen packages and in `Boltway.OAuth.Net` the `Tokens` package alone;
  `Boltway.Storage.EntityFrameworkCore`, `.Sqlite` and `.PostgreSql` also declare
  `Microsoft.EntityFrameworkCore` and `.Relational` 10.0.16 (from 10.0.10); `.Sqlite` declares
  `Microsoft.EntityFrameworkCore.Sqlite` 10.0.16 and the four `SQLitePCLRaw` packages 2.1.14 (from
  2.1.12); `.PostgreSql` declares `Npgsql.EntityFrameworkCore.PostgreSQL` and `Npgsql` 10.0.4 (from
  10.0.3). Measured by diffing the nuspecs of a pack with and without these bumps, 2026-12-15. A
  consumer that pins any of these below the new floor should expect a downgrade error; that is
  assumed from NuGet's documented behaviour and was not measured against a consumer project.
- Not packed, and not breaking: the hosts take `Microsoft.AspNetCore.Authentication.OpenIdConnect`
  10.0.16, `OpenTelemetry.Extensions.Hosting`, `OpenTelemetry.Instrumentation.Runtime` and
  `OpenTelemetry.Exporter.OpenTelemetryProtocol` 1.21.0 (`Instrumentation.AspNetCore` stays at
  1.19.0), and the tests `coverlet.collector` 10.1.1. Not taken: `Npgsql` 11.0.0, a major version;
  the EF Core provider pinned here is 10.0.x and pairing it with Npgsql 11 was not tried.

- **`/me/sessions` draws a session only while it can still produce a token, and draws grants written
  seconds apart that read the same as one row.**
  Before, the page listed every grant that had not been revoked, and nothing but a revocation ends a
  grant, so a client that never asks for `offline_access` (and so has to run the whole flow again
  each time its access token expires) left one row per sign-in for ever, each reading as open.
  **Lapsed grants are not drawn.** A grant with no refresh token is listed for
  `AuthorizationCodeLifetime` plus `AccessTokenLifetime` after it was written, and one with a
  refresh token for `RefreshTokenLifetime` after the newest one was issued; a service account that
  acts as the person (`client_credentials`, one reused grant, no refresh token) is always drawn.
  Both are read from the options the server is running with, not from the token's own expiry, so **a
  deployment that lowered one of those lifetimes since tokens were written can have a session that
  still works hidden from the page**: tokens written under 90 days and read under 30 stop being
  drawn at day 30 and work until day 90. A session is hidden for at most the difference between the
  old value and the new one, and none is hidden for longer than the old value after the change.
  Raising a lifetime hides rows late. The three options say so in their documentation.
  **Grants that read the same are one row only when they were written close together.** They read
  the same when client, scope, resources and approving browser are equal, the browser being compared
  as the raw `User-Agent` string, which the client chooses; they fold when they were also written
  within the new `AuthorizationServerOptions.SessionMergeWindow` of each other (five seconds by
  default, between zero and a minute, zero draws every grant, identical timestamps included; the
  container image does not expose it). Grants written minutes or days apart stay separate rows, so
  an older one that is still refreshing is not hidden behind a newer one, and a holder of a grant
  cannot fold it into somebody else's row by sending their browser string. A row that folds
  several draws the newest creation time, the latest renewal of any of them and how many it stands
  for; ending it ends all of them.
  **Hiding is not revoking:** a hidden grant is still active in the store and is still ended by
  "None of this was me", by a password change that revokes sessions, and by
  `IGrantStore.RevokeAllForSubjectAsync`. The page draws that button whenever any grant is active,
  shown or hidden, so a person whose every grant is hidden is still offered it; its question says
  how many grants the page does not list (`InteractionText.SessionsEndAllQuestionHidden`). After it,
  `SessionsPageModel.EndedAll` is, as before, the number of grants the store ended, so the sentence
  matches the question the person answered.
  **Public surface added, nothing removed or re-signatured.** `SessionsPageModel.HiddenSessions`
  (active grants the page stopped listing as lapsed) and `SessionLine.Grants` (how many grants a row
  stands for) are `init` properties, so both constructors and `Deconstruct` are unchanged; a custom
  renderer should draw "None of this was me" when `HiddenSessions` is above zero as well as beside a
  row, and say what the hidden count and `Grants` mean. `InteractionText` gains
  `SessionsNoneListed`, `SessionsHiddenNote`, `SessionsFolded` and `SessionsEndAllQuestionHidden`,
  each with one `{0}`; a deployment that ships its own translations of the page's texts must add
  these four, or the English shows in their place. `GET /account/sessions` is unchanged and still
  returns one entry per active grant, and `IGrantStore` is unchanged, so a custom store needs
  nothing.
  Not changed: nothing sweeps old grants out of the store, so the table still grows with every
  sign-in; this is a view over it.

- **The pinned OAuth 2.1 draft moved from -17 to -18.** Citations change number and comments that
  gave an outdated reason are rewritten; no server answer changes. `code_verifier` without a
  `code_challenge` is still `invalid_grant`, and both client assertion audiences are still accepted,
  although RFC 10070 allows only the issuer identifier.
  `docs/decisions/pinned-drafts-rediff-2026-12.md` has the re-diff and what stays open.

### Fixed

- **The authorization server's image exports metrics again.** An image built from `main` from
  2026-12-15 on (tag `b108`, `"number":108` in `/health`) and before this entry sends logs and traces
  to `OTEL_EXPORTER_OTLP_ENDPOINT` and no metrics, and logs nothing about it. The OpenTelemetry SDK
  went to 1.21.0 there and the OTLP exporter stayed at 1.19.1, which looks for a field that SDK no
  longer has, so every batch that held a histogram was dropped. The exporter is 1.21.0 now, and a
  test starts the host against a collector and asks for all three signals. The versions 0.8.0 pins
  are not affected.

### Security

- **Breaking, for a consumer that pins `Microsoft.Bcl.Cryptography` below 10.0.16: fifteen packages
  now require 10.0.16 or later.** Every package except `Boltway.Notifications`,
  `Boltway.Notifications.Smtp`, `Boltway.OAuth.Primitives` and `Boltway.ResourceServer.Testing`
  (read from the nuspecs of a local pack, 2026-12-15). `Microsoft.IdentityModel.Tokens` 8.23.0
  resolved `Microsoft.Bcl.Cryptography` 10.0.2, which NuGet audit reports as a high-severity vulnerability
  (GHSA-jhxf-6qff-p2jg, `NU1903`; the advisory covers 10.0.0 through 10.0.15 and 11.0.0). This
  repository treats audit warnings as errors, so a build of this repository's source with
  `<Version>` at 0.8.0 failed at restore with 37 errors (`main` at 092b296: a local build
  2026-12-10 and the CI logs read 2026-12-15); the published 0.8.0 packages are not what failed.
  The central transitive pin in `Directory.Packages.props` is 10.0.16, the lowest fixed version on the 10.0 line (measured 2026-12-10 against the audit data NuGet serves),
  and a pinned transitive version is written into each package's nuspec as a dependency (checked in
  the nuspecs, 2026-12-15). What this means for a consumer was **assumed from NuGet's documented
  behaviour and not measured against a consumer project (2026-12-15)**: that a consumer's restore
  resolves the fixed version without pinning it, that a consumer that pins
  `Microsoft.Bcl.Cryptography` below 10.0.16 should expect a downgrade error (`NU1109` with central
  package management, `NU1605` without) until it raises that pin, which is the point, and that
  whether a consumer's own restore reported the vulnerability depends on its `NuGetAuditMode`.
  NuGet audit stays on here and nothing was added to `NoWarn`.

## [0.8.0] - 2026-12-08

0.8.0 rather than 0.7.2, for two reasons either of which would be enough: a service account that
obtained a token for a resource none of its scopes define is refused now, and a deployment could
have depended on that, which `VERSIONING.md` puts on the minor number; and this release adds public
surface to `Boltway.OAuth.Net`, `Boltway.AuthorizationServer.Abstractions` and
`Boltway.AuthorizationServer`. No public signature changed or was removed, so code compiled against
0.7.1 links unchanged.

### Added

- **An account can have a display name, and its tokens say it.** `UserAccount.DisplayName` (optional, at most 128 characters, not unique, never the handle in its place) is stored in a nullable `display_name` column; the PostgreSql and Sqlite migrations `AddUserDisplayName` add it, and a deployment applies them as it does any other. An administrator sets or clears it with `PATCH /admin/users/{handle}` and `"display_name"` (`""` clears; blank, over-long and control-character values are `400` before anything in the patch is written), with the MCP tool `admin_user_display_name_set` (`users:write`, refusing `invalid_display_name`, `protected_account` and `self`), and in the console's account page, which also gains a Name column in the account list. A person names themselves on `/me`, with `POST /me/name` (cookie and antiforgery like the rest of `/me`; the subject is the session's and nothing the form sends). Every route goes through `UserAdministration.SetDisplayNameAsync` and writes one `user.name` audit line, whose detail carries the name when it was set, as a group's does. **The claim `name`**: in the access token wherever the subject-claims mapper (`AddSubjectClaimsFromAccounts()`) is on, including a `client_credentials` token of a service account; in the ID token for any client with `openid`, whether or not it asked for `email`; and from `/userinfo`. Never gated on a scope and absent when the account has no name, so an unnamed account's tokens are exactly what they were. `claims_supported` now lists `name`, and `GroupsClaim.ClaimName` may not be `name`. The name is drawn on the front page of `/me`, in the account list and on the account page of the console, and, for a named account, as a "Signed in as Ada Lovelace (ada)" line on the consent page after the application's host and what it asks. The new texts are `AccountName`, `AccountNameNone`, `AccountNameSave`, `AccountNameHint`, `AccountNameRefused` and `ConsentSignedInAs`; the console's are `ColumnName` and `PlaceholderDisplayName`. No public signature changed or was removed: new public surface is `UserAccount.DisplayName`, `IUserStore.SetDisplayNameAsync` (a default member that throws `NotSupportedException`, so a custom store keeps compiling and is asked for the new method only when a name is set), `UserAdministration.SetDisplayNameAsync`, `TryNormalizeDisplayName` and `MaxDisplayNameLength`, `DisplayNameChangeResult`, `PatchUserRequest.DisplayName`, `AdminUserView.DisplayName`, `AuthorizationServerPaths.MeName`, init-only members on `AccountPageModel` and `ConsentViewModel`, `AdministrationWriteTools.DisplayNameSet`, and the text keys above. **A relying party that stored the ID token's claims whole now also receives `name` for an account that has one**, and a custom renderer that does not draw the new members shows no name until it does.
- **A narrow scope for reading who is in a group.** `groups:members:read` (`AdminScopes.GroupMembersRead`) opens one new route, `GET /admin/groups/{name}/members/flattened` (`AuthorizationServerPaths.AdminGroupMembersFlattened`, `E-57`), which answers `{"group": name, "members": [{"handle", "active"}]}`: nested groups opened, each account once, ordered by handle, a disabled account flagged rather than dropped, and nothing else about anyone. `users:read` is accepted on the same route; the new scope is refused on every other `/admin` route. It is in `AdminScopes.Administrative`, so the host advertises it with `ADMIN_API` and `AdminRoleScopePolicy` withholds it from an account whose role is not one the deployment named. An account the directory no longer holds is omitted. New public surface: `AdminScopes.GroupMembersRead`, `UserAdministration.ListFlattenedGroupMembersAsync`, `FlattenedGroupMember`, `FlattenedGroupMembersView`, `FlattenedGroupMemberView`. A client that held `users:read` only to read group members can be moved to the narrow scope; nothing is removed from anyone who holds it today.
- **The credential broker answers MCP.** `hosts/Boltway.Broker.Host` serves `/mcp` behind the same token check as `POST /v1/github/token`, with two tools: `github_token`, the route's request through the same decision and mint path (`GitHubTokenIssuer`), whose refusals are tool errors carrying the route's code and rule id; and `list_rules`, the calling client's own rules; `approval_status` joins them with approvals, below. The MCP SDK's log categories are kept out of `Trace` in the broker, because there the SDK logs every message whole, the minted token included (measured 2026-12-04, ModelContextProtocol 2.2.0); a configuration asking for less than `Debug` from them keeps getting less. The mint line's log category is now `Boltway.Broker.GitHub.GitHubTokenIssuer` rather than `Boltway.Broker.GitHub.GitHubTokenEndpoint`, so a filter written for the old name no longer matches it. Neither broker project packs, so no package changes; `S-84`.
- **The credential broker has an emergency lock.** `EMERGENCY_LOCK=true` on `hosts/Boltway.Broker.Host` (`BrokerOptions.EmergencyLock` in the library), read at startup, makes the broker refuse every call until it is turned off: `POST /v1/github/token` answers `423` with `{"error":"broker_locked"}` and one sentence before reading the body, and every MCP tool, `list_rules` included, is a tool error carrying the same code and sentence. Nothing is decided or minted and GitHub is asked nothing; the token check still answers first. Each refused call logs one `Warning` line, event `BrokerLocked` (302), naming the client and the call. `/health` answers `200 {"status":"locked"}` while it is on, so a probe that reads `status` sees a value other than `ok`. A value other than `true`, `false` or empty is a failed start. The lock sits at the route group and a call-tool filter rather than in the mint path, so approvals' routes and tool are covered when they land. Neither broker project packs, so no package changes; `S-82`.
- **The credential broker holds what an `approve` rule covers until a person signs it with a passkey.** With the `APPROVAL_*` settings on `hosts/Boltway.Broker.Host` (`BrokerOptions.Approval`), such a request is answered `202 {approval_id, approval_url, expires_at, rule_id}`, or over MCP a tool error `approval_required` carrying the same, and waits ten minutes. A person the rule's new `approvers` member names opens `/approve/{id}`, signs in at the authorization server (a public client with PKCE), and signs a WebAuthn challenge bound to the request's hash, single-use and at most three minutes old; the broker checks origin, RP ID, user presence and verification, the counter, and that the passkey is enrolled to that same person, each failure with its own code. The client that asked collects exactly the stored request, once, at `POST /v1/approvals/{id}/token` or with the new `approval_status` tool; the token is minted then. A first passkey is enrolled only through a one-time link the host prints with `enrol-passkey <subject>`; `list-passkeys` and `remove-passkey` manage the file `PASSKEY_FILE` names. Seams: `IApprovalStore`, `IPasskeyStore`, `IApprovalNotifier`, in-memory and logging by default. A rule file with an `approve` rule and approvals off is now a failed start rather than `403 approval_not_available`, which remains for a rule source that bypasses that check. ASP.NET Core's request lines are kept out of `Information` in the broker, because the sign-in callback's address carries the authorization code. The sign-in refuses an ID token by the check it fails, each its own code (`sign_in_nonce_mismatch`, `sign_in_audience_mismatch`, `sign_in_issuer_mismatch`, `sign_in_signature_invalid`, `sign_in_token_expired`, `sign_in_token_type_invalid`), and a `state` answers once. A pickup that mints nothing, one the client hung up on included, leaves the request approved for another try; what it mints is the request as held, under the rule and approvers read then. An enrolment link is checked for expiry again when the passkey is stored. A translation of the approval pages (`IStringLocalizer<ApprovalTextResources>`) whose placeholders differ from the English is refused when `MapBoltwayBroker` runs, every such key at once. Verified with software authenticators and fixed vectors only, not a real device. Neither broker project packs, so no package changes; `S-79` to `S-84`.
- **A guarded JSON POST with a bearer, for minting a credential at an upstream.** New `IUpstreamJsonClient` with one method, `PostJsonAsync(UpstreamJsonRequest, CancellationToken)`, implemented by `UpstreamEndpointClient`; new `UpstreamJsonRequest` (the URL, a `FetchPurpose`, the JSON body, a required `UpstreamClientSecret` sent as `Authorization: Bearer`, `Accept`, extra headers, the 2xx status that counts as success, a byte cap and a timeout); new `FetchPurpose.UpstreamCredentialMint`. It goes through the same guarded transport as every other outbound call: no redirects, the address check, the pinned connection, the timeouts and the per-host budget. A header the transport sets itself (`Authorization`, `Accept`, `Content-Type`, `Content-Length`, `Host`) is refused in `Headers` rather than sent twice, and a non-2xx expected status is refused. A new interface rather than a member on `IUpstreamEndpointClient`, so nobody who implemented that interface has to add one. The upstream's body is never part of a failure's detail.

- **Resource aliases: a resource can be named by a path under it as well as by its own URL.** A resource server serving an API at its origin and an MCP endpoint under it advertises the origin in its RFC 9728 metadata; an MCP client authorizes with that origin and refreshes with the MCP endpoint's URL, and the refresh was refused with `invalid_target` (X-23) because the grant covers the origin only, so the person had to sign in again. New `ResourceRegistration.Aliases`, a `ConfiguredResourceRegistry.Create` overload taking `aliases` keyed like `allowedRoles`, and a default member `IResourceRegistry.ResolveAliasAsync` returning null; the host image reads `"aliases"` on a `RESOURCES` entry, space separated. A `resource` exactly equal to an alias resolves to its registration at `/authorize` and at `/token` (authorization code, refresh, `client_credentials`): the grant records the registration, the token's `aud` is the registration, and a refresh naming the alias on a grant for the registration is served, so an existing grant needs no new sign-in. **The token is for the whole registration**: a client that asked for the narrower alias URL receives a token valid at everything the registration serves, which is the point and why aliases are opt-in. An alias is not a resource: it defines no scopes, is never a default, and is not counted when a service account that names no resource is given its audience, which is why this is an alias rather than a second registration with the same scopes - that would make two candidates and refuse such a service account. Startup refuses an alias that is not a canonical `https` path on its registration's origin and under the registration's own path, has a query or a fragment, has a `.` or `..` segment (encoded or not), is itself a registration, or is listed twice, and an alias list for a resource that is not registered, naming every problem at once; the constructor taking registrations checks the same. An alias is also refused as a CIMD client id, like the resource itself (CIMD section 10.1). Off by default: with no alias every refusal is word for word what it was. `/authorize` now records a resource once when two requested values resolve to it.

### Changed

- **The token endpoint refuses a grant's resource when the registry now resolves it to a resource the grant does not record.** `ResourceNarrowing.ResolveAsync` used to check only that the requested value, or the grant's single resource when none was named, was in the grant, and then served whatever the registry resolved it to. A URL somebody consented to as a resource of its own and later made an alias of another would then refresh into a token for the other, which nobody consented to. Now the resolved identifier must be in the grant as well, refused as `invalid_target` with the resolution in the log detail. With `ConfiguredResourceRegistry` and no alias the two values are always equal. **A custom `IResourceRegistry` whose `ResolveAsync` maps a value to a different identifier is affected**: a grant recorded before such a mapping changed is refused where it used to be served under the new identifier.
- **For a `resource` outside the grant, the token endpoint now calls `IResourceRegistry.ResolveAliasAsync` once before refusing.** The default implementation returns null without doing anything, so a registry that does not override it sees no extra call and is refused word for word as before; `ResolveAsync` is not called on that path. A registry that overrides it is called on every such refusal, and an exception it throws there now surfaces as a server error where `invalid_target` used to be answered. A target it returns that the grant covers is then put through `ResolveAsync`, the same client check a request naming the target directly gets, and served only if that resolves it into the grant: a client a registry refuses in `ResolveAsync` is refused by alias too. A decorator over a registry must forward both members, or its aliases work at `/authorize`, which asks only `ResolveAsync`, and are refused at the token endpoint.

### Fixed

- **The failure for a missing client, role or proposal store names methods that exist.** `UserAdministration` and `AdminProposals` told the reader to call `AddBoltwayInMemoryStorage` or `AddBoltwayEntityFrameworkStorage`; the methods are `AddBoltwayInMemoryStores` and `AddBoltwayEntityFrameworkStores`. An architecture test now fails on any shipped string naming an `AddBoltway...` method that is not public. The role gate's requirement is renumbered X-45: 0.6.0 filed it as X-43, the number the store-unavailable refusal already had and still carries in its log lines. Only messages and documents change.

- **An `approve` rule in the credential broker no longer allows the levels under it.** `RuleMatcher` counted an `approve` rule as covering any request inside it but held for a person only a request touching its levels, so `contents: read` on the repositories of an approve rule on `contents: write` was minted with no approval and logged as allowed by the approve rule. Only an `allow` rule covers by itself now; such a request is refused `not_covered_by_one_rule` unless an `allow` rule covers it. Broker only, which does not pack.

- **Breaking, for a service account that was issued a token for a resource none of its scopes define: a `client_credentials` token reaches only the resources its client's scopes are for.** When no single registered resource defines every scope pinned on the client, `ClientCredentialsGrant` used to treat the whole registry as in reach, so a service account whose scopes span two resources could name a third - one defining none of its scopes, such as a remote shell or an administrative API - and be issued a token audienced at it. Whether that resource then refuses a token carrying none of its scopes is outside this server. The set is now the resources that define at least one of the client's scopes: naming any other is `invalid_target`, and the grant row records the narrower set. The role gate (X-45) reads the same set, so an owner no longer has to hold a role on resources its service account has no scope for; a deployment that added roles to an unrelated resource's `allowedRoles` for that reason can take them out. Unchanged: one resource defining every scope is still the audience without a `resource` parameter, and scopes no resource defines at all (`openid` alone) still reach every resource, because narrowing to nothing there would refuse a request that works today. A grant row written before the upgrade keeps the wider set it was stored with; nothing reads it back for issuance, but the owner's sessions page lists it until the row is revoked.

## [0.7.1] - 2026-12-04

### Changed

- **Every `invalid_target` the token endpoint logs names the client.** The three refusals in `ResourceNarrowing.ResolveAsync` (a resource outside the grant, more than one resource, none on a grant of several) now start their private detail with `client_id=`, as the registry's refusal already did. Before, the line said what was asked and what the grant covers but not who asked, and on one deployment 161 such lines in three days could be traced to a client only through a proxy's User-Agent (measured 2026-12-04). The detail is the log's alone; the response does not change.

## [0.7.0] - 2026-12-03

0.7.0 rather than 0.6.1, which was never tagged: this release adds public surface - groups, their
store seam and the groups claim - and a fix and an addition ship under one number.

### Added

- **Groups, nested, and a flattened groups claim in tokens.** A group is realm data with a stable name (compared ordinally, never renamed), a display name, and members that are accounts or other groups. A nesting loop is refused when it is written, inside the write that would store it, and the refusal names the chain. New `IGroupStore` (`GroupDefinition`, `GroupMember`, `GroupMemberKind`, `GroupMembershipStatus`, `GroupMembershipResult`) with in-memory, EF, PostgreSQL and SQLite implementations - the `AddGroups` migration adds `groups` and `group_members` - and `GroupStoreContract` in `Boltway.Storage.Testing`. New `GroupsClaimOptions` at `AuthorizationServerOptions.GroupsClaim`, **off by default** so no existing token changes: on, the access token (and the ID token with `IncludeInIdToken`) carries every group the subject reaches, as names, under `ClaimName` (`groups`). Over `MaxGroups` (100) the token is refused with `invalid_grant` and the new `ReasonCode.GroupClaimLimitExceeded` (X-44), never truncated, checked before a code is redeemed or a refresh token rotated. A `client_credentials` token carries the groups of the account its client acts as. Removing a member reaches their next token, up to one access-token lifetime late unless the resource server checks revocation. Startup refuses the claim on with no `IGroupStore`, a claim name this server already writes, and a limit outside 1-1000. `claims_supported` names the claim when the ID token carries it.
- **Groups on the admin API and the host CLI** (E-56). `GET·POST /admin/groups`, `PATCH /admin/groups/{name}`, `GET·POST /admin/groups/{name}/members` and two `DELETE`s, behind `users:read` and `users:write`; `409 group_cycle` names the chain. `UserAdministration` gains the group operations, each audited, refusals included; the host gains `groups`, `new-group`, `set-group-name`, `group-members`, `add-group-member` and `remove-group-member`, and reads `GROUPS_CLAIM`, `GROUPS_CLAIM_NAME`, `GROUPS_CLAIM_LIMIT` and `GROUPS_CLAIM_IN_ID_TOKEN`. New constructors on `TokenIssuer` and `UserAdministration` take the group store; the previous ones are kept, so nothing compiled against 0.6.0 stops linking.
- **`GOOGLE_SCOPES` in the host image**: scopes asked of Google besides `openid`, space separated. The library's default stays `openid` alone; a deployment with an `EXTERNAL_PROVISION_ROLES` rule on `hd` had no way to ask for more, and a Workspace account's first sign-in under such a rule, with `openid` alone, was provisioned with the defaults (measured 2026-12-03, one sign-in). Whether `email` is what brings `hd` back is Google's to say and was not measured before this setting existed.

### Fixed

- **`main` did not build.** The host's `ReadStrict` built a new `JsonSerializerOptions` per call, which CA1869 reports and this repository treats as an error. The options are now built once; what they accept is unchanged.
- **The admin console's Sign out button did nothing in Chromium.** `POST /signout` answers `302` to the authorization server's `end_session_endpoint`, and the console's `form-action 'self'` refused that redirect, so the page stayed put: the console's cookie was gone, the session on the authorization server was not, and the next load signed the operator back in. The policy now names the `AUTHORITY` origin as a form destination too (`ConsoleSecurityPolicy`). Measured 2026-12-03 on a live deployment and in headless Chromium; Firefox and Safari not measured. A server whose `end_session_endpoint` is on another origin than its issuer still signs out only locally.
- **The account page offers to link another account at a provider already linked, and counts them.** It used to say "Google is connected" and drop the button, so a person with a personal and a work account at one provider could link the second only by posting the form by hand, although the server has always accepted it (measured 2026-12-03 on a live deployment). A linked provider now draws its sentence and a "Link another Google account" button; two or more say how many. New `AccountProviderLink.LinkedAccounts` and two text keys, `AccountLinkedMany` and `AccountLinkAnother`: a deployment that translates the pages adds both, or they read in English. A themed renderer that relied on a linked provider having no form should check its markup.

## [0.6.0] - 2026-12-03

0.5.2 was never tagged or published - nuget.org's newest is 0.5.1, checked 2026-09-26 - so the fix
that was waiting under that number ships here instead. 0.6.0 rather than 0.5.2 because this release
changes a default a deployment can depend on, which `VERSIONING.md` puts on the minor number.

### Added

- **Roles for a provisioned account, chosen by one claim its upstream asserts.** New `ExternalProvisioningRule` and `ExternalLoginOptions.ProvisioningRules` (`EXTERNAL_PROVISION_ROLES` in the host image): a first federated sign-in whose upstream asserts an exact claim value - Google's `hd`, the Workspace domain that manages the account - is provisioned with the rule's roles instead of `AccountDefaults`. At account creation only, first match wins, exact and whole, never a suffix; the audit detail says `(rule <scheme> <claim>)` where it said `(defaulted)`. Startup refuses a rule under `UnknownIdentity = Refuse`, on a scheme no provider serves, or on a claim the provider never surfaces; the host's `migrate` refuses one naming an undefined role. New `IExternalIdentityProvider.SurfacedClaims`, defaulted to `null` ("could not tell"), which `OidcExternalProvider` answers with its allow-list.
- **Proposals: what an agent may only ask for, a person approves** (E-54, E-55). The admin MCP surface
  can propose giving or taking a role (protected ones included), replacing a role's permissions,
  issuing a service account's secret, creating an account, resetting a password, and anonymising; it
  carries none of them out and approves nothing. `GET/POST /admin/proposals` lists, approves and
  rejects them - refused from the client that proposed and from a service account - and the admin
  UI's new `/proposals` page is where a person does. A credential the change mints is in the
  approving response only. New `IAdminProposalStore` with in-memory, EF, PostgreSQL and SQLite
  implementations and an `AddAdminProposals` migration for both relational providers;
  `AdminProposalStoreContract` in `Boltway.Storage.Testing`; `AuthorizationServerOptions.AdminProposalLifetime`,
  24 hours by default.
- **The admin MCP surface writes, within limits** (E-53): `admin_user_roles_change`,
  `admin_user_disable`, `admin_user_enable`, `admin_user_sessions_revoke` and
  `admin_service_account_disable`, with `users:write`. None gives or takes away a role in the new
  `AuthorizationServerOptions.ProtectedRoles`, touches an account holding one, or touches the caller's
  own account, and all are refused while `ProtectedRoles` is empty. The host image fills it from
  `PROTECTED_ROLES`, or `ADMIN_ROLES` when that is unset.
- **A service account cannot give or take away a protected role over HTTP either.** `PATCH
  /admin/users/{handle}` refuses it with `403 protected_role` when the token's client is a stored
  client with an owner. A person's token, the admin console's, still can. Until now the only thing
  standing there was a check in one client's script.
- **The admin API's reads as MCP tools**, built and off: `Boltway.AuthorizationServer.Mcp`, mapped
  at `/admin/mcp` by the host image when `ADMIN_MCP=true` (which requires `ADMIN_API=true`). Six
  read-only tools - accounts, one account, roles, one service account, the service accounts among a
  page of accounts, the audit trail - on the admin API's own resource and scopes, so `ADMIN_ROLES`
  decides who may use them. Never a secret or a hash in an answer. `E-51`. The project is
  `IsPackable=false`: it ships in the image and not to NuGet until that is decided.
- **`GET /admin/service-accounts`** (E-52): the service accounts among one page of accounts, with the
  owner's roles, `accounts_scanned` and a cursor, from `UserAdministration.ListServiceAccountsAsync`,
  which the MCP tool calls too. The admin UI's `/service-accounts` page reads it, one request per page
  of a hundred accounts instead of one per account, and reads the cursor through
  `AdminMarkup.NextCursor` like the other listings.
- **A tool policy can say why it refused.** `IConnectorToolPolicy.Refusal` (`Boltway.Mcp`), a
  default member, so existing policies compile and keep their message. A policy gating on scopes
  returns an `InsufficientScopeException` from it, and the caller learns which scope to re-authorize
  for instead of reading "not available".

- **A client or a resource can say which roles' accounts may use it at all.** `AllowedRoles` on
  `ClientRecord` (and `ConfiguredClient`) and on `ResourceRegistration`, set in the host image with
  `"allowedRoles":"role-a role-b"` on an entry in `CLIENTS` or `RESOURCES`. An account holding none
  of them is refused with `access_denied` at `/authorize` and at the consent POST, before the consent
  page, and a grant it holds ends at its next refresh with `invalid_grant`; a service account whose
  owner holds none is refused at `client_credentials`. Until now every account in the directory could
  sign in to every client: `IScopeEntitlementPolicy` never sees the client, and a bare `openid`
  sign-in leaves it nothing to remove. No list admits every account, so nothing changes for an
  existing deployment. `ConfiguredResourceRegistry.Create` gains an overload taking the lists, beside
  the one it had, so a compiled caller binds to the same signature. New reason code `RoleNotAllowed`,
  X-43 in `spec/REQUIREMENTS.md`.

- **A service account's scopes can be changed without issuing it again.**
  `PATCH /admin/users/{handle}/service-account` takes `scopes`, the whole new list, beside
  `enabled`, and leaves the client id and the secret where they were. Until now the only way to
  change them was to `POST` again, which stores the scopes it is handed and mints a new secret, so
  one more scope for a running service meant redeploying it with a new credential. An empty list
  is refused with `400` before anything is written, an account with no service account answers
  `404`, a disabled service account stays disabled, and the audit line is `client.scopes` with the
  set it held before. A token already issued keeps its scopes until it expires. New public
  surface: `UserAdministration.SetServiceAccountScopesAsync` and
  `PatchServiceAccountRequest.Scopes`, an init property so the record's constructor is unchanged.
  `Boltway.AdminBff` grows the form for it on the account page, with the held scopes ticked, and
  two keys in `AdminText`: `ServiceAccountScopesKept` and `ServiceAccountScopesApply`.

- **Federated client credentials, built and off.** A service account authenticates at `/token` with
  a short-lived JWT from an external issuer the deployment trusts for it - a CI system's per-run
  identity token - instead of a stored secret: `client_assertion_type` jwt-bearer, the external
  token as `client_assertion`, `grant_type=client_credentials` only, and the token issued is exactly
  what the account's secret would obtain. Turned on by
  `AuthorizationServerOptions.FederatedClientCredentials` (`Enabled`, `Clients`, `Audience`,
  `MaxTokenLifetime`, `ClockSkew`, `AllowedAlgorithms`), and in the host image by `FEDERATED_CLIENTS`
  with `FEDERATED_AUDIENCE`, `FEDERATED_MAX_TOKEN_LIFETIME` and `FEDERATED_ALGORITHMS`. Every trusted
  issuer needs at least one exact claim constraint and is refused at startup without one. Nothing is
  advertised in the discovery document. `spec/REQUIREMENTS.md` §12; the decision record is
  `docs/decisions/federated-client-credentials-2026-11.md`. New public surface:
  `FederatedClientCredentialsOptions`, `FederatedClientTrust`, `TrustedIssuer`,
  `FederatedClientAssertionAuthenticator`, `FederatedIdentity`,
  `ClientAuthentication.Authenticated.Federation`,
  `ClientAuthenticationContext.AllowsFederatedCredentials`, `ConfiguredClient.FederatedCredentialsOnly`,
  `Rfc9068ValidationParameters.ForFederatedCredential` and `.FederatedAlgorithms` in
  `Boltway.OAuth.Tokens`, a `ClientKeySource.GetAsync` overload taking a key set URL, a `ClientAuthenticator` constructor
  taking the federated verifier (the four-argument one is kept), `ClientAuthMethod.FederatedClientAssertion`
  and twenty-four `ReasonCode` values named `Federated*`.

- **A `CLIENTS` entry with an owner and no `secretSha256` is accepted when `FEDERATED_CLIENTS` names
  it**, as a federation-only service account: confidential, and unable to authenticate any other
  way. Without that it is refused exactly as before.

- **`ClientRecord.IdTokenCarriesEmail` and `ConfiguredClient.IdTokenCarriesEmail`**, set in the
  host image as `"idTokenCarriesEmail": true` on a `CLIENTS` entry. A client so marked gets `email`
  and `email_verified` in its ID token when the grant covers `email`, read from the directory on each
  issue, code and refresh alike. For a relying party that reads the address from the ID token and
  never calls `/userinfo`: an identity-aware proxy configured with a generic OIDC provider is one, and
  against an ID token carrying only `sub` it had no address to put a policy on. Off by default, and
  every other ID token is unchanged. Refused at startup on a service account and on a client with no
  redirect URI, neither of which is ever issued an ID token. New public surface: the two properties,
  and a `TokenIssuer` constructor taking an `IUserStore` (the six-argument one is kept).

- **`ClientRecord.RefreshTokenExpiryIsFixed` and `ConfiguredClient.RefreshTokenExpiryIsFixed`**,
  set in the host image as `"refreshTokenExpiryIsFixed": true` on a `CLIENTS` entry. OAuth 2.1 -17
  §9.3.2 forbids a browser-based application's rotated refresh token from outliving the first one,
  and every rotation here started a fresh `RefreshTokenLifetime`, so a family used daily never
  expired. Set, each successor keeps its predecessor's expiry. Off by default, because the server
  cannot tell a browser application from a native one and the sentence binds only the first.

- **An account is a person or a service, and a service account's access token says so.**
  `UserAccount.Kind` (`AccountKind.Person` or `AccountKind.Service`) is set by an administrator
  only: `"kind": "service"` on `POST /admin/users` (E-27) or `PATCH /admin/users/{handle}` (E-28),
  audited as `user.kind`, and shown as `kind` on every account the admin API returns. With
  `AddSubjectClaimsFromAccounts()`, which the host image calls, the access token of an account
  marked a service carries `principal_kind: "service"` on every grant, `client_credentials` and
  `authorization_code` and refresh alike, through the same mapper; a person's token leaves the claim
  out. It tells a resource server what kind of principal to provision for a subject it has not seen,
  instead of a list of client ids kept on its side, and it authorizes nothing. Creating an account's
  client does not mark the account, and nothing existing is migrated: every account reads as a
  person until an administrator marks it. Storage: a `kind` column on `users`, filled with 0 (person)
  by the `AddUserKind` migration for PostgreSQL and SQLite. New public surface: `AccountKind`,
  `UserAccount.Kind`, `IUserStore.SetKindAsync` (with a default implementation that throws
  `NotSupportedException`, so a custom store still compiles; `UserStoreContract` now requires it),
  `UserAdministration.SetKindAsync`, a `UserAdministration.CreateAsync` overload taking a kind (the
  six-argument one is kept), `KindChangeResult`, `CreatedAccount.Kind`, and `Kind` on
  `CreateUserRequest`, `PatchUserRequest`, `AdminUserView` and `CreatedUserView`.

- **`RedirectUriError.QueryHasResponseParameter`.** A redirect URI whose query names `code`,
  `state`, `iss`, `error`, `error_description` or `error_uri` is refused at registration (OAuth
  2.1 -17 §2.3). Stored rows still load.

- **`PostgreSqlStorageOptions`, and an `AddBoltwayPostgreSqlStores` overload that takes it**, for the
  one setting under *Changed*. The two-argument call is unchanged and takes every default.

- **`RememberedConsentPolicy`: ask once.** An `IConsentPolicy` that answers `AlreadyGranted` while
  the stored consent covers every requested scope and resource, and `Required` for anything wider.
  The shipped default is still `AlwaysAskConsentPolicy`; a deployment registers this one before
  `AddBoltwayAuthorizationServer`, and the host image does it for `REMEMBER_CONSENT=true`. It does
  not reach a public client on its own, see the next entry.

- **`ClientRecord.RedirectProvesIdentity` and `ConfiguredClient.RedirectProvesIdentity`**, set in
  the host image as `"redirectProvesIdentity": true` on a `CLIENTS` entry. `PublicClientReconsentGuard`
  sends every public client to the consent page on every authorization (N-14, RFC 8252 §8.6), so a
  browser application renewing its token with `prompt=none` in a hidden frame was answered
  `consent_required` every time: its token expired, its next call failed, and the whole page went
  back through sign-in and consent. Found 2026-10-06 by reading the code after a deployment's users
  reported being sent to sign in again almost continuously; the deployment's logs were not read.

  The frame itself was not the obstacle, and that was measured rather than assumed: `/authorize`
  answers with `X-Frame-Options: DENY` and `frame-ancestors 'none'`, and in Chromium 141 on
  2026-10-06 a hidden frame whose navigation passed through that redirect still loaded the client's
  callback, while a control page served `200` with the same headers was refused. Firefox and
  Safari were not measured.

  §8.6 names its own exception - "unless the identity of the client can be proven", with claimed
  `https` redirects accepted as that proof - and this takes it narrowly. Only an operator's
  registration can set the flag; a CIMD client or a dynamic registration describes itself and
  never qualifies. The guard re-checks that every registered redirect URI is `https` on each
  request, so a loopback or private-use one beside them withdraws the exemption, and
  `AddConfiguredClients` refuses the flag at startup on a client with a secret, with no redirect
  URI, or with any redirect that is not `https`. The consent must still cover the request (C-24),
  and the deployment's policy must still say a remembered consent counts. **N-14 is amended in the
  same change** to say so.

- **`AuthorizationServerOptions.PersistentSessions` and `CookieUserSignIn.Persistent`**, set in the
  host image by `PERSISTENT_SESSIONS=true`. `CookieUserSignIn` never set `IsPersistent`, so the
  sign-in cookie was a browser-session cookie whatever the cookie handler's lifetime said: closing
  the browser signed the user out, and the next authorization from any client was a full sign-in.
  On, the cookie carries the ticket's expiry - fourteen days, sliding, unless the host's
  `AddCookie` sets another - and keeps it through every renewal, which a test holds because
  revalidation renews on each check it passes. Off is the default and the old behaviour; the
  option's remarks carry the shared-machine trade.

- **`SigningKeyRing.Options`**, the rotation options the ring was built with. `ConfigurationDoctor`
  checked the lifetime arithmetic against a fresh `SigningKeyRingOptions` instead, so a deployment
  that set its own lead time or retention was validated against defaults it was not running.

### Changed

- **Breaking for a host configuration carrying a member nothing read: `CLIENTS`, `RESOURCES` and
  `SEED_ROLES` are read strictly**, as `FEDERATED_CLIENTS` already was. A member the image does not
  know now refuses startup, naming the setting and the member, where it used to be ignored. Ignored
  was the dangerous reading: a misspelled `allowedRoles` left a client or resource open to every
  account while the configuration looked restricted, and a misspelled `permissions` in `SEED_ROLES`
  defined a role that stood for nothing. Names still match without regard to case. Before upgrading,
  check those three settings for a member the host README does not list.

- **Breaking for a stylesheet that selects by position: the shipped pages were rebuilt.** No class
  was renamed or removed, and every form field, action and wire value is what it was. What moved is
  structure, on both the authorization server's pages and the admin console's:
  - The shell carries a second class naming its page (`bw-shell bw-page-login`,
    `bw-page-consent`, `bw-page-sessions` and so on), so a sheet can give a sign-in and a list of
    sessions different measures.
  - The renderers say which button is which, where the shipped sheet used to guess from shape:
    `bw-primary` and `bw-danger` on the authorization server's buttons, `primary` on the admin
    console's, and `class="danger"` on the two admin forms that cannot be undone (anonymise, and
    delete service account), which a sheet could previously only find by the action's last segment.
  - Under `/me`, the way back to the account page is one `bw-back` paragraph above the heading. It
    was the last element on each page, in a different place per state.
  - New blocks, each wrapping markup that was already there: `bw-request` around the three consent
    paragraphs, `bw-providers` around the provider forms, `bw-field` on a label and its control,
    `bw-profile`, `bw-actions`, `bw-signout` and `bw-links` on the account page, `bw-grants` and
    `bw-grant` with `bw-grant-client`, `bw-grant-id`, `bw-grant-at` and `bw-grant-meta` on the
    sessions and approvals pages (whose lists now carry `bw-scopes` and `bw-resources`, the consent
    page's own), `bw-confirm`, `bw-endall`, `bw-footnote`, `bw-empty`, `bw-reference` and
    `bw-developer`. A receipt is `bw-notice` with `role="status"` and a refused form is
    `bw-warning` with `role="alert"`; both were bare paragraphs on most pages.
  - Admin console: `page-head`, `action`, `back`, `table-wrap`, `pager`, `empty`, `card`, `facts`,
    `role-chip`, `verified`, `when`, and an audit outcome as
    `<span class="outcome" data-outcome="...">`. An account's page shows its state and its admin
    marker beside the handle. An empty accounts page and an empty audit log say so, with two new
    keys in `AdminText`: `AccountsNone` and `AuditNone`. A deployment's translation file falls back
    to English for both until it adds them.
  - `authorization.css` and `admin.css` are rewritten around those hooks, with every colour, the
    radius and the type stack as custom properties that mean the same thing in both files. A sheet
    linked after the shipped one that restates `--accent`, `--page` and their siblings rebrands
    both surfaces without restating a selector. The nine property names `authorization.css`
    already had keep their meaning.

  A deployment that replaced both sheets wholesale and selects by class is affected only where it
  relied on order: a sibling selector between the provider forms, the account pages' closing link,
  or the create form's caveat, which now sits above its button. Read on the rendered pages in both
  colour schemes at desktop and phone widths, 2026-12-02; not tested with a screen reader, and not
  rendered right-to-left.

- **The admin console changes how four things are done.** Markup and routes of
  `Boltway.AdminBff`; the admin API is untouched.
  - **A role is ticked, not typed.** The account page and the create form offer the roles the
    directory defines (`GET /admin/roles`), each with its id, its name and its admin marker, where
    there was a free-text box. The server has refused an undefined role with `409 no_such_role`
    for some time, so the box was a way to be refused by a typo. A held role the listing no longer
    carries is drawn ticked, so saving cannot strip it, and the box returns when the listing could
    not be read. `AccountViewModel.Roles` and `NewAccountViewModel.Roles` carry the listing; the
    form field is still `roles` (and `role` on create), read by the new `AdminForm.Roles`.
  - **Service accounts have a page.** `/service-accounts`, in the navigation, lists every account
    that holds one: owner, client id, scopes, the owner's roles and whether it may obtain tokens.
    Each row links to the owner's page, where the section now arrives open and carries
    `id="service-account"`. New on the renderer seam: `IAdminRenderer.RenderServiceAccounts`,
    `ServiceAccountsViewModel` and `AdminPageKind.ServiceAccounts`, with a default implementation
    like every other page. The admin API has no listing, so the page asks once per account, up
    to four pages of the accounts listing, and says so when the list may be incomplete.
  - **What cannot be taken back takes two presses.** Anonymising an account, deleting a role,
    deleting a service account and issuing a new secret are each a `<details class="confirm">`
    whose summary is the first press and whose form holds the second. No script, and no extra
    request. They were single buttons, one row from "Apply". The forms' actions and fields are
    unchanged; a sheet that styled `.ops form` should now also style `.ops > .op`.
  - Nine keys are new in `AdminText`: `NavServiceAccounts`, `ColumnClientId`, `ColumnScopes`,
    `ServiceAccountsIntro`, `ServiceAccountsNone`, `ServiceAccountsIncomplete`, `RoleNoneOption`,
    `ConfirmPrompt`, beside `AccountsNone` and `AuditNone` above. A translation file falls back
    to English for each until it adds them.

- **CIMD documents are held to three more CIMD-03 sentences**, each refused when the document is
  read, as `invalid_client`, by the resolver `AddCimdClientResolver` registers:
  - `grant_types` and `response_types` are intersected with what this server supports (§6). A
    grant it lacks is dropped from the record, not refused (C-14 still holds); an empty
    intersection, which includes a declared empty array, is refused. It used to pass resolution
    and meet `unauthorized_client` by redirect at `/authorize`.
  - A `client_id` equal to this server's issuer or to a registered resource's identifier is
    refused before any fetch (§10.1).
  - A client assertion whose `typ` names another kind of token is refused (§5). No `typ`, `JWT`
    and `client-authentication+jwt` are accepted, so no current client is affected unless it
    sends a JWT minted for something else.

- **The pinned drafts moved: CIMD -02 to -03, OAuth 2.1 -15 to -17.** Every section citation in
  the code and the current documents moved with them, and so do the section numbers inside refusal
  messages: `(CIMD section 8.6)` reads `(CIMD section 10.7)` now. A log alert matching that text
  needs the new number. `docs/decisions/pinned-drafts-rediff-2026-11.md` has the map and the
  re-diff, including eleven sentences in the new drafts this server does not yet meet.

- **Breaking, for a client whose metadata document is served at `/`.** CIMD-03 §3 prohibits a
  Client Identifier URL whose path is `/`. -02 only called it NOT RECOMMENDED, and it was
  accepted. It is refused now, before any fetch.

- **A CIMD client offering only authentication methods this server has not enabled is refused at
  `/authorize`**, with `invalid_client`, as CIMD-03 §5 requires. With `private_key_jwt` off (the
  default), a document offering only that used to pass `/authorize` and fail at `/token`, after
  sign-in and consent. Applies to the resolver `AddCimdClientResolver` registers; one constructed
  by hand keeps the old choice.

- **Breaking, for a deployment that relied on GSS encryption to its database without naming it.**
  `AddBoltwayPostgreSqlStores` now opens connections with `GSS Encryption Mode=Disable` when the
  connection string names no mode and `PGGSSENCMODE` names none either. Npgsql's own default is
  `Prefer`, so every physical connection over TCP first tried to negotiate GSS encryption, and that
  loads the Kerberos GSSAPI library. A host without one printed
  `Cannot load library libgssapi_krb5.so.2` to standard error and connected anyway: nothing failed,
  and the line reads as a failure in a deploy log. Found 2026-09-26 in a deployment's log, from the
  authorization server's own image.

  Measured 2026-09-26 on Npgsql 10.0.3 and the .NET 10.0.12 runtime on glibc, against PostgreSQL 16
  over TCP, with the library made unloadable: five physical connections printed the line once,
  threw and caught a `TypeInitializationException` on every one of them, and all five connected.
  With the mode filled in, neither happened. Not measured in the image itself, which is musl-based.

  What a deployment named is kept. A mode in the connection string, under any spelling Npgsql
  accepts, passes through exactly as written, and one in `PGGSSENCMODE` is left for Npgsql to read:
  overriding either would switch off encryption somebody asked for. A deployment that wants GSS
  encryption names the mode - `Require` if the encryption is what protects the connection, because
  `Prefer` carries on without it - or sets `PostgreSqlStorageOptions.DisableGssEncryptionByDefault`
  to `false`, which puts Npgsql's default back and passes the string through unparsed. The
  container image carries no Kerberos library, so there this removes the line and the attempt
  behind it and nothing else.

  Filling the mode in parses the connection string at registration, so a string Npgsql cannot parse
  is now refused by `AddBoltwayPostgreSqlStores` rather than by the first connection, the way the
  SQLite provider already refuses one.

- **Breaking, for a custom `IRefreshTokenStore`.** Replaying a consumed refresh token from a family
  that has since been revoked now answers `ReuseDetected`, as `RedeemAsync`'s documentation always
  said. The shipped stores answered `NotFound`, and so did the contract test in
  `Boltway.Storage.Testing` - against its own name. A store written to pass that test now fails it,
  which is the point: `NotFound` tells a thief nothing was noticed.

### Fixed

- **`EXTERNAL_UNKNOWN_IDENTITY=provision` did nothing in the host image.** It was applied with `Configure<ExternalLoginOptions>`, which reaches `IOptions<ExternalLoginOptions>`, and the library reads the `ExternalLoginOptions` instance `AddBoltwayAuthorizationServer` registers - so every unknown identity was refused while the setting read as on. The host now sets it inside `AddBoltwayAuthorizationServer`. **A deployment that set `provision` starts provisioning accounts on this upgrade**, which is what it asked for and has not been getting.
- **The admin MCP surface writes a null rather than leaving the key out, because its output schemas
  say the key is there.** The SDK's default drops a null property, while the schema it advertises for
  the same view lists every constructor parameter as required. A client that checks results against
  the schema, as a hosted MCP client did when measured on 2026-12-03, refused the whole result:
  `admin_user_list` and `admin_user_get` for any enabled account (`disabled_at`), `admin_audit_read`
  for any page with a line about a role (`target_subject`), and `admin_user_roles_change`,
  `admin_user_enable` and `admin_user_disable` after they had made their change, so the change was
  reported to the model as an error. `AddBoltwayAdministrationMcp` now serializes every tool with
  `JsonIgnoreCondition.Never`, which is what `/admin/*` already wrote, and `OutputSchemaTests` checks
  every tool's result against the schema `tools/list` advertises.

- **The admin UI read the account listing's cursor under the wrong name.** `GET /admin/users` writes
  `next_after`; the account list, the roles page and the service accounts page each read `next`. So
  with more than fifty accounts the list offered no next page, the roles page counted holders among
  the first fifty only, and the service accounts page never left its first page and never said it was
  short. `AdminMarkup.NextCursor` is now the one place that reads it. The test fixtures spelled it
  `next` too, which is how both sides agreed.

- **`JwksKeySource.CurrentKeys()` returns the snapshot it found stale, as documented, rather than
  sometimes the one its own refresh had just put in place.** It read the field after handing the
  refresh to the thread pool, so a refresh that finished first won the race. Either set of keys
  verifies, which is why nothing failed outside the test that pinned the documented answer - and
  that test failed once on CI, 2026-12-02. The snapshot is now read first.

- **A newly issued service-account secret no longer travels in a URL.** `Boltway.AdminBff` answered
  creating or rotating a service account with a redirect to `/users/{handle}?secret=...`, and the
  account page read the value back off the query string. That put a live client secret in the
  browser's history and in the access log of any proxy in front of the app that records request
  lines. The page is now the POST's own response, the way the generated password has always been
  shown, and nothing reads `secret` from a request - which also closes a link's ability to put a
  string of its choosing into the console's credential card. **A deployment that created or
  rotated a service account through the console before this release should treat that secret as
  logged, and rotate it** after upgrading; whether its proxy recorded query strings is for the
  deployment to check, and nothing here measured it.

- **A `resource` of `https://host/` reaches the resource registered as `https://host`.** RFC 3986
  §6.2.3 makes an empty path and `/` the same resource, and a registration is refused with the
  slash, so a client that sent it could never sign in: every attempt ended in `invalid_target` at
  `/authorize`, and the same value would have been refused at `/token`. `RequestedResource.TryParse`
  now drops a lone root slash, and token narrowing compares the parsed value. Only the root: `/mcp/`
  is still not `/mcp`, and a query or a second slash is compared as written.

- **`/userinfo` answers a browser.** It sent no CORS header, so a single-page client received its
  user's claims from the server and the browser withheld them. OAuth 2.1 -17 §3.2 makes the header
  a MUST on any endpoint a browser-based application may call. `/userinfo` now writes
  `Access-Control-Allow-Origin: *` on every status and answers its preflight.

- **A loopback redirect differing from its registration only in the scheme's case is refused.**
  `HTTP://127.0.0.1:5000/cb` matched a registered `http://127.0.0.1/cb`, because the scheme was
  lowercased before the comparison. OAuth 2.1 -17 §4.1.1 lets only the port vary.

- **A refused CIMD document no longer comes back when the breaker opens.** A 404, a redirect or a
  malformed document skipped the stale window, but the cached entry stayed, and once enough of
  them opened the breaker, the breaker served it. The third refusal in a row brought back the
  document the first had refused, for the rest of its stale window. A terminal answer (CIMD-03
  §6.1) now evicts the entry. Found by reading, 2026-11-03.

- **MailKit 4.18.0 to 4.18.2**, which takes `System.Security.Cryptography.Pkcs` from 10.0.0 to
  10.0.13. NuGet audit reports two advisories against 10.0.0 (GHSA-2fmv-rv2c-59x7, moderate;
  GHSA-846f-f764-76mx, high), and with warnings as errors the build failed at restore. Measured
  2026-11-03.

- **A CORS preflight is answered wherever a CORS header is written.** `OPTIONS` matched no route on
  the authorization server or on the resource server's metadata, so a preflight fell through to
  whatever the host had; a host with a deny-everything fallback policy answered `401`. Measured
  against a running deployment, 2026-09-08, on all three public documents.

  It bites later than it looks, and that is the reason it is worth a release rather than a note. A
  browser preflights only once a request stops being simple, so the client that finds this is the
  first one to add a request header of its own, and what that client is shown is the browser's
  generic "no `Access-Control-Allow-Origin` header is present" pointing at CORS configuration that
  is in fact correct. Authenticating a preflight cannot be right in any case: the browser sends it
  with no credentials by specification, so there is nothing in it to authenticate.

  `OPTIONS` is now mapped on the two discovery documents, the JWKS, the `/.well-known` catch-alls,
  `/token`, and both forms of the RFC 9728 protected-resource metadata. That is every route that
  already wrote `Access-Control-Allow-Origin` and no other: `/authorize` MUST have none (OAuth 2.1
  §3.2, RFC 9700 §2.6), and a change that made every `OPTIONS` succeed would have taken that with
  it, so a test holds the boundary from both sides.

  The requested headers are echoed rather than published as a fixed list. These endpoints are read
  without credentials and already answer `Access-Control-Allow-Origin: *` with no
  `Access-Control-Allow-Credentials`, so naming back what was asked grants nothing they do not
  already grant to anyone who asks, and a fixed list would make the next header a client adds the
  next incident.

  Nothing a consumer compiles against moved in this fix; it is in a release because the behaviour
  did.

- **A batch of defects found in review.** Each item above *Smaller* has a test that fails without
  its fix; the items under it, and the federation JWKS floor, do not yet.
  - `PATCH /admin/users/{handle}` refuses `role` together with `roles` before writing anything; the
    check ran after `role` had been saved. An account that vanished between the lookup and the
    write is `410` on every field, where it had been `200`.
  - On an anonymous endpoint, a revoked access token no longer sets `HttpContext.User`. Only the
    challenging path asked the revocation check, and a handler that gates itself admitted it.
  - `IntrospectionRevocationCheck` fails open with one log line, rather than throwing, on a `200`
    whose JSON is not an object and on an `error` that is not a string.
  - `ClientKeySource` remembers a failed `jwks_uri` fetch for `MinimumRefreshInterval`, so a broken
    key set is no longer fetched once per token request. A cached key set is served stale only
    when the fetch could not be made (timeout, transport, `5xx`, rate limit), not when the origin
    answered with a redirect or an oversized body. The upstream JWKS in `Boltway.Federation.Oidc`
    gets the same floor after a failure.
  - `WwwAuthenticate.Bearer` returned only by recursing forever when the header was over length
    with nothing optional left to drop, which ended the process.
  - `PhcString` refuses a cost with a leading zero, so one cost has one spelling.
  - An `ES256` signing key on a curve other than P-256 is refused at parse. An `RsaSecurityKey`
    built from bare `RSAParameters` is held to the minimum size and published without its private
    half.
  - `InMemoryUserStore.AnonymiseAsync` refuses a tombstone username another account holds, as the
    relational stores' unique index does, instead of making that account unfindable.
  - The consent page's truncated client name never splits a surrogate pair; the one-line device
    description removes control characters instead of turning them into gaps; an IPv4-mapped
    IPv6 address shares the IPv4 login-throttle bucket.
  - Smaller: a `POST /authorize` that needs sign-in carries its form parameters into the resumed
    request; the external-login `POST` routes shed on store failure like their `GET` sibling;
    `ExternalLoginOptions` is `TryAdd`, as its comment said; a body `Request.Form` cannot parse is
    an OAuth error rather than a `500`, and a non-JSON forgot-password body is treated as absent;
    a connection lost mid-body is `TransportFailed`; the protected-resource metadata path is
    matched in its decoded form; a multi-locale claim with no localization registered is refused
    at startup; the admin UI tolerates a bare array and non-string error fields from the API and
    splits typed roles on any whitespace; `new-role` refuses two arguments that could each be the
    display name; `check-dashes.py` keeps trailing comments and docstrings in scope;
    `check-pinned-drafts.py` reads an offset-less expiry as UTC; a forgot-password request for an
    unknown account makes the same store writes as one for a known account; an empty role clears
    the role exactly as `null` does.

## [0.5.1] - 2026-09-02

### Fixed

- **A service account recreated with different scopes is audienced at what those scopes name now.**
  The `client_credentials` grant derived the audience from the client's scopes only when no grant
  row existed, and read it back from the row when one did. That row is written on first use and
  never updated - `StoreAsync` is an insert and refuses a duplicate - so what it holds is the
  audience the client's scopes implied the first time it was used, cached with nothing to
  invalidate it.

  Deleting a service account does not remove the row, and cannot reach it: the client id is derived
  from the owner's handle and the grant id from (client, owner), so deleting and recreating one
  returns the same pair and finds the same row.

  Measured 2026-09-01 on a live deployment. An account holding the administrative scopes was
  recreated holding a resource server's, and every token afterwards carried the new scopes and the
  old audience. The resource server refused all of them with "the access token was not issued for
  this resource" while this server logged a clean 200, and naming the new resource explicitly
  failed with `invalid_target`, because the stale set is also what `resource` is checked against.
  Both ends reported success at every step, so the search started at the resource registry, which
  had been correct throughout.

  The audience is now derived on every request. That is the rule the same method already applied
  one line later to `Scope`: the grant is the revocation handle, the client is the authority on
  what it may ask for. The authorization-code and refresh paths are untouched, and deliberately so
  - there the stored set is what a person consented to, and reading it back is the point.

  Not a widening: a service account is still refused a resource its current scopes do not name.
  Both halves are held by `ServiceAccountEndToEndTests`, which goes in at the admin endpoint and
  comes out at `/token`.

  **A row written before this release still holds the stale value.** Nothing reads it now.
  Correcting it in storage would need an update method on `IGrantStore`, which is a published
  interface a deployment may implement, so the row is left as the historical record it now is.

## [0.5.0] - 2026-08-28

**Documentation only.** No type, member, signature or behaviour under `src/` moved. These packages
differ from 0.4.0's in their XML documentation and in nothing else, and the number moves anyway
because that documentation ships: `GenerateDocumentationFile` is on, so these comments are what a
consumer's IntelliSense shows, and a correction that stays on `main` reaches nobody. Every published
version up to and including 0.4.0 carries the earlier wording; this is the first that does not.

### Changed

- **The comments no longer describe this codebase in terms of one deployment.** "The deployment
  this was written for", "the connector this project came out of", "our vocabulary", "a private
  product": gone from every comment, document and fixture outside `spec/` and `docs/archive/`,
  among them `CLAUDE.md`'s own justification for the rule against exactly that and the pull request
  template's checklist item asking for it. Each keeps its measurement and loses the party.
  `AddSubjectClaimsFromAccounts` still records that every commit one connector made was attributed
  to a bare ULID; `StoredRows.BrowserId` still records that a column added after the fact stays
  blank on every row written before it; `SubjectId` still records why the `auth0|<hex>` shape forces
  a sanitiser and a collision-disambiguation path. The rule they serve now rests on something true
  of every library rather than on this repository's history.

  **Three passes, because the first two matched line by line.** An XML doc comment wraps, so a
  sentence can carry a phrase that no single line contains, and two of these survived a grep that
  read the tree honestly. The check that found the rest flattens whitespace and comment markers
  first, and the last one runs against the packed `.nupkg` documentation, which is the only thing
  that answers what a consumer actually receives.

- **`IRoleStore`'s example role strings are `founder`, `tier-2`, `reports_read`.** The third was
  `read_ledgers`, one of the permission names 0.1.0 replaced, surviving as a sample. Nothing compares
  any of them to a constant, which is the point the list makes.

- **No em-dash reaches a comment or a document, and `ci` fails on one.**
  `python3 scripts/check-dashes.py` separates what this repository writes from what the software
  says, because a string literal is output and changing one is a change to a message. `spec/`,
  `docs/archive/` and the example translations are out of scope: rewriting a vendored draft, a dated
  measurement or a deployment's own copy falsifies it. Measured on this release: 0 in prose or
  comments, 110 inside string literals.

## [0.4.0] - 2026-08-27

### Added

- **`Boltway.ResourceServer.Testing`, a new package: the resource-server pipeline contract, as an
  xunit base class a deployment derives.** Supply an `HttpClient` over your wired application, the
  resource identifier you configured and one path that needs a credential, and eight assertions ask
  what a client asks - both RFC 9728 well-known forms answering without a credential, the document's
  `resource` matching your configured identifier byte for byte, the challenge naming a
  `resource_metadata` URL that is really reachable, and a bad token producing a `401` rather than a
  `403` or a `500`.

  **Every one of those failed on a real deployment whose unit suite was green.** Measured
  2026-08-26 on the first consumer outside this repository: 402 tests passing, and the RFC 9728
  document answering `401` at the exact URL that server's own challenges pointed clients at. The
  cause is that a host running authentication of its own has a second vocabulary for "no credential
  needed" and neither middleware reads the other's - the library marks its metadata endpoints
  `AllowAnonymous`, and a host middleware keyed on its own marker refuses them. None of it is
  reachable from a unit test, because none of it is about a unit.

  The contract compiles against no Boltway assembly and spells RFC 9728's well-known suffix itself
  rather than importing this library's constant: a conformance check that shares a constant with the
  code under test agrees with that constant's bugs.

### Changed

- **`AddJwksSigningKeys` moved from `Boltway.Mcp` to `Boltway.ResourceServer`. The old call still
  works and is marked obsolete.** Nothing about it was ever MCP-shaped - it wires a `JwksKeySource`
  into `ProtectedResourceOptions` and touches no MCP type. Filing it next door had a measured cost:
  the first consumer outside this repository went looking for "how do I point verification keys at
  an issuer" in the resource-server package, did not find it, and wrote the class again by hand,
  down to the same sentence about a 401 that re-authenticating cannot fix.

  `Boltway.ResourceServer` gains a project reference to `Boltway.OAuth.Net` for it, which **adds no
  package a resource server did not already have** - that project's own dependencies are
  `Boltway.OAuth.Primitives` and `Microsoft.IdentityModel.Tokens`, both already present. It adds the
  guarded HTTP transport as an assembly, not as a running client: nothing is registered and no
  socket is opened until a deployment calls `AddJwksSigningKeys`.

  Nothing to do on upgrade. The forwarder in `Boltway.Mcp` calls the new one and will be removed at
  1.0.

- **`MapProtectedResourceMetadata` now says in its remarks that `AllowAnonymous` is only this
  pipeline's word for "no credential needed".** A host with its own authentication middleware has to
  mark these endpoints in its own vocabulary too, and the cheapest way is a route group carrying
  both markers - which covers whatever this package maps there, including anything a later version
  adds, and covers nothing else.

### Operations

- **`.github/workflows/vendor-cimd.yml` asks the two vendors twice a week whether the client
  documents `spec/REQUIREMENTS.md` section 6 describes still say what they said.** Nineteen `C-*`
  rows are measurements of somebody else's system, including their defects, and a defect is the kind
  of thing its owner fixes; the two captures in `spec/` are fourteen days apart and the newer one
  exists because something moved, found by hand. A change opens or updates one tracking issue; an
  unreachable vendor is retried and files nothing, because not being able to ask is not evidence
  that nothing changed. The sibling of `pinned-drafts.yml`, down to the exit-code contract.

## [0.3.0] - 2026-08-26

### Added

- **`BlockReason.LinkLocalAddress`, splitting the one address answer that has a single reading away
  from the ones that do not.** A CIMD fetch that resolved into `169.254.0.0/16` or `fe80::/10` and
  one that resolved to `0.0.0.0` were the same `BlockReason.SpecialUseAddress`, and the code around
  it said what that meant: "someone pointed the server at a private address", "a rebinding signal".
  That is an inference from a single lookup. A resolver that filters the name, split-horizon DNS for
  a name a company hosts internally, and an attack are the same observation from outside - so an
  operator on a filtered network was sent hunting an attacker who was not there. Link-local is the
  exception and now says so on its own: nothing benign resolves a public name into it, which is why
  it is the address the SSRF blocklist exists for.

  `SpecialUseAddresses.IsLinkLocal` is the classifier, and it decodes the forms the address is
  written in when somebody does not want it recognised - `::ffff:`, 6to4 `2002:a9fe:a9fe::`, and the
  deprecated IPv4-compatible `::169.254.169.254`. `SpecialUseAddresses.IsBlocked` is unchanged and
  still refuses every special-use address: **what a fetch connects to has not changed at all.** What
  changed is what this server claims about the answer.

  Do not read `0.0.0.0` as a harmless sinkhole on the strength of this entry. Measured 2026-08-26 on
  Linux 6.18: connecting to it reaches a service bound to `127.0.0.1`.

- **`CallerPrincipal.ScopeClaim` and `CallerPrincipal.Grants`, because an empty `Scopes` meant three
  different things and a connector had to guess which.** A token carrying no `scope` claim, a token
  carrying one that granted nothing, and a token carrying one `ScopeSet.TryParse` rejected all
  produced the same empty set. The first wants a fall-back to whatever the connector uses when an
  authorization server publishes no scopes; the other two want a refusal. `TryParse` rejects a claim
  **whole** on one character outside RFC 6749's scope-token set, so a single stray character turned a
  restriction into what looked like an absence - and a connector falling back on empty then granted
  *more* than the token said, to a caller whose token was written to restrict them, with nothing
  failing anywhere. Only this library ever knew which case produced the empty set.

  `ScopeClaimState` names the three (plus `Unknown`, the default, so silence is never mistaken for
  an answer). `Grants(scope)` returns `bool?` - and the nullable return is the feature: `bool?` does
  not convert to `bool`, so `if (!caller.Grants("x"))` does not compile and the third case cannot be
  folded into either of the other two. An unreadable claim answers `false`, never `null`.

  `Scopes` is unchanged and still empty in all three cases, so nothing compiled against the older
  shape behaves differently. A principal built without setting `ScopeClaim` gets `Unknown`, which
  falls back exactly as it did before. The static-token path reports `Absent` rather than `Unknown`:
  it *knows* there is no authorization server, and saying so is what lets a connector gate a tool on
  a scope and still run on static tokens.

- **`InsufficientScopeException`, because a per-tool refusal cannot carry a challenge and should say
  so rather than imply otherwise.** A tool refused for want of a scope wants to name the scope that
  would fix it in a form the caller can act on. Both channels for that are closed, and both were
  measured rather than assumed: the tool-level field is SEP-1489, a sponsored draft absent from the
  `2025-11-25` schema and from the draft the `2026-07-28` release candidate is cut from; and the
  HTTP challenge cannot be reached, because Streamable HTTP refuses a client that will not accept an
  event stream and the transport has opened that stream - status line sent - before any tool filter
  runs.

  So what ships is the honest half: a sealed `ConnectorToolException` carrying the
  `insufficient_scope` code and **every** scope the operation needs, for the same measured reason
  `X-34`'s challenge does - a client asks for the union of what it is told and what it had, so
  naming only the delta re-authorizes somebody into a narrower grant. Sharing the type keeps a scope
  refusal, which re-authorizing fixes, distinguishable from a role refusal, which it does not.

  `ToolRefusalReachTests` pins both measurements, so a future SDK that buffers the response or a
  future revision that adopts the field turns one of them red.

- **`IConnectorToolPolicy` and `WithBoltwayToolPolicy()`, so a per-tool decision reaches both places
  it has to hold.** One MCP endpoint carries every tool, so a scope required on the route is the
  intersection of what the tools need - the per-tool decision has to happen per tool, and until now
  a connector wiring that had to reach for the SDK's filter API itself and remember there were two
  of them.

  **Both filters, from one call, deliberately.** Filtering `tools/list` alone produces a surface
  that looks gated and is not: a caller that already knows a tool's name still reaches it. Gating
  `tools/call` alone leaves a model reading an advertised tool as a capability and retrying against
  something that always refuses. Shipping them separately would let a connector wire one and believe
  it had both.

  **Two questions, at the two moments they can be asked.** `Allows(caller, tool)` runs on the listing
  and the call, so refusing there hides a tool as well as blocking it.
  `AllowsArguments(caller, tool, arguments)` runs on the call alone, because a listing has no
  arguments - it refuses and cannot hide. That second one is the gate the first cannot express: an
  identifier naming somebody else's resource is refused on the argument or it is not refused, because
  the tool is the same tool either way. It has a default implementation returning `true`, so a policy
  that only gates whole tools does not have to mention it, and the arguments arrive as a read-only
  view: a policy decides, and rewriting a caller's arguments on the way past would be a behaviour
  nothing downstream could see.

  **What is not shipped is the answer.** No role table, no scope naming convention, no default
  policy, and no argument matcher - A deployment's role vocabulary is its own, and the fallback for a scope claim is subtle
  enough - see `ScopeClaimState` - that a shipped default would be wrong in the fail-open direction
  for every consumer at once. `Allows(caller, tool)` is synchronous because the decision is made
  from what the token already said and `tools/list` asks it once per tool.

  A refusal names the tool and the policy type rather than answering "unknown tool", which would be
  untrue and would send a reader looking for a registration bug. An unbound caller is reported as
  the wiring problem it is, not as a forbidden one.

- **`CallerPrincipal.ClientId`, `TokenId` and `GrantId`, so an audit trail is not assembled from
  string lookups.** All three were already on the principal - `FromClaims` copies the whole claim
  set - and a connector wanting to record which application made a change reached them as
  `Claims["client_id"]`. A key typed wrong there is silently null, on the surface whose whole job is
  saying who did what, and the static-token path had nothing to put in a dictionary key it was never
  told about.

  `TokenId` (`jti`) and `GrantId` (`gid`) are separate properties because they answer different
  questions and are trivially confused: a fresh `jti` is minted for every access token, so grouping
  records by it fragments them at every refresh with nothing failing, while `gid` is stable across a
  whole refresh family and is the key "what did this session do" actually wants.

  **`ClientId` is stored verbatim** - not lowercased, trimmed or canonicalised. It is a surface
  rather than a model, and a consumer writes it into the commit trailer recording which application
  made a change, so a value this library tidied would rewrite what that history means.

  All three are nullable and none is `required`, so existing initializers keep compiling; null means
  the authenticator did not learn one, and a connector should leave its own field unset rather than
  synthesise something plausible - the rule `Email` already carries. `ConnectorCaller` gains
  `Scopes` and `Grants` shorthands, so the set no longer names everything except what a tool gate
  reads.

### Changed

- **A CIMD client whose host has started resolving to a special-use address now keeps its cached
  document, instead of being signed out.** Stale-serve covered a timeout, a transport failure and an
  `NXDOMAIN`, and refused to cover a special-use address, on the reasoning that the latter is a
  rebinding signal that must not be papered over. Two things were wrong with that. It is not
  determinable - see the entry above - and it bought nothing: serving from the cache connects to
  nothing, because the address check has already refused, so refusing the cache as well refused no
  further connection. The visible effect was that one spelling of a DNS block (`NXDOMAIN`) kept a
  client working and another (`0.0.0.0`) signed it out.

  A link-local answer still refuses the cache, and there the original reasoning holds.

  If your deployment relied on a client dropping out when its name began resolving privately,
  `BlockReason.LinkLocalAddress` is the case that still does, and the fetch outcome is logged either
  way.

### Fixed

- **The shipped example told connectors to declare a required scope on their MCP route, which is
  the one place it must never go.** `ResourceServerAuthenticator`'s class summary ended
  `MapMcp("/mcp").RequireScope("docs:read")`, annotated "what makes the gate apply", and the
  diagnostic thrown when the middleware is mis-wired said the same. It does not gate: one MCP
  endpoint carries every tool, so a scope required there is the intersection of what the tools
  need - which `CallerPrincipal.Scopes` has always said from the other side.

  The expensive half is what it does instead. `RequireScope` also fills the `scope` parameter of
  the `401`, and the MCP scope-selection strategy reads that before the metadata document, so
  naming one scope there tells every client to ask for that and nothing else for the whole server.
  A connector that copied the line advertised a second scope in both RFC 9728 documents, showed it
  on its consent screen and enforced it in its tools, and no token its authorization server minted
  ever carried it. Reads worked and health was green; it surfaced only when the tools began
  enforcing, at which point every write stopped at once and re-consenting could not help.

  The example is now `RequireBearer()` and carries the reason rather than only the call. Naming
  both scopes would not have helped - `RequireScope` requires *every* scope listed, so a genuine
  read-only grant would lose its reads - and that is now said at the call site too.
  `RequiredScopeMetadata`'s remarks were already right about the mechanism and now say where "a
  minimal grant" stops being the intended reading. `StructuralRuleTests` fails the build if any
  shipped example puts the two calls back on one line.

  **This library cannot check a consumer's wiring for it.** `ProtectedResource` and its
  `ScopesSupported` are internal to `Boltway.ResourceServer`, so nothing in `Boltway.Mcp` can see
  the advertised set. The guard that works is a host-level test in the consumer asserting that
  every scope it advertises is named in the challenge - the property, not the line.

## [0.2.0] - 2026-08-24

### Added

- **`prompt_values_supported` in the discovery document.** `/authorize` honours `none`, `login`,
  `consent` and `select_account` and advertised none of them, so a client reading discovery to
  decide whether it may ask for a silent refresh found no answer and had to assume no. Nothing
  about the endpoint's behaviour changed; the document now says what it already did. A new field
  on `AuthorizationServerMetadata`, so a deployment reading the document as a typed object sees
  `PromptValuesSupported`.
- **`Boltway.Storage.Testing`**, the store contracts a deployment runs against its own
  implementation. New package id, first published at this version. It depends on xunit and nothing
  else - see *Removed* for what it replaces.
- `InteractionText.Problems(...)`, which reads placeholder arity off the English table.
  `AddBoltwayInteractionLocalization` calls it and reports every problem at once, so a translator
  fixes one file in one pass.
- `RefreshTokenDeriver.DeriveLegacy(...)`, for the one branch that needs it - see *Fixed*.
- Right-to-left rendering. `dir` did not appear anywhere in the tree, so the stylesheets' physical
  properties put every gutter and accent bar on the edge the reader finishes at. Both layouts now
  emit `dir` from the same string as `lang`, and both shipped stylesheets use logical properties.
  The direction comes from a list of primary subtags rather than `TextInfo.IsRightToLeft`, which
  under this build's `InvariantGlobalization` returns false for all nine RTL tags exactly as it does
  for `en` - not unavailable, a silent wrong answer for every language.
- Admin banner text is a key from a closed set rather than a sentence in a redirect's query string,
  so `ADMIN_TEXT_FILE` can change it. Unrecognised keys are warned about at startup, and a raw key
  is never rendered as though it were a sentence.
- Host image settings, all of which refuse a bad value rather than guessing: `LOG_FORMAT` (whose
  default is itself a change - see below), `FORWARDED_HOPS`, `ACCESS_TOKEN_LIFETIME`,
  `REFRESH_TOKEN_LIFETIME`, `AUTH_CODE_LIFETIME`, `SESSION_REVALIDATION` and `REAUTH_FRESHNESS`. A
  duration is a count and a unit - `30s`, `15m`, `24h`, `30d` - because `TimeSpan.Parse` reads a
  bare `30` as thirty days. Unset leaves the library's own default, still validated against its own
  floor and ceiling. `ProxyHeaders.BehindOneProxy` had taken a hop count all along and its own doc
  called it "the number to change if a CDN is ever put in front"; nothing read a value for it, so
  that sentence described a knob no operator could reach.
- [`docs/LOCALIZATION.md`](docs/LOCALIZATION.md), with a translation file to copy. The mechanism
  shipped at 0.1.0 and was documented nowhere a consumer looks: the README contained no occurrence
  of localization, translation, i18n, culture or `ui_locales`.

### Changed

- **Breaking.** The rendered class prefix is `bw-` rather than `ck-`, across eighteen classes in the
  default layout and renderer. A deployment's stylesheet hooks these names and theming is the
  customization tier the README says to reach for first, so this is a breaking change with no
  compile error behind it. The shipped stylesheets moved in the same change, so the pages this image
  serves keep their styling. `Boltway.Interaction.Testing` asserts on no class name at all, so a
  deployment running the contract against its own markup is unaffected.
- **Breaking.** Startup refuses a translation whose placeholders disagree with the English arity, in
  either direction. A `ConsentClientAsking` without `{0}` reads as a grammatical sentence with the
  host of the `client_id` URL silently absent - the field `N-14` makes a MUST, on the page it
  matters most, deletable by editing a JSON file with every other check passing. A deployment
  carrying such a file starts today and will not start on this version, which is the point. The same
  check now covers every string property of `NotificationText`; it previously covered eight of ten,
  missing both halves of the new-device notice.
- **Breaking, for the container.** `LOG_FORMAT` defaults to `json` - structured and
  vendor-neutral. The Google Cloud Logging formatter was previously installed unconditionally in an
  image the README calls one image for every deployment, and its field names are Google's. Set
  `LOG_FORMAT=cloud-logging` to keep the old payload shape; `simple` is the third option.
- Newly minted opaque credentials carry `bw_ac_`, `bw_rt_`, `bw_rat_` and `bw_cs_`. `ck` was
  ConnectorKit, a name this project no longer has, and it reached the wire - 0.1.0's packages mint
  and parse the old spelling only. **This is not breaking on the way in**: `OpaqueSecret.TryParse`
  accepts either, so a refresh token or client secret handed out before the upgrade stays valid and
  the old prefix retires as tokens turn over rather than all at once. Anything downstream that
  pattern-matches the prefix does need to know. [`VERSIONING.md`](VERSIONING.md) has the condition
  for removing the compatibility path.
- `AuthorizationServerOptions.UiLocalesSupported` may hold more than one entry. The one-entry rule
  existed because a second would have claimed a per-request mechanism that did not exist; it exists
  now, so being served is the rule rather than the count.
- `dpop` is no longer a `PackageTags` entry. `spec/REQUIREMENTS.md` S-37 defers DPoP and says to
  advertise nothing DPoP-related; a search tag is an advertisement, so somebody filtering nuget.org
  for `dpop` was shown a package that does not implement it - 0.1.0's nuspecs carry the tag.
  `rfc9728` is there instead, which this server does serve.
- The last vocabulary carried over from the setup this was first written against is out of the XML
  docs, which ship to consumers' IntelliSense because `GenerateDocumentationFile` is on. One
  unrelated product was named 24 times, including in a test fixture and a copy-pasteable JSON
  example; 22 sites named particular people as the actors in an anecdote; three doc comments
  justified `A-08` by what that product was sold on rather than by what this library guarantees,
  which is zero-registration and readable by a stranger. Every measurement survives; only the
  proper nouns are gone.
- The documented seam for replacing interface text is `IStringLocalizer`, registered before
  `AddBoltwayInteractionLocalization`. The XML docs said `IStringLocalizerFactory`, the way
  OrchardCore and ABP do it; nothing here has ever resolved a factory, so anyone who followed that
  got English pages and no error.

### Fixed

- **`ui_locales` now reaches the pages it selects the language for.** It arrives on `/authorize`;
  the pages are `/login` and `/consent`, which are separate requests, and the whole query went into
  `returnUrl` as one percent-encoded value - so the page read an empty `ui_locales` and rendered in
  the default language, with `ui_locales_supported` in the discovery document and the startup check
  that every advertised locale is served both passing. A deployment serving `vi` answered
  `/authorize?…&ui_locales=vi` with an English login page. The tests could not have caught it: they
  built `/login?returnUrl=…&ui_locales=vi` and requested it directly, a URL no client constructs.
- The refresh grace window no longer blames the operator's `RefreshTokenDerivationKey` for a prefix
  rename. It reconstructs a successor and checks it against the hash the store holds, failing closed
  when they differ; a row written before the rename holds the hash of the old spelling, so the
  reconstruction tries both. A wrong derivation key still matches neither and the refusal still
  fires - what this buys is that the refusal's sentence stays true, because every other route into
  it really is a derivation-key problem.
- Admin writes no longer round-trip their banner text through the query string, so `?notice=` cannot
  put caller-supplied text on the page; anything outside the closed key set renders nothing at all.
- `h2` in the shipped stylesheets no longer uppercases or letter-spaces. Uppercasing destroys
  Turkish's dotted and dotless i, and letter-spacing breaks Arabic cursive joining.
- Both `Dockerfile`s documented a build context that does not exist, so the one command a newcomer
  copies failed immediately at `unable to prepare context`. Every `COPY` in them assumes the
  repository root, and CI has always built with it.
- `scripts/check-pinned-drafts.py` defaulted to a path under an `auth/` directory, the layout this
  tree was curated out of, so running it by hand failed and its own error told the reader to open a
  path that is not here. `CK_PG_*` in `postgres.sh` went at the same time, from beside
  `BOLTWAY_TEST_POSTGRES` in the same file.
- README corrections, each of which a reader acts on - and this file is packed into all eighteen
  packages, so it is what a nuget.org visitor reads: the opening paragraph denied an admin UI and a
  durable storage implementation, both of which ship and both of which the same file describes 300
  lines later; the Layout table listed `src/` only, so `hosts/`, `testing/` and `samples/` appeared
  nowhere; the one place a package is named for a consumer to reference named
  `Boltway.Interaction.Tests`, which is `IsPackable=false`, and `docs/DESIGN.md` repeated it. It
  also gains build, package, framework and licence badges, with absolute URLs because a relative
  link resolves to nothing on nuget.org.

### Removed

- **Breaking. `Boltway.Storage.Tests` is no longer published.** What it put on the feed at 0.1.0 had
  three defects: dependencies on `Microsoft.NET.Test.Sdk`, `xunit.runner.visualstudio` and
  `coverlet.collector`, so referencing the contracts dragged a test runner into a consumer's
  project; a `runtimeconfig.json`, because an executable test project was packaged as a library; and
  seven of this repository's own `InMemory*Tests` classes, so a consumer running `dotnet test` ran
  Boltway's tests and read the results as being about their store. The contracts are
  `Boltway.Storage.Testing` now, and the namespace moved with them -
  `namespace Boltway.Storage.Tests` is `namespace Boltway.Storage.Testing`. **The old id cannot be
  taken back**: nuget.org has unlist rather than delete, so `Boltway.Storage.Tests` 0.1.0 keeps
  restoring for anyone who names that version, forever.

## [0.1.0] - 2026-08-23

The first release: the authorization server, the resource server, the MCP layer, the storage
providers, federation, notifications, and the specs and research they are built against. 506 files
in one curated commit, with no history carried over from the working tree it was assembled from,
plus three changes on top of it - the copyright holder named rather than a placeholder collective;
`Boltway.Mcp`'s own JWKS refresher replaced by `Boltway.OAuth.Net.JwksKeySource` behind the same
`AddJwksSigningKeys`; and the scope and permission vocabulary of the setup it was first written
against replaced with `docs:` and `reports:`.

**Which tree that was is not recorded anywhere, so it was measured off the feed rather than read off
the log.** The packages went out from a `workflow_dispatch` that built whatever `main` was at that
moment and left no ref naming it - the gap the `release` workflow was written to close. Unpacking
`boltway.mcp` and `boltway.oauth.primitives` 0.1.0 on 2026-08-23 puts the boundary within one commit:
the nuspec names the single author, the XML docs describe `JwksRefresher` in the past tense, the
scope examples read `docs:read`, the credential prefixes are still `ck_`, the tags still include
`dpop`, and the packed README carries no badges. Everything above is on the far side of that.

Eighteen package ids are live at 0.1.0 - measured against the feed the same day, one
`curl https://api.nuget.org/v3-flatcontainer/<id.lower()>/index.json` per id. Seventeen are still in
the approved set; the eighteenth is `Boltway.Storage.Tests`, which reached the feed because a test
project set `IsPackable=true`. See *Removed* above.
