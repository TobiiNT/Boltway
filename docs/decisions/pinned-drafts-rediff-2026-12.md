# Re-diff of the pinned OAuth 2.1 draft: -17 to -18

**Date:** 2026-12-23 · **Status:** decision record; the open items in §4 are open · **Scope:** the
authorization server and the resource server

`U-15` requires a re-diff whenever a pinned Internet-Draft is revised, and `pinned-drafts.yml` went
red on 14 December 2026: `draft-ietf-oauth-v2-1` had reached -18 (11 December 2026). This is the
re-diff. The pinned copy in `spec/` is now -18. The CIMD draft is still at -03.

**How it was measured.** The two revisions were diffed with page furniture stripped, every hunk was
read, and each normative change was checked against the code by reading it. Nothing in §3 or §4
below was established by running the server.

## 1. Section numbers that moved

None. -18 has the same numbered headings as -17, with the same titles. Citations in `src/`,
`tests/`, `hosts/` and the current documents now say -18. Dated documents keep -17.

## 2. Acted on in this change

- **The pinned copy, the citations and the two expiry dates.** -18 expires on 14 June 2027.
  `NOTICE` still gave the expiry dates of an earlier pin.
- **PKCE: the reason is restated and the behaviour is unchanged.** -17 §4.1.3 also had the server
  reject a token request whose authorization request carried no `code_challenge`, which made a code
  issued under the §7.5.1.1 carve-out unredeemable, and this repository declined the carve-out by
  calling the draft self-contradictory. -18 drops that sentence, so the contradiction is gone. PKCE
  stays required for every client on `N-02`'s own ground, the downgrade of RFC 9700 §4.8. The
  November record says the two sentences contradict each other: true of -17, and left as written.
- **`invalid_grant` for a verifier with no stored challenge: kept, and `X-17` corrected.** -18
  §3.2.4 still names that case under `invalid_request`, and `X-17` repeated it while `X-19`,
  `N-02` and the code answer `invalid_grant`. -18 §4.1.3 requires the check and names no code. A
  different code for "no challenge was stored" than for "wrong verifier" would tell a downgrade
  attacker which of the two happened.
- **Sentences credited to the wrong document or section.** The status-code sentences quoted in
  `OAuthErrors` are RFC 6749 §5.2. The CORS ban on the authorization endpoint is in §3.1, not
  §3.2. `redirect_uri` on the upstream token request is RFC 6749 §4.1.3; OAuth 2.1 §10.2 removed
  the parameter.
- **`S-14` and §1.5.** -18 allows the `http` scheme only for the loopback redirect of a native app.
  `S-14` says `application_type: "web"` must not forbid loopback redirects, and it stays: `"web"`
  is also the default a native client gets by omitting the member, so the value does not say the
  client is not native. The row now says so. The server does not read `application_type`, and no
  check was added.

## 3. Already compliant, checked

Recorded so the next re-diff does not repeat the reading.

- an access token is `token68` (§1.4): tokens are JWTs, and the resource server reads a bearer
  token with that grammar
- `https` (§1.5) is required of the issuer, resource identifiers, JWKS URLs and upstream
  endpoints, and the only `http` redirect URI accepted is a loopback one. The introspection endpoint
  a resource server is configured with is not checked; see §4
- the server decides whether to issue a refresh token (§3.2.3, now a MUST): only with
  `offline_access`
- HTTP Basic as RFC 7617 (§2.4.1)
- a client assertion with no `typ` is accepted, as RFC 10070 §4 asks. `JWT` and
  `client-authentication+jwt` are accepted too. RFC 10070 also allows a more specific type defined
  by a profile; this server implements none and refuses any other declared type
- `invalid_client` at the authorization endpoint (§4.1.2.1, new) is a code a server may use, not a
  redirect it owes: a client that cannot be identified is answered with a `400` page before any
  redirect URI is trusted (`X-01`, `X-03`), and no redirect was added
- consent phishing through cross-device flows (§7.9, now citing RFC 10027): there is no device
  authorization grant (`S-41`, `D-06`)

## 4. Not acted on, and open

1. **The `aud` of a client assertion (`U-08`).** RFC 10070 §4, which -18 §2.4 now cites, requires
   the issuer identifier as the sole value and says the token endpoint URL MUST NOT be used. This
   server does not yet apply that rule: it accepts the issuer identifier and also the token endpoint
   URL. -15 and -17 already required following the draft that became RFC 10070, and the November
   record did not list it. Refusing the second spelling would stop a client that sends it from
   authenticating, so it is the owner's decision. `protocol-surface-gaps-2026-08.md` and
   `federated-client-credentials-2026-11.md` describe accepting both and are left as written; the
   reasons they give for it no longer hold.
2. **The introspection endpoint a resource server calls (§1.5).** `AddIntrospectionRevocationCheck`
   requires an absolute URL and does not check its scheme, so an `http` one is accepted. -17 already
   required `https` here, and the November record did not list it. Refusing `http` would stop a
   resource server that reaches its authorization server over an internal network, so it is the
   owner's decision.

Nothing in -18 was found to need a capability this server does not have. Nothing was sent to the
draft's issue tracker.
