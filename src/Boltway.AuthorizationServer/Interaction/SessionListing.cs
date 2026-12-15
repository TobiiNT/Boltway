using Boltway.AuthorizationServer.Abstractions.Grants;
using Boltway.AuthorizationServer.Configuration;
using Boltway.AuthorizationServer.Token;

namespace Boltway.AuthorizationServer.Interaction;

/// <summary>
/// Which of a person's grants the sessions page draws, and which of them it draws as one row.
/// </summary>
/// <remarks>
/// <para>
/// <b>A view over the store's answer, not a second answer.</b> <c>IGrantStore.ListForSubjectAsync</c>
/// returns every grant that has not been revoked, because that is the set "end everything" acts on and
/// a revocation must never miss one. This decides what is worth <i>showing</i>. A grant this hides is
/// still active in the store and is still ended by the controls that end everything, so hiding one
/// can never leave a session open that the page said it had closed. The page's own "None of this
/// was me" button is drawn whenever any grant is active, shown or hidden (<c>SessionsPageModel.HiddenSessions</c>
/// counts the hidden ones), so a person whose every grant is hidden is still offered it.
/// </para>
/// <para>
/// <b>Why a view was needed at all.</b> Nothing ends a grant but a revocation, and every completed
/// authorization writes a new one. A client that never asks for <c>offline_access</c> has to run the
/// whole flow again each time its access token expires, so it leaves one row per sign-in, each
/// reading as open long after the only token it ever produced was dead. Measured by reading the code
/// at the revision that added this, not on a running deployment: the number of rows a real account
/// holds is whatever its clients did, and this class does not claim to know it.
/// </para>
/// </remarks>
internal static class SessionListing
{
    /// <summary>
    /// Whether a grant can still produce a working token, <b>by the lifetimes this server is running
    /// with now</b>.
    /// </summary>
    /// <param name="grant">The grant.</param>
    /// <param name="lastRefreshed">
    /// When it last produced a refresh token, or <see langword="null"/> when it never did.
    /// </param>
    /// <param name="options">This server's configuration.</param>
    /// <param name="now">The current time.</param>
    /// <remarks>
    /// <para>
    /// <b>An estimate, and the two inputs it is computed from are why.</b> The newest refresh token's
    /// own expiry is not read; it is taken as <paramref name="lastRefreshed"/> plus the configured
    /// <see cref="AuthorizationServerOptions.RefreshTokenLifetime"/>, because that is what the token
    /// endpoint stamps on every token it writes. A deployment that changed the option since will see a
    /// row hidden early or late for tokens written under the old value. <b>Lowering</b> the lifetime
    /// is the direction that hides a session still usable: tokens written under 90 days and read
    /// under 30 stop being drawn at day 30 and work until day 90. <b>The bound:</b> a session is
    /// hidden for at most the difference between the old value and the new one, and none is hidden
    /// for longer than the old value after the change, because a token written before the change
    /// stops working at the old value. Hiding is not revoking, and every control that ends everything
    /// still reaches them, the page's own button included: it is drawn while any grant is active. The
    /// person reading the page does not see the hidden session in the list. Reading the real expiry
    /// would need a second method on <c>IRefreshTokenStore</c>, and a custom store would have to
    /// implement it.
    /// </para>
    /// <para>
    /// <b>A grant that never produced a refresh token is live for one code and one access token.</b>
    /// The code is redeemed at some point in <see cref="AuthorizationServerOptions.AuthorizationCodeLifetime"/>
    /// after the grant was written, and the access token it yields lasts
    /// <see cref="AuthorizationServerOptions.AccessTokenLifetime"/> from then. Using the sum is the
    /// latest moment it can still work under today's options, so a grant is not hidden early unless
    /// the options were lowered after its tokens were written (see above).
    /// </para>
    /// <para>
    /// <b>A service account that acts as this person is always live.</b>
    /// <see cref="ClientCredentialsGrant"/> keeps one grant for each (client, account) pair, dated at
    /// first use, reuses it for every later token and never issues a refresh token, so the arithmetic
    /// above would hide it one code and one access-token lifetime after its first token while it goes on minting them. Nothing
    /// recorded says when it was last used, so it is recognised by its derived id and always drawn:
    /// a credential holder still at work is what the page is for.
    /// </para>
    /// <para>
    /// <b>What "live" does not mean.</b> It says the grant <i>can</i> mint or still holds a token, not
    /// that anyone is using it. <see cref="GrantRecord.RevokedAt"/> is the store's to filter and is not
    /// read here.
    /// </para>
    /// </remarks>
    internal static bool IsLive(
        GrantRecord grant,
        DateTimeOffset? lastRefreshed,
        AuthorizationServerOptions options,
        DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(grant);
        ArgumentNullException.ThrowIfNull(options);

        if (string.Equals(
            grant.GrantId,
            ClientCredentialsGrant.DeriveGrantId(grant.ClientId, grant.Subject),
            StringComparison.Ordinal))
        {
            return true;
        }

        return lastRefreshed is { } refreshed
            ? now < refreshed + options.RefreshTokenLifetime
            : now < grant.CreatedAt + options.AuthorizationCodeLifetime + options.AccessTokenLifetime;
    }

    /// <summary>
    /// What makes two grants the same row on the page: the four things a person uses to tell them
    /// apart. Not everything the page draws: the creation time and the last renewal are drawn too,
    /// and are the newest grant's, and the browser is compared as the raw <c>User-Agent</c> where the
    /// page shows the description of it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The client, the scope, the resources and the approving browser, as the raw <c>User-Agent</c>.
    /// A second authorization of the same client from a browser that sends a different
    /// <c>User-Agent</c> stays a different row. <b>Two devices that send the same string are one
    /// row</b>, and so are all grants that recorded none: the same operating system and browser
    /// version is common (a browser that reduces its <c>User-Agent</c> makes it commoner), and ending
    /// the row ends both. The page draws the creation time and last renewal of the newest grant, so
    /// the controls are not literally identical, but nothing on it says there are two. The
    /// <c>/account/sessions</c> API keeps one entry per grant and still does.
    /// </para>
    /// <para>
    /// <b>The subject is not part of the key because every list this is applied to is one subject's.</b>
    /// A caller mixing accounts would merge across them, and none does.
    /// </para>
    /// <para>
    /// Resources are sorted before they are joined: <c>GrantRecord.Resources</c> is an ordered list,
    /// and the order two authorizations happened to send them in is not something a person sees.
    /// </para>
    /// </remarks>
    internal static string KeyOf(GrantRecord grant)
    {
        ArgumentNullException.ThrowIfNull(grant);

        var resources = grant.Resources.ToArray();
        Array.Sort(resources, StringComparer.Ordinal);

        // A newline separates the parts. Only the last, which a browser sent, could contain one, and
        // being last it cannot move the boundary of any part before it.
        return string.Join(
            '\n',
            grant.ClientId.Value,
            grant.Scope.ToWireString(),
            string.Join(' ', resources),
            grant.UserAgent ?? string.Empty);
    }
}
