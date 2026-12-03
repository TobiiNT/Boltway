using System.Globalization;

namespace Boltway.AdminBff;

/// <summary>
/// The Content-Security-Policy every console page is served with.
/// </summary>
/// <remarks>
/// <para>
/// <b>Zero JavaScript, so the policy can be this tight</b>, with one destination beyond this app's
/// own origin: the authorization server's. <c>POST /signout</c> ends the local session and answers
/// <c>302</c> to the server's <c>end_session_endpoint</c>, and Chromium holds every redirect of a
/// form submission to <c>form-action</c>, not only its first hop. Under <c>form-action 'self'</c>
/// the browser refused that redirect and stayed on the page, so the button appeared to do nothing:
/// the console's cookie was gone, the session on the authorization server was not, and the next
/// load signed the operator straight back in. Measured 2026-12-03 on a live deployment and in
/// headless Chromium; Firefox and Safari were not measured.
/// </para>
/// <para>
/// <b>The authority's origin, not the end-session endpoint's.</b> The policy is written on the page
/// that holds the button, before anybody presses it, and discovery is not read on every page to
/// learn an origin that is the issuer's in every deployment measured. A server that publishes its
/// <c>end_session_endpoint</c> on a different origin from its issuer still gets the old behaviour:
/// signed out here, not there.
/// </para>
/// </remarks>
public static class ConsoleSecurityPolicy
{
    private const string Base = "default-src 'self'; frame-ancestors 'none'; form-action 'self'";

    private const string Tail = "; base-uri 'none'";

    /// <summary>The policy, with <paramref name="authority"/>'s origin as a form destination.</summary>
    public static string ContentSecurityPolicy(string authority) =>
        FormActionSource(authority) is { } source
            ? Base + " " + source + Tail
            : Base + Tail;

    /// <summary>
    /// <paramref name="authority"/>'s origin as a CSP source - scheme, host and any non-default
    /// port - or null when it is not an absolute http or https URL.
    /// </summary>
    /// <remarks>
    /// Only the origin is used, never the path: a path in a CSP source narrows it, and the
    /// end-session endpoint is not under the issuer's path in general. Built from the parsed scheme
    /// and host rather than by trimming the string, so nothing after the host - a quote, a
    /// semicolon - can reach the header.
    /// </remarks>
    public static string? FormActionSource(string authority)
    {
        if (!Uri.TryCreate(authority, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
            || string.IsNullOrEmpty(uri.Host))
        {
            return null;
        }

        return uri.IsDefaultPort
            ? uri.Scheme + "://" + uri.Host
            : uri.Scheme + "://" + uri.Host + ":" + uri.Port.ToString(CultureInfo.InvariantCulture);
    }
}
