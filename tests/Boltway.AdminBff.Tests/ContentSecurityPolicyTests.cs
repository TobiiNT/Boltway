namespace Boltway.AdminBff.Tests;

/// <summary>
/// The console's Content-Security-Policy, and the one destination its forms may leave for.
/// </summary>
/// <remarks>
/// <c>POST /signout</c> answers <c>302</c> to the authorization server's
/// <c>end_session_endpoint</c>, and Chromium holds a form submission's redirects to
/// <c>form-action</c> as well as its first hop. With <c>form-action 'self'</c> the browser stopped
/// at the redirect and stayed on the page: the local cookie was gone, the session on the
/// authorization server was not, and the next load signed the operator straight back in. Measured
/// 2026-12-03 on a live deployment (four POSTs to /signout, nothing after them) and in headless
/// Chromium (a cross-origin 302 after a form POST is refused under <c>'self'</c> and followed once
/// the target's origin is listed).
/// </remarks>
public sealed class ContentSecurityPolicyTests
{
    [Fact]
    public void Forms_may_leave_for_the_authorization_servers_origin()
    {
        var policy = ConsoleSecurityPolicy.ContentSecurityPolicy("https://auth.example.com");

        Assert.Contains("form-action 'self' https://auth.example.com;", policy, StringComparison.Ordinal);
    }

    /// <summary>The control: nothing else about the policy loosened.</summary>
    [Fact]
    public void Everything_else_stays_self_only()
    {
        var policy = ConsoleSecurityPolicy.ContentSecurityPolicy("https://auth.example.com");

        Assert.StartsWith("default-src 'self'; frame-ancestors 'none'; ", policy, StringComparison.Ordinal);
        Assert.EndsWith("; base-uri 'none'", policy, StringComparison.Ordinal);
        Assert.DoesNotContain("*", policy, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://auth.example.com/", "https://auth.example.com")]
    [InlineData("https://auth.example.com/tenant/one", "https://auth.example.com")]
    [InlineData("http://localhost:5100", "http://localhost:5100")]
    [InlineData("https://auth.example.com:443/", "https://auth.example.com")]
    [InlineData("https://auth.example.com/'; script-src *", "https://auth.example.com")]
    public void The_source_is_the_authoritys_origin_and_nothing_more(string authority, string source)
    {
        Assert.Equal(source, ConsoleSecurityPolicy.FormActionSource(authority));
    }

    /// <summary>
    /// An authority that is not an absolute URL leaves the policy as it was rather than writing
    /// something a browser would parse as a different source list.
    /// </summary>
    [Theory]
    [InlineData("auth.example.com")]
    [InlineData("")]
    [InlineData("ftp://auth.example.com")]
    public void An_unusable_authority_adds_nothing(string authority)
    {
        Assert.Equal(
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
            ConsoleSecurityPolicy.ContentSecurityPolicy(authority));
    }
}
