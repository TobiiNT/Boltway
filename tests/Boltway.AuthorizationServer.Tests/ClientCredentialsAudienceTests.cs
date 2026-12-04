using Boltway.AuthorizationServer.Abstractions.Resources;
using Boltway.AuthorizationServer.Token;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// <c>ClientCredentialsGrant.Audience</c>: which resources a service account may be issued a token
/// for, from the scopes pinned on its client alone.
/// </summary>
/// <remarks>
/// The end-to-end half, through <c>/token</c>, is in <see cref="ServiceAccountEndToEndTests"/>. This
/// file pins the set itself, because "the request was refused" can be true for several reasons and
/// only the set says which resources were ever in reach.
/// </remarks>
public sealed class ClientCredentialsAudienceTests
{
    /// <summary>A third resource, defining a scope no service account below holds.</summary>
    internal const string ShellResource = "https://shell.example.com/mcp";

    private static async Task<IReadOnlyList<ResourceRegistration>> ThreeAsync() =>
        await new TestResourceRegistry()
            .Add(Build.Resource, "docs:read")
            .Add(Build.OtherResource, "users:read")
            .Add(ShellResource, "shell:exec")
            .AllAsync(CancellationToken.None);

    /// <summary>
    /// Scopes spanning two resources reach those two, and not a third that defines none of them.
    /// </summary>
    /// <remarks>
    /// Red before the fix: the ambiguous case answered every registered resource, so a service
    /// account holding one more scope could suddenly be issued a token audienced at a resource none
    /// of its scopes are for.
    /// </remarks>
    [Fact]
    public async Task Scopes_spanning_two_resources_reach_those_two_and_not_a_third()
    {
        var audience = ClientCredentialsGrant.Audience(await ThreeAsync(), Build.Scopes("docs:read users:read"));

        Assert.Equal([Build.Resource, Build.OtherResource], audience);
    }

    /// <summary>The control: scopes one resource defines reach that one alone, as before.</summary>
    [Fact]
    public async Task Scopes_one_resource_defines_reach_that_resource_alone()
    {
        var audience = ClientCredentialsGrant.Audience(await ThreeAsync(), Build.Scopes("docs:read"));

        Assert.Equal([Build.Resource], audience);
    }

    /// <summary>
    /// A scope no resource defines is not evidence: beside a defined one it changes nothing.
    /// </summary>
    [Fact]
    public async Task A_scope_no_resource_defines_is_not_counted()
    {
        var audience = ClientCredentialsGrant.Audience(
            await ThreeAsync(), Build.Scopes("openid docs:read users:read"));

        Assert.Equal([Build.Resource, Build.OtherResource], audience);
    }

    /// <summary>
    /// Scopes no resource defines at all still reach every resource, which is unchanged on purpose.
    /// </summary>
    /// <remarks>
    /// A registry declaring nothing about these scopes is one this derivation cannot reason about,
    /// and narrowing to nothing there would refuse requests that work today.
    /// </remarks>
    [Fact]
    public async Task Scopes_no_resource_defines_still_reach_every_resource()
    {
        var audience = ClientCredentialsGrant.Audience(await ThreeAsync(), Build.Scopes("openid"));

        Assert.Equal([Build.Resource, Build.OtherResource, ShellResource], audience);
    }

    /// <summary>
    /// Two resources that both define every scope stay ambiguous, so the request must still name
    /// one; the narrowing removes only the resource that defines none.
    /// </summary>
    [Fact]
    public async Task Two_resources_defining_every_scope_are_both_in_reach_and_the_third_is_not()
    {
        var registered = await new TestResourceRegistry()
            .Add(Build.Resource, "mcp:tools")
            .Add(Build.OtherResource, "mcp:tools")
            .Add(ShellResource, "shell:exec")
            .AllAsync(CancellationToken.None);

        var audience = ClientCredentialsGrant.Audience(registered, Build.Scopes("mcp:tools"));

        Assert.Equal([Build.Resource, Build.OtherResource], audience);
    }
}
