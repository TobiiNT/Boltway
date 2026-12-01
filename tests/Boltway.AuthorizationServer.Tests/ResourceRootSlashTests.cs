using Boltway.AuthorizationServer.Authorize;
using Boltway.AuthorizationServer.Requests;
using Boltway.AuthorizationServer.Resources;
using Boltway.AuthorizationServer.Token;
using Boltway.OAuth.Primitives.Errors;
using Boltway.OAuth.Primitives.Ids;
using Boltway.OAuth.Primitives.Scopes;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// A resource registered at an origin with no path answers a request for that origin followed by a
/// single <c>/</c>.
/// </summary>
/// <remarks>
/// <para>
/// RFC 3986 §6.2.3: for http and https an empty path and <c>/</c> are the same resource. A client
/// was observed sending <c>https://host/</c> for a resource whose protected-resource metadata says
/// <c>https://host</c>; the registration is refused if it carries the slash, so without this the
/// two can never meet and every sign-in from that client dies on <c>invalid_target</c>.
/// </para>
/// <para>
/// Only the root. <c>https://host/mcp/</c> and <c>https://host/mcp</c> are different resources by the
/// same RFC, and a query keeps its <c>/</c> as written - the controls below hold that line.
/// </para>
/// </remarks>
public sealed class ResourceRootSlashTests
{
    private const string Origin = "https://resource.example";

    private static ConfiguredResourceRegistry Registry() =>
        ConfiguredResourceRegistry.Create(
            new Dictionary<string, (string Name, ScopeSet Scopes)>(StringComparer.Ordinal)
            {
                [Origin] = ("Origin resource", Scopes("mcp:tools")),
                [Build.Resource] = ("Path resource", Scopes("mcp:tools")),
            });

    private static ScopeSet Scopes(string value)
    {
        _ = ScopeSet.TryParse(value, out var scopes, out _);
        return scopes;
    }

    private static async Task<AuthorizeOutcome> AuthorizeAsync(string resource)
    {
        var request = Build.ValidRequest();
        request["resource"] = [resource];
        return await Build.Pipeline(resources: Registry())
            .ValidateAsync(Build.Context(request), CancellationToken.None);
    }

    private static ValueTask<NarrowedResource> NarrowAsync(string requested, params string[] permitted) =>
        ResourceNarrowing.ResolveAsync(
            new OAuthParameters(new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
            {
                ["resource"] = [requested],
            }),
            permitted,
            Build.Client(),
            Registry(),
            CancellationToken.None);

    [Fact]
    public async Task Authorize_resolves_the_root_slash_to_the_origin_registration()
    {
        var outcome = await AuthorizeAsync(Origin + "/");

        var validated = Assert.IsType<AuthorizeOutcome.Validated>(outcome);
        Assert.Equal(Origin, Assert.Single(validated.Context.Resources).Canonical);
    }

    [Fact]
    public async Task Authorize_still_resolves_the_origin_as_written()
    {
        var outcome = await AuthorizeAsync(Origin);

        var validated = Assert.IsType<AuthorizeOutcome.Validated>(outcome);
        Assert.Equal(Origin, Assert.Single(validated.Context.Resources).Canonical);
    }

    [Theory]
    [InlineData("https://mcp.example.com/mcp/")]
    [InlineData("https://resource.example//")]
    [InlineData("https://resource.example/?x=1")]
    public async Task Authorize_does_not_stretch_past_the_root(string resource)
    {
        var outcome = await AuthorizeAsync(resource);

        var redirect = Assert.IsType<AuthorizeOutcome.Redirect>(outcome);
        Assert.Equal(OAuthErrorCode.InvalidTarget, redirect.Error.Code);
    }

    [Fact]
    public async Task Token_narrowing_accepts_the_root_slash_against_a_grant_for_the_origin()
    {
        var narrowed = await NarrowAsync(Origin + "/", Origin);

        Assert.Null(narrowed.Error);
        Assert.Equal(Origin, narrowed.Resource!.Canonical);
    }

    [Fact]
    public async Task Token_narrowing_still_refuses_a_resource_outside_the_grant()
    {
        var narrowed = await NarrowAsync(Origin + "/", Build.Resource);

        Assert.NotNull(narrowed.Error);
        Assert.Null(narrowed.Resource);
    }

    [Theory]
    [InlineData("https://resource.example/", "https://resource.example")]
    [InlineData("https://resource.example", "https://resource.example")]
    [InlineData("https://resource.example/mcp/", "https://resource.example/mcp/")]
    [InlineData("https://resource.example/?x=1", "https://resource.example/?x=1")]
    [InlineData("https://resource.example//", "https://resource.example//")]
    public void A_parsed_request_drops_only_a_lone_root_slash(string raw, string expected)
    {
        Assert.True(RequestedResource.TryParse(raw, out var parsed));
        Assert.Equal(expected, parsed.Value);
    }
}
