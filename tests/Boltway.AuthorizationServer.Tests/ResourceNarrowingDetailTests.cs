using Boltway.AuthorizationServer.Requests;
using Boltway.AuthorizationServer.Resources;
using Boltway.AuthorizationServer.Token;
using Boltway.OAuth.Primitives.Diagnostics;
using Boltway.OAuth.Primitives.Scopes;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// Every <c>invalid_target</c> the token endpoint logs names the client it refused.
/// </summary>
/// <remarks>
/// The refusal of a resource the grant does not cover logged what was asked and what the grant
/// covers, and not who asked. Measured 2026-12-04 on one deployment: 161 such lines in three days
/// from one client that refreshes with a path under the resource it was granted, and nothing in the
/// line, its trace or the SQL logged beside it (parameters are masked) said which client that was.
/// The registry's own refusal two methods down already carried <c>client_id=</c>; these three now
/// match it. The client id is not secret, and the detail never reaches the wire (X-23).
/// </remarks>
public sealed class ResourceNarrowingDetailTests
{
    private const string ClientId = "https://client.example/oauth/metadata.json";
    private const string Granted = "https://resource.example";

    private static ConfiguredResourceRegistry Registry()
    {
        _ = ScopeSet.TryParse("mcp:tools", out var scopes, out _);
        return ConfiguredResourceRegistry.Create(
            new Dictionary<string, (string Name, ScopeSet Scopes)>(StringComparer.Ordinal)
            {
                [Granted] = ("Resource", scopes),
            });
    }

    private static async Task<Rejection> RefusedAsync(string[] requested, params string[] permitted)
    {
        var narrowed = await ResourceNarrowing.ResolveAsync(
            new OAuthParameters(new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
            {
                ["resource"] = requested,
            }),
            permitted,
            Build.Client(ClientId),
            Registry(),
            CancellationToken.None);

        Assert.Null(narrowed.Resource);
        return Assert.IsType<GrantOutcome.Failed>(narrowed.Error).Rejection;
    }

    [Fact]
    public async Task A_resource_outside_the_grant_names_the_client()
    {
        var rejection = await RefusedAsync([Granted + "/mcp"], Granted);

        Assert.Equal(ReasonCode.ResourceUnavailable, rejection.Reason);
        Assert.Contains($"client_id={ClientId}", rejection.PrivateDetail, StringComparison.Ordinal);
        Assert.Contains($"requested={Granted}/mcp", rejection.PrivateDetail, StringComparison.Ordinal);
        Assert.Contains($"grant covers {Granted}", rejection.PrivateDetail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task More_than_one_resource_names_the_client()
    {
        var rejection = await RefusedAsync([Granted, Granted + "/other"], Granted);

        Assert.Equal(ReasonCode.ResourceTooMany, rejection.Reason);
        Assert.Contains($"client_id={ClientId}", rejection.PrivateDetail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task No_resource_on_a_grant_of_several_names_the_client()
    {
        var rejection = await RefusedAsync([], Granted, "https://second.example");

        Assert.Equal(ReasonCode.ResourceDefaultUnavailable, rejection.Reason);
        Assert.Contains($"client_id={ClientId}", rejection.PrivateDetail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_resource_inside_the_grant_is_still_served()
    {
        // Control: the detail changes, the decision does not.
        var narrowed = await ResourceNarrowing.ResolveAsync(
            new OAuthParameters(new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
            {
                ["resource"] = [Granted],
            }),
            [Granted],
            Build.Client(ClientId),
            Registry(),
            CancellationToken.None);

        Assert.Null(narrowed.Error);
        Assert.Equal(Granted, narrowed.Resource!.Canonical);
    }
}
