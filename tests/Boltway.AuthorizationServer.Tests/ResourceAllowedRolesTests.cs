using Boltway.AuthorizationServer.Resources;
using Boltway.OAuth.Primitives.Scopes;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// <see cref="ConfiguredResourceRegistry.Create(IReadOnlyDictionary{string, ValueTuple{string, ScopeSet}}, bool, string?, IReadOnlyDictionary{string, IReadOnlyList{string}}?)"/>
/// carrying a resource's role list into its registration, and refusing the lists that would protect
/// nothing or admit nobody. X-43.
/// </summary>
public sealed class ResourceAllowedRolesTests
{
    private static Dictionary<string, (string Name, ScopeSet Scopes)> Resources()
    {
        _ = ScopeSet.TryParse("mcp:tools", out var scopes, out _);

        return new(StringComparer.Ordinal)
        {
            [Build.Resource] = ("Gated", scopes),
            [Build.OtherResource] = ("Open", scopes),
        };
    }

    private static ConfiguredResourceRegistry Create(Dictionary<string, IReadOnlyList<string>> roles) =>
        ConfiguredResourceRegistry.Create(Resources(), requireResourceParameter: true, oidcResource: null, roles);

    /// <summary>The list reaches the named resource and no other.</summary>
    [Fact]
    public async Task A_list_reaches_its_resource_and_no_other()
    {
        var registry = Create(new(StringComparer.Ordinal) { [Build.Resource] = ["staff"] });

        var all = await registry.AllAsync(CancellationToken.None);

        Assert.Equal(["staff"], all.Single(r => r.Resource.Canonical == Build.Resource).AllowedRoles!);
        Assert.Null(all.Single(r => r.Resource.Canonical == Build.OtherResource).AllowedRoles);
    }

    /// <summary>The overload without the parameter leaves every resource open, as it always did.</summary>
    [Fact]
    public async Task The_existing_overload_restricts_nothing()
    {
        var registry = ConfiguredResourceRegistry.Create(Resources());

        Assert.All(await registry.AllAsync(CancellationToken.None), r => Assert.Null(r.AllowedRoles));
    }

    /// <summary>
    /// A list keyed by a resource that is not registered is refused: it would protect nothing,
    /// silently, and the likeliest cause is the same identifier spelled two ways.
    /// </summary>
    [Fact]
    public void A_list_for_an_unregistered_resource_is_refused()
    {
        var error = Assert.Throws<ArgumentException>(() => Create(new(StringComparer.Ordinal)
        {
            [Build.Resource + "/"] = ["staff"],
        }));

        Assert.Contains("not a registered resource", error.Message, StringComparison.Ordinal);
    }

    /// <summary>An empty list is refused at startup rather than admitting nobody at request time.</summary>
    [Fact]
    public void An_empty_list_is_refused()
    {
        var error = Assert.Throws<ArgumentException>(
            () => Create(new(StringComparer.Ordinal) { [Build.Resource] = [] }));

        Assert.Contains("admits no account", error.Message, StringComparison.Ordinal);
    }

    /// <summary>A blank role id is refused: no account can hold it.</summary>
    [Fact]
    public void A_blank_role_id_is_refused()
    {
        Assert.Throws<ArgumentException>(
            () => Create(new(StringComparer.Ordinal) { [Build.Resource] = ["staff", ""] }));
    }
}
