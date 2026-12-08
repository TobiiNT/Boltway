using System.Net;
using Boltway.OAuth.Primitives.Ids;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// <c>/userinfo</c> says the account's display name when it has one.
/// </summary>
public sealed partial class UserInfoSurfaceTests
{
    /// <summary>The name is released beside the handle, with no scope of its own.</summary>
    /// <remarks>
    /// Ungated for the reason <c>preferred_username</c> is: it is what a client needs to show the
    /// person at all, and the access token already carries it unscoped, so gating it here would make
    /// the two surfaces disagree about the same account.
    /// </remarks>
    [Fact]
    public async Task A_named_account_is_answered_with_its_name()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        await SeedAsync(world);
        await world.Users.SetDisplayNameAsync(
            SubjectId.FromStorage(Mine), "Ada Lovelace", CancellationToken.None);
        SignedIn(scopes: "openid");

        using var response = await fixture.Client.GetAsync(new Uri("/userinfo", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Ada Lovelace", (await BodyAsync(response)).GetProperty("name").GetString());
    }

    /// <summary>An account nobody named gets no <c>name</c>, not an empty one.</summary>
    [Fact]
    public async Task An_unnamed_account_is_answered_without_a_name()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        await SeedAsync(world);
        SignedIn(scopes: "openid");

        var body = await BodyAsync(await fixture.Client.GetAsync(new Uri("/userinfo", UriKind.Relative)));

        Assert.False(body.TryGetProperty("name", out _));
        Assert.Equal("ada", body.GetProperty("preferred_username").GetString());
    }

    /// <summary>The name is the one the directory holds now, not the one a token was issued with.</summary>
    [Fact]
    public async Task The_name_is_the_one_the_directory_holds_now()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        await SeedAsync(world);
        SignedIn(scopes: "openid");

        await world.Users.SetDisplayNameAsync(SubjectId.FromStorage(Mine), "Ada", CancellationToken.None);
        Assert.Equal(
            "Ada",
            (await BodyAsync(await fixture.Client.GetAsync(new Uri("/userinfo", UriKind.Relative))))
                .GetProperty("name").GetString());

        await world.Users.SetDisplayNameAsync(SubjectId.FromStorage(Mine), null, CancellationToken.None);
        Assert.False(
            (await BodyAsync(await fixture.Client.GetAsync(new Uri("/userinfo", UriKind.Relative))))
                .TryGetProperty("name", out _));
    }
}
