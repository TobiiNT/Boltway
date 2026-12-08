using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// The <c>name</c> claim in the token a service account obtains through <c>client_credentials</c>.
/// </summary>
/// <remarks>
/// The browser half is <see cref="DisplayNameClaimTests"/>. A service account's token is minted by
/// the same issuer from the same account record, so a service that an administrator named is named in
/// every token it obtains - which is what lets a resource server show "Nightly import" rather than a
/// handle in the audit trail of what it did.
/// </remarks>
public sealed partial class ServiceAccountEndToEndTests
{
    [Fact]
    public async Task A_named_service_account_says_its_name_in_its_token()
    {
        await using var server = await StartAsync(subjectClaims: true);
        await CreateAccountAsync(server);

        var (clientId, secret) = await CreateServiceAccountAsync(server);

        var named = await server.Client.PatchAsJsonAsync(
            $"/admin/users/{Handle}", new { kind = "service", display_name = "Nightly import" });

        await ShouldBeAsync(named, HttpStatusCode.OK);

        using var token = await TokenAsync(server, clientId, secret);

        var payload = await PayloadAsync(token);

        Assert.Equal("Nightly import", payload.GetProperty("name").GetString());

        // Beside the handle and the kind, never instead of them: the name identifies nobody.
        Assert.Equal(Handle, payload.GetProperty("preferred_username").GetString());
        Assert.Equal("service", payload.GetProperty("principal_kind").GetString());
    }

    /// <summary>An account nobody named has no <c>name</c> claim, rather than an empty one.</summary>
    [Fact]
    public async Task An_unnamed_service_account_has_no_name_claim()
    {
        await using var server = await StartAsync(subjectClaims: true);
        await CreateAccountAsync(server);

        var (clientId, secret) = await CreateServiceAccountAsync(server);

        using var token = await TokenAsync(server, clientId, secret);

        var payload = await PayloadAsync(token);

        Assert.False(payload.TryGetProperty("name", out _));
        Assert.Equal(Handle, payload.GetProperty("preferred_username").GetString());
    }

    /// <summary>A name taken away is gone from the next token, with nothing to revoke.</summary>
    [Fact]
    public async Task A_cleared_name_is_gone_from_the_next_token()
    {
        await using var server = await StartAsync(subjectClaims: true);
        await CreateAccountAsync(server);

        var (clientId, secret) = await CreateServiceAccountAsync(server);

        await ShouldBeAsync(
            await server.Client.PatchAsJsonAsync($"/admin/users/{Handle}", new { display_name = "Nightly import" }),
            HttpStatusCode.OK);

        using (var first = await TokenAsync(server, clientId, secret))
        {
            Assert.Equal("Nightly import", (await PayloadAsync(first)).GetProperty("name").GetString());
        }

        await ShouldBeAsync(
            await server.Client.PatchAsJsonAsync($"/admin/users/{Handle}", new { display_name = "" }),
            HttpStatusCode.OK);

        using var second = await TokenAsync(server, clientId, secret);

        Assert.False((await PayloadAsync(second)).TryGetProperty("name", out _));
    }
}
