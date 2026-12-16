using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.AuthorizationServer.Endpoints;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// A service client belongs to an account marked a service, and only to one.
/// </summary>
/// <remarks>
/// <para>
/// <b>What this pins, measured 2026-12-08 on a deployment.</b> An account created as a person was
/// given a service client. The client's tokens carry <c>principal_kind</c> only when the owner's kind
/// is a service, so a resource server that provisions on that claim did not see a machine and
/// provisioned an ordinary user for it the first time the token arrived. Nothing refused the
/// combination, because creating the client never looked at the kind.
/// </para>
/// <para>
/// The decision is to refuse it where the client is created, with a code that says which rule
/// refused, rather than to mark the account a service as a side effect: a client may act as a
/// person's own account, and changing what every token of a person says as a by-product of issuing
/// a secret is a change nobody asked for.
/// </para>
/// </remarks>
public sealed partial class ServiceAccountEndToEndTests
{
    private static Task<HttpResponseMessage> PostServiceAccountAsync(FlowFixture server) =>
        server.Client.PostAsJsonAsync(
            $"/admin/users/{Handle}/service-account", new CreateServiceAccountRequest([Scope]));

    [Fact]
    public async Task A_person_account_is_refused_a_service_client_and_none_is_stored()
    {
        await using var server = await StartAsync();
        await CreateAccountAsync(server, kind: "person");

        var response = await PostServiceAccountAsync(server);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("account_not_service", body.GetProperty("error").GetString());

        // Says what refused and what would fix it, because a bare 409 reads as a conflict with
        // something that is not there.
        var description = body.GetProperty("error_description").GetString()!;
        Assert.Contains("person", description, StringComparison.Ordinal);
        Assert.Contains("kind", description, StringComparison.Ordinal);

        var account = await server.Services.GetRequiredService<Boltway.AuthorizationServer.Abstractions.Users.IUserStore>()
            .FindByUsernameAsync(Boltway.OAuth.Primitives.Ids.RealmId.Default, Handle, CancellationToken.None);
        Assert.NotNull(account);

        var clients = server.Services.GetRequiredService<IClientStore>();
        Assert.Null(await clients.FindByOwnerAsync(account!.Subject, CancellationToken.None));

        var audit = await server.Client.GetFromJsonAsync<JsonElement>("/admin/audit");
        var refused = audit.EnumerateArray().First(e => e.GetProperty("action").GetString() == "client.create");
        Assert.Equal("refused", refused.GetProperty("outcome").GetString());
    }

    /// <summary>Control: the same call for an account created as a service is accepted.</summary>
    [Fact]
    public async Task An_account_created_as_a_service_is_given_a_client()
    {
        await using var server = await StartAsync();
        await CreateAccountAsync(server);

        var response = await PostServiceAccountAsync(server);

        await ShouldBeAsync(response, HttpStatusCode.Created);
    }

    /// <summary>Control: marking an existing person a service is the way in, and it works.</summary>
    [Fact]
    public async Task A_person_marked_a_service_afterwards_is_given_a_client()
    {
        await using var server = await StartAsync();
        await CreateAccountAsync(server, kind: "person");

        var refused = await PostServiceAccountAsync(server);
        Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);

        var marked = await server.Client.PatchAsJsonAsync($"/admin/users/{Handle}", new { kind = "service" });
        await ShouldBeAsync(marked, HttpStatusCode.OK);

        var response = await PostServiceAccountAsync(server);

        await ShouldBeAsync(response, HttpStatusCode.Created);
    }

    /// <summary>
    /// The refusal is for creating a client, not for holding one: a client that already exists for
    /// an account later marked a person can still have its secret replaced. Refusing that would leave
    /// a leaked secret with no remedy but deleting the client.
    /// </summary>
    [Fact]
    public async Task An_existing_client_of_a_person_can_still_be_rotated()
    {
        await using var server = await StartAsync();
        await CreateAccountAsync(server);
        var (clientId, firstSecret) = await CreateServiceAccountAsync(server);

        var marked = await server.Client.PatchAsJsonAsync($"/admin/users/{Handle}", new { kind = "person" });
        await ShouldBeAsync(marked, HttpStatusCode.OK);

        var (sameId, secondSecret) = await CreateServiceAccountAsync(server);

        Assert.Equal(clientId, sameId);
        Assert.NotEqual(firstSecret, secondSecret);
    }
}
