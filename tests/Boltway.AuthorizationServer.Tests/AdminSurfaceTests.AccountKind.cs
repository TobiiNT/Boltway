using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Boltway.AuthorizationServer.Administration;
using Boltway.AuthorizationServer.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// Marking an account a service, through the path that waits for a person: a proposal.
/// </summary>
/// <remarks>
/// The kind decides what every resource server provisions for the account, and a service client is
/// now refused for an account that is not marked one, so the change has to be askable from the
/// surface an agent reaches and decidable from the console. The PATCH that sets it directly stays,
/// for the callers that already hold <c>users:write</c> as a person.
/// </remarks>
public sealed partial class AdminSurfaceTests
{
    private static JsonObject KindPayload(string kind) => new() { ["kind"] = kind };

    private static async Task<string> KindOfAsync(FlowFixture fixture, string handle)
    {
        SignedInAs("Bearer", AdminScopes.Read);
        var read = await fixture.Client.GetFromJsonAsync<JsonElement>(new Uri($"/admin/users/{handle}", UriKind.Relative));

        return read.GetProperty("kind").GetString()!;
    }

    private static async Task<AdminProposalException> RefusedProposalAsync(
        FlowFixture fixture, string action, string target, JsonObject? payload)
    {
        await using var scope = fixture.Services.CreateAsyncScope();
        var proposals = scope.ServiceProvider.GetRequiredService<AdminProposals>();

        return await Assert.ThrowsAsync<AdminProposalException>(() => proposals.ProposeAsync(
            new Actor(ActorKind.Client, Boltway.OAuth.Primitives.Ids.SubjectId.FromStorage("01J8XKQ7M3N4P5R6S7T8V9W0AD")) { Client = AgentClient },
            Boltway.OAuth.Primitives.Ids.RealmId.Default,
            action,
            target,
            payload,
            CancellationToken.None));
    }

    /// <summary>Nothing changes when it is asked for, and the approval makes the change and audits it.</summary>
    [Fact]
    public async Task A_kind_proposal_waits_and_an_approval_marks_the_account()
    {
        await using var fixture = await StartAsync();
        await SeedProtectedAsync(fixture);

        var id = await ProposeAsync(fixture, AdminProposalActions.AccountKind, "worker", KindPayload("service"));
        Assert.Equal("person", await KindOfAsync(fixture, "worker"));

        SignedInAs("Bearer", AdminScopes.Write, client: "admin-console");
        var approved = await DecideAsync(fixture, id, "approve");
        Assert.Equal(HttpStatusCode.OK, approved.StatusCode);

        Assert.Equal("service", await KindOfAsync(fixture, "worker"));

        SignedInAs("Bearer", AdminScopes.Read);
        var audit = await fixture.Client.GetFromJsonAsync<JsonElement>(new Uri("/admin/audit?handle=worker", UriKind.Relative));
        var entry = audit.EnumerateArray().First(e => e.GetProperty("action").GetString() == "user.kind");
        Assert.Equal("succeeded", entry.GetProperty("outcome").GetString());
        Assert.Equal("kind=service", entry.GetProperty("detail").GetString());
    }

    /// <summary>The client that asked cannot approve it: the same rule as every other proposal.</summary>
    [Fact]
    public async Task The_client_that_asked_for_a_kind_change_cannot_approve_it()
    {
        await using var fixture = await StartAsync();
        await SeedProtectedAsync(fixture);
        var id = await ProposeAsync(fixture, AdminProposalActions.AccountKind, "worker", KindPayload("service"));

        SignedInAs("Bearer", AdminScopes.Write, client: AgentClient);
        var response = await DecideAsync(fixture, id, "approve");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("person", await KindOfAsync(fixture, "worker"));
    }

    [Theory]
    [InlineData("nobody", "service", "not_found")]
    [InlineData("worker", "person", "no_change")]
    [InlineData("worker", "robot", "invalid_request")]
    [InlineData("worker", "Service", "invalid_request")]
    public async Task A_kind_proposal_that_could_never_succeed_is_refused_when_made(
        string target, string kind, string code)
    {
        await using var fixture = await StartAsync();
        await SeedProtectedAsync(fixture);

        var refused = await RefusedProposalAsync(fixture, AdminProposalActions.AccountKind, target, KindPayload(kind));

        Assert.Equal(code, refused.Code);
    }

    [Fact]
    public async Task A_kind_proposal_without_a_kind_is_refused()
    {
        await using var fixture = await StartAsync();
        await SeedProtectedAsync(fixture);

        var refused = await RefusedProposalAsync(fixture, AdminProposalActions.AccountKind, "worker", payload: null);

        Assert.Equal("invalid_request", refused.Code);
    }

    /// <summary>
    /// A service client for a person is asked for and refused in the same place it would be refused
    /// when approved, so nobody approves a proposal that was never going to work.
    /// </summary>
    [Fact]
    public async Task A_service_client_proposal_for_a_person_is_refused_when_made()
    {
        await using var fixture = await StartAsync();
        await SeedProtectedAsync(fixture);

        var refused = await RefusedProposalAsync(
            fixture,
            AdminProposalActions.ServiceAccountIssue,
            "worker",
            new() { ["scopes"] = new JsonArray(AdminScopes.Read) });

        Assert.Equal("account_not_service", refused.Code);
    }

    /// <summary>Control: the same proposal for an account marked a service is accepted.</summary>
    [Fact]
    public async Task A_service_client_proposal_for_a_service_is_accepted()
    {
        await using var fixture = await StartAsync();
        await SeedProtectedAsync(fixture);

        SignedInAs("Bearer", AdminScopes.Write);
        var marked = await PatchAsync(fixture, "worker", new { kind = "service" });
        Assert.Equal(HttpStatusCode.OK, marked.StatusCode);

        var id = await ProposeAsync(
            fixture,
            AdminProposalActions.ServiceAccountIssue,
            "worker",
            new() { ["scopes"] = new JsonArray(AdminScopes.Read) });

        Assert.False(string.IsNullOrEmpty(id));
    }
}
