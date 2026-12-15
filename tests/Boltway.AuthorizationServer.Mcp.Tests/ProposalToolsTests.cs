using System.Text.Json;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Administration;
using Boltway.OAuth.Primitives.Ids;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using static Boltway.AuthorizationServer.Mcp.Tests.AdminMcpHost;

namespace Boltway.AuthorizationServer.Mcp.Tests;

/// <summary>
/// The third tier: changes that raise a privilege or mint a credential, which this surface can only ask
/// for. Nothing here carries a change out, and no tool approves one.
/// </summary>
public sealed class ProposalToolsTests : IAsyncLifetime
{
    private const string Write = "users:read users:write";

    private AdminMcpHost _host = null!;

    public async Task InitializeAsync()
    {
        _host = await StartAsync(o => o.ProtectedRoles.Add("operator"));

        var roles = _host.Services.GetRequiredService<IRoleStore>();
        foreach (var id in new[] { "operator", "member" })
        {
            await roles.StoreAsync(new RoleDefinition(id, id, []), CancellationToken.None);
        }

        var admin = _host.Services.GetRequiredService<UserAdministration>();
        await admin.CreateAsync(Actor.Cli, RealmId.Default, "grace", null, "member", CancellationToken.None);
        await admin.CreateAsync(Actor.Cli, RealmId.Default, "robot", null, "member", AccountKind.Service, CancellationToken.None);
    }

    public async Task DisposeAsync() => await _host.DisposeAsync();

    private Task<JsonElement> CallAsync(string tool, string arguments, string? token = null) =>
        _host.CallAsync(tool, arguments, token ?? AdminMcpHost.Token(Write));

    [Fact]
    public async Task The_write_scope_lists_the_proposal_tools_and_no_tool_approves()
    {
        var names = await _host.ToolNamesAsync(AdminMcpHost.Token(Write));

        Assert.Contains("admin_propose_role_grant", names);
        Assert.Contains("admin_propose_role_revoke", names);
        Assert.Contains("admin_propose_role_permissions", names);
        Assert.Contains("admin_propose_service_account_issue", names);
        Assert.Contains("admin_propose_account_create", names);
        Assert.Contains("admin_propose_account_kind", names);
        Assert.Contains("admin_propose_password_reset", names);
        Assert.Contains("admin_propose_anonymise", names);
        Assert.Contains("admin_proposal_list", names);
        Assert.Contains("admin_proposal_get", names);

        // The whole point: this surface asks, and a person decides somewhere it cannot reach.
        Assert.DoesNotContain(names, n => n.Contains("approve", StringComparison.Ordinal)
            || n.Contains("reject", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_read_scope_sees_proposals_but_cannot_make_one()
    {
        var names = await _host.ToolNamesAsync(AdminMcpHost.Token("users:read"));

        Assert.Contains("admin_proposal_list", names);
        Assert.DoesNotContain(names, n => n.StartsWith("admin_propose_", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Proposing_a_protected_role_changes_nothing_and_waits()
    {
        var proposal = Structured(await CallAsync(
            "admin_propose_role_grant", """{"handle":"grace","role":"operator"}"""));

        Assert.Equal("pending", proposal.GetProperty("status").GetString());
        Assert.Equal("role.grant", proposal.GetProperty("action").GetString());
        Assert.False(string.IsNullOrEmpty(proposal.GetProperty("id").GetString()));

        var grace = Structured(await CallAsync("admin_user_get", """{"handle":"grace"}"""));
        Assert.Equal(["member"], grace.GetProperty("role").EnumerateArray().Select(r => r.GetString()));
    }

    [Fact]
    public async Task A_credential_proposal_carries_no_secret_and_is_listed()
    {
        var raw = Structured(await CallAsync(
            "admin_propose_service_account_issue", """{"handle":"robot","scopes":["users:read"]}"""));
        var id = raw.GetProperty("id").GetString();

        var listed = Structured(await CallAsync("admin_proposal_list", "{}", AdminMcpHost.Token("users:read")))
            .GetProperty("proposals").EnumerateArray().ToList();

        var only = Assert.Single(listed);
        Assert.Equal(id, only.GetProperty("id").GetString());
        Assert.DoesNotContain("bw_cs_", only.GetRawText(), StringComparison.Ordinal);

        var read = Structured(await CallAsync("admin_proposal_get", $$"""{"id":"{{id}}"}""", AdminMcpHost.Token("users:read")));
        Assert.Equal("pending", read.GetProperty("status").GetString());
    }

    [Fact]
    public async Task Proposing_a_kind_changes_nothing_and_waits()
    {
        var proposal = Structured(await CallAsync(
            "admin_propose_account_kind", """{"handle":"grace","kind":"service"}"""));

        Assert.Equal("pending", proposal.GetProperty("status").GetString());
        Assert.Equal("account.kind", proposal.GetProperty("action").GetString());

        var grace = Structured(await CallAsync("admin_user_get", """{"handle":"grace"}"""));
        Assert.Equal("person", grace.GetProperty("kind").GetString());
    }

    [Theory]
    [InlineData("""{"handle":"nobody","kind":"service"}""", "not_found")]
    [InlineData("""{"handle":"grace","kind":"person"}""", "no_change")]
    [InlineData("""{"handle":"grace","kind":"robot"}""", "invalid_request")]
    public async Task A_kind_proposal_that_could_never_succeed_is_refused_by_name(string arguments, string code)
    {
        var result = await CallAsync("admin_propose_account_kind", arguments);

        Assert.True(IsError(result));
        Assert.Contains(code, Text(result), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_proposal_about_nobody_is_refused_by_name()
    {
        var result = await CallAsync("admin_propose_password_reset", """{"handle":"nobody"}""");

        Assert.True(IsError(result));
        Assert.Contains("not_found", Text(result), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_proposal_naming_an_undefined_role_is_refused()
    {
        var result = await CallAsync("admin_propose_role_grant", """{"handle":"grace","role":"nonesuch"}""");

        Assert.True(IsError(result));
        Assert.Contains("no_such_role", Text(result), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Creating_an_account_that_exists_is_refused()
    {
        var result = await CallAsync("admin_propose_account_create", """{"handle":"grace"}""");

        Assert.True(IsError(result));
        Assert.Contains("handle_taken", Text(result), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Proposing_is_in_the_audit_trail_with_who_asked()
    {
        Structured(await CallAsync("admin_propose_password_reset", """{"handle":"grace"}"""));

        var entries = Structured(await CallAsync("admin_audit_read", """{"handle":"grace"}"""))
            .GetProperty("entries").EnumerateArray().ToList();

        Assert.Contains(entries, e => e.GetProperty("action").GetString() == "proposal.create"
            && e.GetProperty("actor_subject").GetString() == "01J8XKQ7M3N4P5R6S7T8V9W0AD");
    }
}
