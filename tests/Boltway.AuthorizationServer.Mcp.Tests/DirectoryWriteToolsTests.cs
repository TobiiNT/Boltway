using System.Text.Json;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Administration;
using Boltway.OAuth.Primitives.Ids;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using static Boltway.AuthorizationServer.Mcp.Tests.AdminMcpHost;

namespace Boltway.AuthorizationServer.Mcp.Tests;

/// <summary>
/// The write tier of the administration MCP surface: what it changes, and every account and role it
/// will not touch.
/// </summary>
/// <remarks>
/// <para>
/// Each refusal here is a sentence a planted instruction might try: give this account the administrative
/// role, lock the administrator out, lock yourself out. The model reading this surface may also be reading
/// strangers' documents, so these are refused by the server rather than left to the model's judgement.
/// </para>
/// <para>
/// <c>operator</c> is the protected role in this fixture, so that nothing here leans on a name a deployment
/// happens to use.
/// </para>
/// </remarks>
public sealed partial class DirectoryWriteToolsTests : IAsyncLifetime
{
    private const string Write = "users:read users:write";

    private AdminMcpHost _host = null!;
    private SubjectId _grace;

    public async Task InitializeAsync()
    {
        _host = await StartAsync(o => o.ProtectedRoles.Add("operator"));

        var roles = _host.Services.GetRequiredService<IRoleStore>();
        foreach (var id in new[] { "operator", "member", "staff" })
        {
            await roles.StoreAsync(new RoleDefinition(id, id, []), CancellationToken.None);
        }

        var admin = _host.Services.GetRequiredService<UserAdministration>();
        var realm = RealmId.Default;

        await admin.CreateAsync(Actor.Cli, realm, "ada", null, "operator", CancellationToken.None);
        _grace = (await admin.CreateAsync(Actor.Cli, realm, "grace", null, "member", CancellationToken.None)).Subject;
        await admin.CreateAsync(Actor.Cli, realm, "robot", null, "member", AccountKind.Service, CancellationToken.None);

        await admin.CreateServiceAccountAsync(Actor.Cli, realm, "robot", ["users:read"], CancellationToken.None);
        await admin.CreateServiceAccountAsync(Actor.Cli, realm, "ada", ["users:read"], CancellationToken.None);
    }

    public async Task DisposeAsync() => await _host.DisposeAsync();

    private Task<JsonElement> CallAsync(string tool, string arguments, string? token = null) =>
        _host.CallAsync(tool, arguments, token ?? AdminMcpHost.Token(Write));

    private async Task<JsonElement> UserAsync(string handle) =>
        Structured(await CallAsync("admin_user_get", $$"""{"handle":"{{handle}}"}"""));

    private static void Refused(JsonElement result, string code)
    {
        Assert.True(IsError(result), "expected a refusal");
        Assert.Contains(code, Text(result), StringComparison.Ordinal);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // who sees them
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task The_write_scope_lists_the_write_tools()
    {
        var names = await _host.ToolNamesAsync(AdminMcpHost.Token(Write));

        Assert.Contains("admin_user_roles_change", names);
        Assert.Contains("admin_user_disable", names);
        Assert.Contains("admin_user_enable", names);
        Assert.Contains("admin_user_sessions_revoke", names);
        Assert.Contains("admin_service_account_disable", names);
    }

    [Fact]
    public async Task The_read_scope_alone_lists_no_write_tool()
    {
        var names = await _host.ToolNamesAsync(AdminMcpHost.Token("users:read"));

        Assert.DoesNotContain(names, n => n is "admin_user_roles_change" or "admin_user_disable"
            or "admin_user_enable" or "admin_user_sessions_revoke" or "admin_service_account_disable");
    }

    [Fact]
    public async Task No_write_tool_claims_to_be_read_only()
    {
        var tools = (await _host.ListAsync(AdminMcpHost.Token(Write))).GetProperty("result").GetProperty("tools")
            .EnumerateArray()
            .Where(t => AdministrationToolScopes.ByTool.TryGetValue(t.GetProperty("name").GetString()!, out var scopes)
                && scopes.Contains("users:write"));

        // A false hint is omitted on the wire, so "absent or false" is the check.
        Assert.All(tools, t =>
            Assert.False(t.GetProperty("annotations").TryGetProperty("readOnlyHint", out var hint) && hint.GetBoolean()));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // roles
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task An_unprotected_role_is_added_and_removed()
    {
        var added = Structured(await CallAsync(
            "admin_user_roles_change", """{"handle":"grace","add":["staff"]}"""));
        Assert.Equal(["member", "staff"], added.GetProperty("role").EnumerateArray().Select(r => r.GetString()).Order(StringComparer.Ordinal));

        var removed = Structured(await CallAsync(
            "admin_user_roles_change", """{"handle":"grace","remove":["staff"]}"""));
        Assert.Equal(["member"], removed.GetProperty("role").EnumerateArray().Select(r => r.GetString()));
    }

    [Fact]
    public async Task A_protected_role_is_never_given()
    {
        var result = await CallAsync("admin_user_roles_change", """{"handle":"grace","add":["operator"]}""");

        Refused(result, "protected_role");
        Assert.Contains("operator", Text(result), StringComparison.Ordinal);
        Assert.Equal(["member"], (await UserAsync("grace")).GetProperty("role").EnumerateArray().Select(r => r.GetString()));
    }

    [Fact]
    public async Task A_role_nobody_defined_is_refused_by_name()
    {
        var result = await CallAsync("admin_user_roles_change", """{"handle":"grace","add":["nonesuch"]}""");

        Refused(result, "no_such_role");
        Assert.Contains("nonesuch", Text(result), StringComparison.Ordinal);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // accounts out of reach
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task An_account_holding_a_protected_role_is_out_of_reach()
    {
        Refused(await CallAsync("admin_user_disable", """{"handle":"ada"}"""), "protected_account");
        Refused(await CallAsync("admin_user_sessions_revoke", """{"handle":"ada"}"""), "protected_account");
        Refused(await CallAsync("admin_user_roles_change", """{"handle":"ada","add":["staff"]}"""), "protected_account");
        Refused(await CallAsync("admin_service_account_disable", """{"handle":"ada"}"""), "protected_account");

        // Still enabled. A null timestamp is omitted on this surface, so "absent or null" is the check.
        var ada = await UserAsync("ada");
        Assert.False(ada.TryGetProperty("disabled_at", out var at) && at.ValueKind is JsonValueKind.String);
    }

    [Fact]
    public async Task The_caller_s_own_account_is_out_of_reach()
    {
        var result = await CallAsync("admin_user_disable", """{"handle":"grace"}""", AdminMcpHost.Token(Write, subject: _grace.Value!));

        Refused(result, "self");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // what it does
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task An_account_is_disabled_and_enabled_again()
    {
        var disabled = Structured(await CallAsync("admin_user_disable", """{"handle":"grace"}"""));
        Assert.Equal(JsonValueKind.String, disabled.GetProperty("disabled_at").ValueKind);

        var enabled = Structured(await CallAsync("admin_user_enable", """{"handle":"grace"}"""));
        Assert.False(enabled.TryGetProperty("disabled_at", out var at) && at.ValueKind is JsonValueKind.String);
    }

    [Fact]
    public async Task Sessions_are_revoked_and_the_answer_is_a_count()
    {
        var revoked = Structured(await CallAsync("admin_user_sessions_revoke", """{"handle":"grace"}"""));

        Assert.Equal(0, revoked.GetProperty("revoked").GetInt32());
    }

    [Fact]
    public async Task A_service_account_is_turned_off()
    {
        Structured(await CallAsync("admin_service_account_disable", """{"handle":"robot"}"""));

        var account = Structured(await CallAsync("admin_service_account_get", """{"handle":"robot"}"""));
        Assert.False(account.GetProperty("enabled").GetBoolean());
    }

    [Fact]
    public async Task Every_write_is_in_the_audit_trail()
    {
        Structured(await CallAsync("admin_user_disable", """{"handle":"grace"}"""));

        var entries = Structured(await CallAsync("admin_audit_read", """{"handle":"grace"}"""))
            .GetProperty("entries").EnumerateArray().ToList();

        // The same line the HTTP admin API writes, attributed to the token's subject rather than to the
        // surface: an audit trail that says "the MCP server did it" says nothing.
        Assert.Contains(entries, e => e.GetProperty("actor_kind").GetString() == "client"
            && e.GetProperty("actor_subject").GetString() == "01J8XKQ7M3N4P5R6S7T8V9W0AD"
            && e.GetProperty("action").GetString() == "user.enablement"
            && e.GetProperty("detail").GetString() == "disabled"
            && e.GetProperty("outcome").GetString() == "succeeded");
    }

    [Fact]
    public async Task An_unknown_handle_is_not_found()
    {
        Refused(await CallAsync("admin_user_disable", """{"handle":"nobody"}"""), "not_found");
    }
}

/// <summary>With no protected role configured, the write tier refuses everything rather than guess.</summary>
public sealed class DirectoryWriteToolsWithoutProtectedRolesTests : IAsyncLifetime
{
    private AdminMcpHost _host = null!;

    public async Task InitializeAsync()
    {
        _host = await StartAsync();

        var roles = _host.Services.GetRequiredService<IRoleStore>();
        await roles.StoreAsync(new RoleDefinition("member", "member", []), CancellationToken.None);

        await _host.Services.GetRequiredService<UserAdministration>()
            .CreateAsync(Actor.Cli, RealmId.Default, "grace", null, "member", CancellationToken.None);
    }

    public async Task DisposeAsync() => await _host.DisposeAsync();

    [Fact]
    public async Task Every_write_is_refused_and_says_what_to_configure()
    {
        var result = await _host.CallAsync("admin_user_disable", """{"handle":"grace"}""", AdminMcpHost.Token("users:read users:write"));

        Assert.True(IsError(result));
        Assert.Contains("no_protected_roles", Text(result), StringComparison.Ordinal);
        Assert.Contains("ProtectedRoles", Text(result), StringComparison.Ordinal);
    }

    /// <summary>The control: reads are unaffected, because reading decides nothing about roles.</summary>
    [Fact]
    public async Task Reads_still_work()
    {
        var result = await _host.CallAsync("admin_user_get", """{"handle":"grace"}""", AdminMcpHost.Token("users:read"));

        Assert.False(IsError(result), Text(result));
    }
}
