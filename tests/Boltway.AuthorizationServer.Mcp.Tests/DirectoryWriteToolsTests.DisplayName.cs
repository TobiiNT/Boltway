using System.Text.Json;
using Xunit;
using static Boltway.AuthorizationServer.Mcp.Tests.AdminMcpHost;

namespace Boltway.AuthorizationServer.Mcp.Tests;

/// <summary>
/// <c>admin_user_display_name_set</c>: the write tool that names an account, and the accounts it
/// will not name.
/// </summary>
/// <remarks>
/// Held to the same rules as every other tool on the write tier. The two refusals matter more here
/// than they look: a name appears on a consent page, in a token and in a console, so a planted
/// instruction that renamed the administrator's account - or the caller's own - would be a way to
/// make a screen say something the account's holder never typed.
/// </remarks>
public sealed partial class DirectoryWriteToolsTests
{
    private const string SetName = "admin_user_display_name_set";

    [Fact]
    public async Task The_write_scope_lists_the_display_name_tool_and_the_read_scope_does_not()
    {
        Assert.Contains(SetName, await _host.ToolNamesAsync(AdminMcpHost.Token(Write)));
        Assert.DoesNotContain(SetName, await _host.ToolNamesAsync(AdminMcpHost.Token("users:read")));
    }

    [Fact]
    public void The_tool_is_in_the_scope_table_under_the_write_scope_alone()
    {
        Assert.Equal(["users:write"], AdministrationToolScopes.ByTool[SetName]);
    }

    [Fact]
    public async Task An_account_is_named_and_the_name_reads_back()
    {
        var named = Structured(await CallAsync(SetName, """{"handle":"grace","display_name":"Grace Hopper"}"""));

        Assert.Equal("Grace Hopper", named.GetProperty("display_name").GetString());

        // The read tool says the same, so a model checking its work reads what a person would.
        Assert.Equal("Grace Hopper", (await UserAsync("grace")).GetProperty("display_name").GetString());

        var listed = Structured(await CallAsync("admin_user_list", "{}"));

        Assert.Contains(
            listed.GetProperty("users").EnumerateArray(),
            u => u.GetProperty("handle").GetString() == "grace"
                && u.TryGetProperty("display_name", out var n) && n.GetString() == "Grace Hopper");
    }

    [Fact]
    public async Task An_empty_name_clears_it()
    {
        await CallAsync(SetName, """{"handle":"grace","display_name":"Grace Hopper"}""");

        var cleared = Structured(await CallAsync(SetName, """{"handle":"grace","display_name":""}"""));

        Assert.False(cleared.TryGetProperty("display_name", out var name) && name.ValueKind is JsonValueKind.String);

        var read = await UserAsync("grace");
        Assert.False(read.TryGetProperty("display_name", out var again) && again.ValueKind is JsonValueKind.String);
    }

    /// <summary>A service account is named like anyone else: its name is how a human reads what it did.</summary>
    [Fact]
    public async Task A_service_account_can_be_named()
    {
        var named = Structured(await CallAsync(SetName, """{"handle":"robot","display_name":"Nightly import"}"""));

        Assert.Equal("Nightly import", named.GetProperty("display_name").GetString());
    }

    [Fact]
    public async Task A_name_the_server_will_not_take_is_refused_and_nothing_is_written()
    {
        await CallAsync(SetName, """{"handle":"grace","display_name":"Grace Hopper"}""");

        Refused(await CallAsync(SetName, """{"handle":"grace","display_name":"   "}"""), "invalid_display_name");
        Refused(await CallAsync(SetName, """{"handle":"grace","display_name":"Grace\nHopper"}"""), "invalid_display_name");
        Refused(
            await CallAsync(SetName, $$"""{"handle":"grace","display_name":"{{new string('x', 129)}}"}"""),
            "invalid_display_name");

        Assert.Equal("Grace Hopper", (await UserAsync("grace")).GetProperty("display_name").GetString());
    }

    [Fact]
    public async Task An_account_holding_a_protected_role_cannot_be_named()
    {
        Refused(await CallAsync(SetName, """{"handle":"ada","display_name":"Not Ada"}"""), "protected_account");

        var ada = await UserAsync("ada");
        Assert.False(ada.TryGetProperty("display_name", out var name) && name.ValueKind is JsonValueKind.String);
    }

    [Fact]
    public async Task The_caller_cannot_name_their_own_account()
    {
        var result = await CallAsync(
            SetName, """{"handle":"grace","display_name":"Someone Else"}""", AdminMcpHost.Token(Write, subject: _grace.Value!));

        Refused(result, "self");
    }

    [Fact]
    public async Task An_unknown_handle_is_not_found_when_naming()
    {
        Refused(await CallAsync(SetName, """{"handle":"nobody","display_name":"Nobody"}"""), "not_found");
    }

    [Fact]
    public async Task Naming_an_account_is_in_the_audit_trail_as_the_callers_act()
    {
        await CallAsync(SetName, """{"handle":"grace","display_name":"Grace Hopper"}""");

        var entries = Structured(await CallAsync("admin_audit_read", """{"handle":"grace"}"""))
            .GetProperty("entries").EnumerateArray().ToList();

        Assert.Contains(entries, e => e.GetProperty("actor_kind").GetString() == "client"
            && e.GetProperty("actor_subject").GetString() == "01J8XKQ7M3N4P5R6S7T8V9W0AD"
            && e.GetProperty("action").GetString() == "user.name"
            && e.GetProperty("outcome").GetString() == "succeeded");
    }
}
