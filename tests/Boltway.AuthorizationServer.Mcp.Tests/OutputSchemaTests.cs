using System.Text.Json;
using Boltway.AuthorizationServer.Abstractions.Administration;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Administration;
using Boltway.OAuth.Primitives.Ids;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using static Boltway.AuthorizationServer.Mcp.Tests.AdminMcpHost;

namespace Boltway.AuthorizationServer.Mcp.Tests;

/// <summary>
/// Every tool's result conforms to the output schema the same tool advertises in <c>tools/list</c>.
/// </summary>
/// <remarks>
/// <para>
/// <b>A client checks this, and refuses the whole result when it fails.</b> Measured 2026-12-03 against
/// a deployment through a hosted MCP client: <c>admin_user_list</c> failed for every enabled account and
/// <c>admin_audit_read</c> for any page holding a change to a role, because a null was left out of the
/// result while the schema listed its key as required. The write tools return the same account view, so
/// a role change or an enable was made and then reported to the model as an error.
/// </para>
/// <para>
/// The other tests here read the result's fields and never compared it with the schema, so they passed
/// while every such client failed. This one calls every tool, on data that carries the nulls (an account
/// with no email, an enabled account, an audit line about a role), and checks the result against what
/// <c>tools/list</c> says rather than against a list of fields kept by hand.
/// <see cref="Every_listed_tool_has_a_case"/> makes a new tool add its case here.
/// </para>
/// </remarks>
public sealed class OutputSchemaTests : IAsyncLifetime
{
    private const string All = "users:read users:write roles:read roles:write";

    private AdminMcpHost _host = null!;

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

        // No email on any of them, and all enabled: email and disabled_at are null on every account.
        await admin.CreateAsync(Actor.Cli, realm, "grace", null, "member", CancellationToken.None);
        await admin.CreateAsync(Actor.Cli, realm, "linus", null, "member", CancellationToken.None);
        await admin.CreateAsync(Actor.Cli, realm, "robot", null, "member", AccountKind.Service, CancellationToken.None);
        await admin.CreateServiceAccountAsync(Actor.Cli, realm, "robot", ["users:read"], CancellationToken.None);

        // Disabled, so that enabling it is a change rather than a refusal.
        await admin.SetEnabledAsync(Actor.Cli, realm, "linus", false, DateTimeOffset.UtcNow, CancellationToken.None);

        // A change to a role names no account: the line has no target subject.
        await _host.Services.GetRequiredService<IAdminAuditStore>().RecordAsync(
            new AdminAuditEntry(
                DateTimeOffset.UtcNow, "cli", null, null, "role.permissions", realm, null, "member",
                AdminAuditOutcome.Succeeded, null),
            CancellationToken.None);
    }

    public async Task DisposeAsync() => await _host.DisposeAsync();

    /// <summary>One call per tool, with arguments that succeed on the data above.</summary>
    public static TheoryData<string, string> Cases => new()
    {
        { "admin_user_list", "{}" },
        { "admin_user_get", """{"handle":"grace"}""" },
        { "admin_role_list", "{}" },
        { "admin_service_account_get", """{"handle":"robot"}""" },
        { "admin_service_account_list", "{}" },
        { "admin_audit_read", "{}" },
        { "admin_user_roles_change", """{"handle":"grace","add":["staff"]}""" },
        { "admin_user_disable", """{"handle":"grace"}""" },
        { "admin_user_display_name_set", """{"handle":"grace","display_name":"Grace Hopper"}""" },
        { "admin_user_enable", """{"handle":"linus"}""" },
        { "admin_user_sessions_revoke", """{"handle":"grace"}""" },
        { "admin_service_account_disable", """{"handle":"robot"}""" },
        { "admin_propose_role_grant", """{"handle":"grace","role":"operator"}""" },
        { "admin_propose_role_revoke", """{"handle":"grace","role":"member"}""" },
        { "admin_propose_role_permissions", """{"role":"member","permissions":["users:read"]}""" },
        { "admin_propose_service_account_issue", """{"handle":"robot","scopes":["users:read"]}""" },
        { "admin_propose_account_create", """{"handle":"newcomer"}""" },
        { "admin_propose_account_kind", """{"handle":"grace","kind":"service"}""" },
        { "admin_propose_password_reset", """{"handle":"grace"}""" },
        { "admin_propose_anonymise", """{"handle":"grace"}""" },
        { "admin_proposal_list", "{}" },
        { "admin_proposal_get", "PROPOSAL" },
    };

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task A_result_conforms_to_the_advertised_output_schema(string tool, string arguments)
    {
        var token = AdminMcpHost.Token(All);

        // A pending proposal, so the proposal reads have one to return; its decision fields are null.
        var proposal = Structured(await _host.CallAsync(
            "admin_propose_password_reset", """{"handle":"grace"}""", token));
        if (arguments == "PROPOSAL")
        {
            arguments = $$"""{"id":"{{proposal.GetProperty("id").GetString()}}"}""";
        }

        var schema = await OutputSchemaAsync(tool, token);
        var result = Structured(await _host.CallAsync(tool, arguments, token));

        var problems = new List<string>();
        Conform(schema, schema, result, "$", problems);

        Assert.True(problems.Count == 0, $"{tool}: {string.Join("; ", problems)}\n{result}");
    }

    [Fact]
    public async Task Every_listed_tool_has_a_case()
    {
        var listed = await _host.ToolNamesAsync(AdminMcpHost.Token(All));
        var covered = Cases.Select(c => (string)c[0]).ToHashSet(StringComparer.Ordinal);

        var missing = listed.Where(t => !covered.Contains(t)).ToList();

        Assert.True(missing.Count == 0, $"no case for: {string.Join(", ", missing)}");
    }

    private async Task<JsonElement> OutputSchemaAsync(string tool, string token)
    {
        var tools = (await _host.ListAsync(token)).GetProperty("result").GetProperty("tools");
        var entry = tools.EnumerateArray().Single(t => t.GetProperty("name").GetString() == tool);

        Assert.True(entry.TryGetProperty("outputSchema", out var schema), $"{tool} advertises no output schema");
        return schema;
    }

    /// <summary>
    /// The parts of JSON Schema the exporter emits for these views: <c>type</c> (a name or a list),
    /// <c>required</c>, <c>properties</c>, <c>items</c> and <c>$ref</c> as a JSON pointer into the same
    /// document. Anything else is not checked, which this says rather than implying a full validator.
    /// </summary>
    private static void Conform(JsonElement root, JsonElement schema, JsonElement value, string path, List<string> problems)
    {
        if (schema.ValueKind != JsonValueKind.Object) return;

        if (schema.TryGetProperty("$ref", out var reference))
        {
            Conform(root, Resolve(root, reference.GetString()!), value, path, problems);
            return;
        }

        if (schema.TryGetProperty("type", out var type) && !Admits(type, value))
        {
            problems.Add($"{path} is {value.ValueKind}, schema type is {type}");
            return;
        }

        if (value.ValueKind == JsonValueKind.Object)
        {
            if (schema.TryGetProperty("required", out var required))
            {
                foreach (var key in required.EnumerateArray().Select(k => k.GetString()!))
                {
                    if (!value.TryGetProperty(key, out _)) problems.Add($"{path} lacks required '{key}'");
                }
            }

            if (schema.TryGetProperty("properties", out var properties))
            {
                foreach (var property in properties.EnumerateObject())
                {
                    if (value.TryGetProperty(property.Name, out var member))
                    {
                        Conform(root, property.Value, member, $"{path}.{property.Name}", problems);
                    }
                }
            }
        }
        else if (value.ValueKind == JsonValueKind.Array && schema.TryGetProperty("items", out var items))
        {
            var i = 0;
            foreach (var element in value.EnumerateArray())
            {
                Conform(root, items, element, $"{path}[{i++}]", problems);
            }
        }
    }

    private static bool Admits(JsonElement type, JsonElement value)
    {
        var names = type.ValueKind == JsonValueKind.Array
            ? type.EnumerateArray().Select(t => t.GetString()!).ToList()
            : [type.GetString()!];

        return value.ValueKind switch
        {
            JsonValueKind.Null => names.Contains("null"),
            JsonValueKind.String => names.Contains("string"),
            JsonValueKind.Number => names.Contains("number") || names.Contains("integer"),
            JsonValueKind.True or JsonValueKind.False => names.Contains("boolean"),
            JsonValueKind.Array => names.Contains("array"),
            JsonValueKind.Object => names.Contains("object"),
            _ => false,
        };
    }

    private static JsonElement Resolve(JsonElement root, string pointer)
    {
        Assert.StartsWith("#", pointer, StringComparison.Ordinal);

        var node = root;
        foreach (var segment in pointer[1..].Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            var name = segment.Replace("~1", "/", StringComparison.Ordinal).Replace("~0", "~", StringComparison.Ordinal);
            node = node.ValueKind == JsonValueKind.Array ? node[int.Parse(name, System.Globalization.CultureInfo.InvariantCulture)] : node.GetProperty(name);
        }

        return node;
    }
}
