using System.Reflection;
using ModelContextProtocol.Server;
using Xunit;

namespace Boltway.AuthorizationServer.Mcp.Tests;

/// <summary>
/// The scope table and the tools it gates name the same set.
/// </summary>
/// <remarks>
/// A tool missing from the table fails closed - invisible and uncallable - which is safe and also
/// silent: it ships, and nobody can use it. A table entry with no tool is a scope promise about
/// nothing. Either way the two lists have drifted, and this is the only place that would say so.
/// </remarks>
public sealed class ToolScopeTableTests
{
    private static IEnumerable<string> ToolNames() =>
        typeof(AdministrationTools)
            .GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static)
            .Select(m => m.GetCustomAttribute<McpServerToolAttribute>()?.Name)
            .OfType<string>();

    [Fact]
    public void Every_tool_has_a_scope_and_every_scope_entry_has_a_tool()
    {
        Assert.Equal(
            ToolNames().Order(StringComparer.Ordinal),
            AdministrationToolScopes.ByTool.Keys.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Every_tool_here_is_read_only()
    {
        // D1 is the read tier. A tool that writes belongs to a later tier with its own gate, and
        // landing one here without saying so is the change this test exists to make loud.
        Assert.All(
            typeof(AdministrationTools).GetMethods()
                .Select(m => m.GetCustomAttribute<McpServerToolAttribute>())
                .OfType<McpServerToolAttribute>(),
            tool => Assert.True(tool.ReadOnly, $"{tool.Name} is not marked read-only."));
    }
}
