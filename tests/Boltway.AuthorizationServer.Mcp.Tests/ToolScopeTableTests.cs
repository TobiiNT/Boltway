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
        new[] { typeof(AdministrationTools), typeof(AdministrationWriteTools), typeof(AdministrationProposalTools) }
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static))
            .Select(m => m.GetCustomAttribute<McpServerToolAttribute>()?.Name)
            .OfType<string>();

    /// <summary>Every write tool needs the write scope, and only that one opens it.</summary>
    [Fact]
    public void Every_write_tool_needs_the_write_scope()
    {
        Assert.All(
            typeof(AdministrationWriteTools).GetMethods()
                .Select(m => m.GetCustomAttribute<McpServerToolAttribute>())
                .OfType<McpServerToolAttribute>(),
            tool => Assert.Equal(["users:write"], AdministrationToolScopes.ByTool[tool.Name!]));
    }

    [Fact]
    public void Every_tool_has_a_scope_and_every_scope_entry_has_a_tool()
    {
        Assert.Equal(
            ToolNames().Order(StringComparer.Ordinal),
            AdministrationToolScopes.ByTool.Keys.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Every_read_tool_is_read_only()
    {
        // The read tools are the tier a planted sentence can do least with. A tool that writes belongs in
        // AdministrationWriteTools, behind its own gate, and landing one here is the change this makes loud.
        Assert.All(
            typeof(AdministrationTools).GetMethods()
                .Select(m => m.GetCustomAttribute<McpServerToolAttribute>())
                .OfType<McpServerToolAttribute>(),
            tool => Assert.True(tool.ReadOnly, $"{tool.Name} is not marked read-only."));
    }
}
