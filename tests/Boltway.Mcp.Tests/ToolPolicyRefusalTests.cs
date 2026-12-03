using System.Net;
using Boltway.Mcp;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace Boltway.Mcp.Tests;

/// <summary>
/// A policy that knows <em>why</em> it refused can say so on the call it refused.
/// </summary>
/// <remarks>
/// The default refusal names the tool and the policy type, which is all the library knows. A policy
/// gating on scopes knows the scope, and a caller who reads "not available" cannot tell a missing
/// scope (re-authorize) from a missing role (nothing to do) - the distinction
/// <see cref="InsufficientScopeException"/> exists to carry. The listing is unchanged: hiding takes
/// no reason.
/// </remarks>
public sealed class ToolPolicyRefusalTests : IAsyncLifetime
{
    private IHost _host = null!;
    private HttpClient _client = null!;

    private sealed class ScopeNamingPolicy : IConnectorToolPolicy
    {
        public bool Allows(CallerPrincipal caller, string tool) => tool != "closed";

        // Explicit, so this is the interface member and not a method of the same name beside it -
        // which would compile, and which the call filter would never ask.
        ConnectorToolException IConnectorToolPolicy.Refusal(CallerPrincipal caller, string tool) =>
            new InsufficientScopeException("things:read");
    }

    public async Task InitializeAsync()
    {
        _host = await new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddBoltway(BearerAuthenticator.FromTokens(
                        BearerAuthenticator.ParseTokenMap("ada-token:ada:member")));
                    services.AddSingleton<IConnectorToolPolicy, ScopeNamingPolicy>();
                    services.AddMcpServer(o => o.ServerInfo = new() { Name = "test", Version = "0.1.0" })
                        .WithHttpTransport()
                        .WithTools<GatedTools>()
                        .WithBoltwayToolPolicy();
                })
                .Configure(app =>
                {
                    app.UseRouting();
                    app.UseConnectorAuth("/mcp", "test-connector", (_, _) => null);
                    app.UseEndpoints(e => e.MapMcp("/mcp"));
                }))
            .StartAsync();

        _client = _host.GetTestClient();
    }

    public async Task DisposeAsync()
    {
        _client.Dispose();
        await _host.StopAsync();
        _host.Dispose();
    }

    private async Task<string> CallAsync(string tool)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = new StringContent(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\""
                + tool + "\",\"arguments\":{}}}",
                System.Text.Encoding.UTF8,
                "application/json"),
        };
        request.Headers.Accept.ParseAdd("application/json, text/event-stream");
        request.Headers.Add("Authorization", "Bearer ada-token");

        var response = await _client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync();
    }

    [Fact]
    public async Task The_policy_s_own_refusal_reaches_the_caller()
    {
        var body = await CallAsync("closed");

        Assert.Contains("insufficient_scope", body, StringComparison.Ordinal);
        Assert.Contains("things:read", body, StringComparison.Ordinal);
    }

    /// <summary>The control: a tool the policy allows still runs.</summary>
    [Fact]
    public async Task A_tool_the_policy_allows_still_runs()
    {
        var body = await CallAsync("open");

        Assert.Contains("open-ran", body, StringComparison.Ordinal);
    }
}
