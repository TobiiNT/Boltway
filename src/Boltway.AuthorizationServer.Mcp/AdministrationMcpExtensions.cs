using Boltway.Mcp;
using Boltway.ResourceServer.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Boltway.AuthorizationServer.Mcp;

/// <summary>Wires the administration MCP surface into an authorization server.</summary>
/// <remarks>
/// <para>
/// Three calls, in the order a pipeline needs them, and the host has to already be a resource server
/// for its administrative resource: <c>AddBoltwayProtectedResource</c> registered with that resource,
/// and <c>UseBoltwayProtectedResource()</c> ahead of <see cref="UseBoltwayAdministrationMcp"/>. That is
/// what validates the token - signature, issuer, expiry and above all the audience - and this surface
/// only reads what it left behind.
/// </para>
/// <code>
/// builder.Services.AddBoltwayAdministrationMcp();
/// app.UseRouting();
/// app.UseBoltwayProtectedResource();
/// app.UseBoltwayAdministrationMcp("/admin/mcp");
/// app.MapBoltwayAdministrationMcp("/admin/mcp");
/// </code>
/// <para>
/// <b>Bearer only, and that is <c>N-17</c> rather than a preference.</b> The caller is taken from the
/// validated access token and from nothing else, so a cookie principal - whatever scopes it claims -
/// is no caller at all here. The sign-in pages share this origin, and a directory reachable with a
/// session cookie is one XSS away from everybody's account.
/// </para>
/// </remarks>
public static class AdministrationMcpExtensions
{
    /// <summary>Register the administration tools, the policy that gates them, and the caller binding.</summary>
    /// <param name="services">The service collection.</param>
    /// <returns>The same collection.</returns>
    /// <remarks>
    /// Needs, from elsewhere: <c>IUserStore</c>, <c>IRoleStore</c>, <c>IClientStore</c>,
    /// <c>UserAdministration</c> and <c>AuthorizationServerOptions</c>, all of which an authorization
    /// server registers already; <c>IAdminAuditStore</c> is optional, and the audit tool says so when it
    /// is absent.
    /// </remarks>
    public static IServiceCollection AddBoltwayAdministrationMcp(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        // The roles claim is read for completeness of the caller and decides nothing here: the gate is
        // the scope, the same as on /admin/*, because turning a role into an entitlement is the
        // deployment's IScopeEntitlementPolicy and it already ran when the token was minted.
        services.AddBoltway(ResourceServerAuthenticator.FromClaims());
        services.TryAddSingleton<IConnectorToolPolicy, AdministrationToolPolicy>();

        // The write tools attribute each change to the validated token's subject and client, read from
        // the request the way the HTTP admin API reads them.
        services.AddHttpContextAccessor();

        services.AddMcpServer(o => o.ServerInfo = new() { Name = "boltway-administration", Version = ThisVersion })
            .WithHttpTransport()
            .WithTools<AdministrationTools>()
            .WithTools<AdministrationWriteTools>()
            .WithTools<AdministrationProposalTools>()
            .WithBoltwayToolPolicy();

        return services;
    }

    /// <summary>Bind the authenticated caller for requests under <paramref name="path"/>.</summary>
    /// <param name="app">The application.</param>
    /// <param name="path">Where the endpoint is mapped.</param>
    /// <returns>The same application.</returns>
    public static IApplicationBuilder UseBoltwayAdministrationMcp(this IApplicationBuilder app, string path)
    {
        ArgumentNullException.ThrowIfNull(app);

        return app.UseConnectorCaller(path);
    }

    /// <summary>Map the endpoint, refusing any request without a valid bearer token.</summary>
    /// <param name="endpoints">The route builder.</param>
    /// <param name="path">Where to map it.</param>
    /// <returns>The convention builder for the endpoint.</returns>
    /// <remarks>
    /// <c>RequireBearer</c> and not <c>RequireScope</c>: one endpoint carries every tool, so a scope
    /// required on the route would be the intersection of what the tools need, and it would also fill
    /// the 401's <c>scope</c> parameter with that one scope for every client. Each tool is gated on its
    /// own scope instead (<see cref="AdministrationToolScopes"/>).
    /// </remarks>
    public static IEndpointConventionBuilder MapBoltwayAdministrationMcp(this IEndpointRouteBuilder endpoints, string path)
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        return endpoints.MapMcp(path).RequireBearer();
    }

    private static string ThisVersion =>
        typeof(AdministrationMcpExtensions).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
}
