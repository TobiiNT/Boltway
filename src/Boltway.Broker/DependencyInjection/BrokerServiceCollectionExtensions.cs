using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using Boltway.Broker.Approvals;
using Boltway.Broker.Configuration;
using Boltway.Broker.GitHub;
using Boltway.Broker.Locking;
using Boltway.Broker.Matching;
using Boltway.Broker.Mcp;
using Boltway.Broker.Rules;
using Boltway.Broker.Secrets;
using Boltway.OAuth.Net;
using Boltway.OAuth.Primitives.Ids;
using Boltway.ResourceServer.Authorization;
using Boltway.ResourceServer.DependencyInjection;
using Boltway.ResourceServer.Endpoints;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Localization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol;

namespace Boltway.Broker.DependencyInjection;

/// <summary>Wiring the credential broker into a host.</summary>
public static class BrokerServiceCollectionExtensions
{
    /// <summary>
    /// Make this host a resource server of one authorization server, and register the broker's rules,
    /// matcher, authorizer, GitHub mint path and MCP tools.
    /// </summary>
    /// <param name="services">The container.</param>
    /// <param name="configure">Whose tokens to accept, the broker's own resource, the rule file, and the GitHub App.</param>
    /// <returns>The same container.</returns>
    /// <remarks>
    /// <para>
    /// <b>Seams are <c>TryAdd</c>, so a replacement goes BEFORE this call.</b> Register an
    /// <see cref="IBrokerRuleSource"/>, an <see cref="IBrokerRuleMatcher"/> or an
    /// <see cref="IUpstreamJsonClient"/> first and the default is never added. With approvals on, the
    /// same holds for <see cref="IApprovalStore"/>, <see cref="IApprovalNotifier"/>,
    /// <see cref="IPasskeyStore"/> and <see cref="IUpstreamEndpointClient"/>, whose defaults are
    /// in memory, a log line, in memory, and the guarded transport. Only a rule source registered first spares the rule file: the check runs inside
    /// this call and cannot see a registration made after it, so a source added later still needs a
    /// valid <see cref="BrokerOptions.RuleFile"/> and the file is still read. A <c>TryAdd</c> made
    /// after this call does nothing at all.
    /// </para>
    /// <para>
    /// <b>An <see cref="ISecretSource"/> is required, and there is no default.</b> Register one before
    /// this call, the same way; one registered after it is not seen, and the call refuses as though
    /// there were none. Its remarks say why the library will not pick one for a deployment.
    /// </para>
    /// <para>
    /// <b>Everything is checked here, at registration, and reported at once (S-76, S-83):</b> the
    /// authorization server's issuer, the broker's resource identifier, the secret source's presence,
    /// the GitHub App's settings (<see cref="BrokerOptions.GitHub"/>), and the rule file, which is read
    /// and validated in this call. The App's private key is not read here: it is read on every mint. A broker that started and then
    /// refused every request because its rules did not load would look healthy to a probe and be
    /// useless to every client; one that does not start is a failed deploy with the reasons in its log.
    /// </para>
    /// <para>
    /// Verification keys are the host's decision, as for any resource server: call
    /// <c>AddJwksSigningKeys</c> with the same issuer, or set
    /// <c>ProtectedResourceOptions.SigningKeySource</c>.
    /// </para>
    /// </remarks>
    /// <exception cref="BrokerConfigurationException">Anything is wrong; every problem is listed.</exception>
    public static IServiceCollection AddBoltwayBroker(this IServiceCollection services, Action<BrokerOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new BrokerOptions();
        configure(options);

        var ruleSourceReplaced = services.Any(d => d.ServiceType == typeof(IBrokerRuleSource));
        var secretSourceRegistered = services.Any(d => d.ServiceType == typeof(ISecretSource));

        var problems = BrokerConfigurationCheck.Run(
            options,
            readRuleFile: !ruleSourceReplaced,
            secretSourceRegistered,
            out var rules,
            out var gitHub,
            out var approval);

        if (problems.Count > 0)
        {
            throw new BrokerConfigurationException(problems);
        }

        services.AddRouting();

        services.AddBoltwayProtectedResource(resourceOptions =>
        {
            resourceOptions.Resource = options.Resource;
            resourceOptions.AuthorizationServer = options.AuthorizationServer;
            resourceOptions.ResourceName = "Credential broker";

            // Every routed endpoint needs a token unless it says AllowAnonymous. Stated rather than
            // left to the default, because "every path but /health needs a token" is a property of the
            // broker and should not change if the library's default ever does.
            resourceOptions.RequireBearerByDefault = true;
        });

        if (rules is not null)
        {
            services.TryAddSingleton<IBrokerRuleSource>(new LoadedRuleSource(rules));
        }

        services.TryAddSingleton<IBrokerRuleMatcher, RuleMatcher>();
        services.AddSingleton<CredentialRequestAuthorizer>();

        // The mint path. The JSON client is the guarded transport (S-78) and a seam, so a test or a
        // deployment with its own transport settings registers one first. Its own instance rather
        // than the key fetch's, so the two count separate outbound budgets and a burst of mints
        // cannot starve the refresh of the keys every request is checked with.
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IUpstreamJsonClient>(sp => new UpstreamEndpointClient(
            sp.GetService<UpstreamEndpointClientOptions>(),
            resolver: null,
            sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton(gitHub!);
        services.AddSingleton<GitHubAppJwtSigner>();
        services.AddSingleton<GitHubInstallationTokenMinter>();

        // The one path both doors take, the route and the MCP tool (S-84).
        services.AddSingleton<GitHubTokenIssuer>();

        // Approvals (S-80, S-81), when configured. Seams, so a deployment with more than one replica
        // registers a shared store first; the defaults are per process, and the authorization
        // server host's "Before the second replica" table says which of them that breaks.
        if (approval is { } approvalSettings && IssuerString.TryCreate(options.AuthorizationServer, out var issuer, out _))
        {
            services.AddSingleton(approvalSettings);
            services.AddSingleton(new BrokerIdentity(issuer, options.Resource!));
            services.TryAddSingleton<IApprovalStore, InMemoryApprovalStore>();
            services.TryAddSingleton<IApprovalNotifier, LoggingApprovalNotifier>();
            services.TryAddSingleton<IPasskeyStore, InMemoryPasskeyStore>();

            // The sign-in's code exchange goes through the guarded transport like every other
            // outbound call (S-78). AddJwksSigningKeys registers the same default with TryAdd.
            services.TryAddSingleton<IUpstreamEndpointClient>(sp => new UpstreamEndpointClient(
                sp.GetService<UpstreamEndpointClientOptions>(),
                resolver: null,
                sp.GetRequiredService<TimeProvider>()));
            services.AddSingleton<ApprovalService>();
            services.AddSingleton<ApproverSignIn>();

            // The sign-in returns with its code in the query string, which the framework's request
            // lines would log (S-77). HostingRequestLogCap has the measurement.
            services.AddLogging();
            services.TryAddEnumerable(ServiceDescriptor.Singleton<IPostConfigureOptions<LoggerFilterOptions>, HostingRequestLogCap>());
        }

        // The emergency lock (S-82). Not a seam: a replacement that answered differently would be a
        // way to unlock the broker that the option does not show.
        services.AddSingleton(sp => new BrokerLock(options.EmergencyLock, sp.GetRequiredService<ILogger<BrokerLock>>()));

        // The MCP surface. The tools read the client from the validated token on the request, the way
        // the route does, so they need the request; the gate in front of them is the host's bearer
        // gate, mapped on the endpoint in MapBoltwayBroker.
        services.AddHttpContextAccessor();

        // Before anything can log: at Trace the SDK logs every message whole, and github_token's
        // message is the minted token (S-77). McpSdkLogCap has the measurement and why it is a
        // post-configuration.
        services.AddLogging();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPostConfigureOptions<LoggerFilterOptions>, McpSdkLogCap>());

        // The lock's filter covers every tool call, those listed now and any added later (S-82).
        var mcp = services.AddMcpServer(o => o.ServerInfo = new() { Name = "boltway-broker", Version = ThisVersion })
            .WithHttpTransport()
            .WithTools<BrokerTools>(Wire)
            .WithRequestFilters(filters => filters.AddCallToolFilter(BrokerLock.Filter));

        // Listed only where there is an approval for it to report on (N-06).
        if (approval is not null)
        {
            mcp.WithTools<ApprovalTools>(Wire);
        }

        return services;
    }

    /// <summary>The MCP endpoint's path.</summary>
    public const string McpPath = "/mcp";

    /// <summary>The SDK's options, except that a null is written rather than left out.</summary>
    /// <remarks>
    /// The output schema the SDK generates lists every constructor parameter as required, nullable or
    /// not, and its default options leave a null property out; a client that checks a result against
    /// the schema then refuses it. <c>list_rules</c> has nullable members (an <c>unless</c>, and its two
    /// halves), so they are written as <c>null</c>. The administration MCP surface made the same
    /// choice for the same reason, measured there through a hosted MCP client.
    /// </remarks>
    private static readonly JsonSerializerOptions Wire = CreateWire();

    private static JsonSerializerOptions CreateWire()
    {
        var options = new JsonSerializerOptions(McpJsonUtilities.DefaultOptions)
        {
            DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        };

        options.MakeReadOnly();
        return options;
    }

    private static string ThisVersion =>
        typeof(BrokerServiceCollectionExtensions).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    /// <summary>
    /// Map the broker's routes: <c>/health</c>, anonymous; the protected-resource metadata,
    /// anonymous; <c>POST /v1/github/token</c>; the MCP endpoint at <see cref="McpPath"/>; and every
    /// other path behind a valid token.
    /// </summary>
    /// <param name="endpoints">The route builder.</param>
    /// <returns>The same builder.</returns>
    /// <remarks>
    /// <para>
    /// <b>One credential route, <c>POST /v1/github/token</c>, and one MCP endpoint</b>, behind a valid
    /// token like every path but the two above; with approvals on, the collection route
    /// <c>POST /v1/approvals/{id}/token</c> beside it, and the approver's pages, which a browser reaches
    /// without a token and which check the approver's sign-in instead (<c>ApprovalEndpoints</c>); <c>GitHubTokenEndpoint</c> and <c>BrokerTools</c>
    /// document them, and both reach GitHub through <c>GitHubTokenIssuer</c> (S-84). A caller with a
    /// valid token gets <c>404</c> on any other path; a caller without one gets <c>401</c> on every
    /// path but the two anonymous ones.
    /// </para>
    /// <para>
    /// <b>The emergency lock answers in front of the credential route (S-82).</b> It is mapped in a
    /// group whose convention refuses every call with <c>423 broker_locked</c> while
    /// <see cref="BrokerOptions.EmergencyLock"/> is on, and the MCP tools pass a filter that does the
    /// same; <c>/health</c> says <c>locked</c>. A route that answers a client goes in that group.
    /// </para>
    /// <para>
    /// <b>The catch-all is what makes "every other path" literal.</b> The bearer gate leaves a
    /// request that matched no endpoint alone, so without a fallback route an unauthenticated
    /// caller could tell an existing path from a missing one by the status. With it, every path is
    /// an endpoint, and every endpoint but two needs a token before it answers anything. The pattern
    /// is <c>{*path}</c> rather than the default fallback's, whose <c>nonfile</c> constraint would
    /// leave any path with a dot in it unrouted and so unchallenged.
    /// </para>
    /// <para>
    /// The metadata is mapped because every <c>401</c> the gate writes points at it, and a pointer to
    /// a document that is not served is a promise with a <c>404</c> behind it.
    /// </para>
    /// <para>
    /// Place after <c>UseRouting</c> and <c>UseBoltwayProtectedResource</c>, as for any resource server.
    /// </para>
    /// </remarks>
    public static IEndpointRouteBuilder MapBoltwayBroker(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        // Anonymous. It says the process is up and its configuration loaded - which is all a probe
        // needs, since a broker whose rules did not load never started - and whether the emergency
        // lock is on (S-82), so an operator can see why every call is refused. Nothing about any
        // client, rule or request. 200 either way: a locked broker is doing what it was told, and a
        // probe that restarts an unhealthy container would restart it into the same lock.
        endpoints.MapGet("/health", (BrokerLock gate) => Results.Json(new { status = gate.IsLocked ? "locked" : "ok" }))
            .AllowAnonymous();

        endpoints.MapProtectedResourceMetadata();

        // Every route that answers a client goes in this group, and the group answers the emergency
        // lock before any of them reads a request (S-82), the approval routes (S-80) included;
        // EmergencyLockTests reads the routing table, so one mapped outside it fails that test.
        var calls = endpoints.MapGroup(string.Empty);
        ((IEndpointConventionBuilder)calls).Add(BrokerLock.Gate);

        calls.MapPost(GitHubTokenEndpoint.Path, GitHubTokenEndpoint.HandleAsync);

        // The approval pages and the collection route (S-80, S-81), only where approvals are on, so a
        // broker without them has no page that could never approve anything.
        if (endpoints.ServiceProvider.GetService<ApprovalSettings>() is not null)
        {
            RefuseBrokenTranslations(endpoints.ServiceProvider);
            ApprovalEndpoints.Map(calls);
        }

        // RequireBearer, as the host's default already demands, stated on the endpoint so it holds if
        // that default ever changes. Not RequireScope: one endpoint carries every tool, and a scope
        // named here would also fill the 401's scope parameter for every client.
        endpoints.MapMcp(McpPath).RequireBearer();

        endpoints.MapFallback("{*path}", () => Results.NotFound());

        return endpoints;
    }

    /// <summary>
    /// Refuse a translation of the approval pages whose placeholders differ from the English, with
    /// every problem at once, before the pages are mapped.
    /// </summary>
    /// <remarks>
    /// Here rather than in <see cref="AddBoltwayBroker"/>, because the localizer is registered before
    /// that call and may be a factory, so only a built container can answer it. The pages would render
    /// such a key in English anyway (<see cref="ApprovalText"/>); refusing to start is how the
    /// deployment learns its translation is not the one being shown, rather than finding English on
    /// the page an approver reads, as the authorization server's pages refuse theirs.
    /// </remarks>
    private static void RefuseBrokenTranslations(IServiceProvider services)
    {
        if (services.GetService<IStringLocalizer<ApprovalTextResources>>() is not { } localizer)
        {
            return;
        }

        IEnumerable<CultureInfo> cultures = services.GetService<IOptions<RequestLocalizationOptions>>()?.Value.SupportedUICultures ?? [];
        var problems = ApprovalText.Problems(ApprovalText.Read(localizer, cultures.Append(CultureInfo.CurrentUICulture)));

        if (problems.Count > 0)
        {
            throw new BrokerConfigurationException(
                [.. problems.Select(p => new BrokerConfigurationProblem("IStringLocalizer<ApprovalTextResources>", p))]);
        }
    }
}
