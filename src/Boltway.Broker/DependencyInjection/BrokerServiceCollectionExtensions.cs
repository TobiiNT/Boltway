using Boltway.Broker.Configuration;
using Boltway.Broker.GitHub;
using Boltway.Broker.Matching;
using Boltway.Broker.Rules;
using Boltway.Broker.Secrets;
using Boltway.OAuth.Net;
using Boltway.ResourceServer.DependencyInjection;
using Boltway.ResourceServer.Endpoints;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Boltway.Broker.DependencyInjection;

/// <summary>Wiring the credential broker into a host.</summary>
public static class BrokerServiceCollectionExtensions
{
    /// <summary>
    /// Make this host a resource server of one authorization server, and register the broker's rules,
    /// matcher, authorizer and GitHub mint path.
    /// </summary>
    /// <param name="services">The container.</param>
    /// <param name="configure">Whose tokens to accept, the broker's own resource, the rule file, and the GitHub App.</param>
    /// <returns>The same container.</returns>
    /// <remarks>
    /// <para>
    /// <b>Seams are <c>TryAdd</c>, so a replacement goes BEFORE this call.</b> Register an
    /// <see cref="IBrokerRuleSource"/>, an <see cref="IBrokerRuleMatcher"/> or an
    /// <see cref="IUpstreamJsonClient"/> first and the default is never added. Only a rule source registered first spares the rule file: the check runs inside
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
            out var gitHub);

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

        return services;
    }

    /// <summary>
    /// Map the broker's routes: <c>/health</c>, anonymous; the protected-resource metadata,
    /// anonymous; <c>POST /v1/github/token</c>; and every other path behind a valid token.
    /// </summary>
    /// <param name="endpoints">The route builder.</param>
    /// <returns>The same builder.</returns>
    /// <remarks>
    /// <para>
    /// <b>One credential route, <c>POST /v1/github/token</c></b>, behind a valid token like every
    /// path but the two above; <c>GitHubTokenEndpoint</c> documents it. A caller with a valid token
    /// gets <c>404</c> on any other path; a caller without one gets <c>401</c> on every path but the
    /// two anonymous ones.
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

        // Anonymous and constant. It says the process is up and its configuration loaded - which is
        // all a probe needs, since a broker whose rules did not load never started - and nothing about
        // any client, rule or request.
        endpoints.MapGet("/health", () => Results.Json(new { status = "ok" })).AllowAnonymous();

        endpoints.MapProtectedResourceMetadata();

        endpoints.MapPost(GitHubTokenEndpoint.Path, GitHubTokenEndpoint.HandleAsync);

        endpoints.MapFallback("{*path}", () => Results.NotFound());

        return endpoints;
    }
}
