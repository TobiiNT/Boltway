using Boltway.Broker.Configuration;
using Boltway.Broker.DependencyInjection;
using Boltway.Broker.Secrets;
using Boltway.ResourceServer.DependencyInjection;

namespace Boltway.Broker.Host;

/// <summary>
/// The broker host's wiring, shared by <c>Program.cs</c> and the tests.
/// </summary>
/// <remarks>
/// <para>Three settings, all required, read from configuration (environment variables in an image):</para>
/// <list type="table">
/// <item><term><c>AUTHORIZATION_SERVER</c></term><description>
/// The issuer of the one authorization server whose tokens are accepted. Its signing keys are
/// fetched from its discovery document at startup, through the guarded transport, and the host does
/// not start without them.
/// </description></item>
/// <item><term><c>RESOURCE</c></term><description>
/// This broker's resource identifier, the <c>aud</c> a token must carry.
/// </description></item>
/// <item><term><c>RULE_FILE</c></term><description>
/// The path of the rule file; <c>RuleFileLoader</c> documents its shape.
/// </description></item>
/// </list>
/// <para>
/// <b>Every problem is reported in one exception, before a port is bound (S-76, S-83).</b> The
/// library already collects its own; this class only renames each setting to the variable an
/// operator actually sets, because "AuthorizationServer: missing" sends somebody looking for a
/// setting that does not exist in their deployment.
/// </para>
/// <para>
/// <b>No secret source is built in, so this host does not start on its own today.</b> The broker
/// requires an <see cref="ISecretSource"/> and has no default (S-83), and the adapter its decision
/// record names was measured and not built: section 4.4 of
/// <c>docs/decisions/credential-broker-2026-12.md</c> has why. Until an adapter exists, a source is
/// registered in the container before <see cref="AddServices"/>, which is what the tests do; started
/// from <c>Program.cs</c>, the host refuses and its message says so. Nothing is lost by that today:
/// no route here reads a secret yet.
/// </para>
/// <para>
/// <b>Not configurable yet, and said so:</b> the guarded transport's defaults apply to the key fetch,
/// so an authorization server reachable only at a private address is refused. A deployment that puts
/// both on one private network reaches the issuer by its public name.
/// </para>
/// </remarks>
public static class BrokerHost
{
    /// <summary>The setting names an operator sets, by the option each fills.</summary>
    private static readonly Dictionary<string, string> Settings = new(StringComparer.Ordinal)
    {
        [nameof(BrokerOptions.AuthorizationServer)] = "AUTHORIZATION_SERVER",
        [nameof(BrokerOptions.Resource)] = "RESOURCE",
        [nameof(BrokerOptions.RuleFile)] = "RULE_FILE",
    };

    /// <summary>Register everything the broker needs, or throw naming every problem.</summary>
    /// <param name="services">The container.</param>
    /// <param name="configuration">Where the three settings come from.</param>
    /// <exception cref="BrokerConfigurationException">Anything is wrong; every problem is listed, by variable name.</exception>
    public static void AddServices(IServiceCollection services, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        var issuer = configuration[Settings[nameof(BrokerOptions.AuthorizationServer)]];

        try
        {
            services.AddBoltwayBroker(options =>
            {
                options.AuthorizationServer = issuer;
                options.Resource = configuration[Settings[nameof(BrokerOptions.Resource)]];
                options.RuleFile = configuration[Settings[nameof(BrokerOptions.RuleFile)]];
            });
        }
        catch (BrokerConfigurationException e)
        {
            throw new BrokerConfigurationException([.. e.Problems.Select(ForOperator)]);
        }

        // After the broker, because the broker has just proved the issuer is usable; this call would
        // otherwise throw first, about one setting, and hide the rest of the list.
        services.AddJwksSigningKeys(issuer!);
    }

    /// <summary>
    /// One problem, in the words an operator of this host can act on: a setting by the variable they
    /// set, and a missing secret source by what is actually missing.
    /// </summary>
    /// <remarks>
    /// The library tells its caller to register a source before <c>AddBoltwayBroker</c>, which is
    /// right for code and useless to somebody setting variables: there is no variable that supplies
    /// one, because no adapter is built into this host.
    /// </remarks>
    private static BrokerConfigurationProblem ForOperator(BrokerConfigurationProblem problem) =>
        string.Equals(problem.Setting, nameof(ISecretSource), StringComparison.Ordinal)
            ? problem with
            {
                Problem = "no secret source is registered, and this host has no secret source built in yet, so no "
                    + "setting supplies one. See docs/decisions/credential-broker-2026-12.md section 4.4.",
            }
            : problem with { Setting = Settings.GetValueOrDefault(problem.Setting, problem.Setting) };

    /// <summary>The pipeline: routing, the bearer gate, then the broker's routes.</summary>
    /// <param name="app">The application.</param>
    public static void Configure(IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);

        // After routing so the gate can see which endpoint matched and whether it is anonymous;
        // before the endpoints so nothing protected runs first. The same order every resource
        // server here uses, for the reasons on UseBoltwayProtectedResource.
        app.UseRouting();
        app.UseBoltwayProtectedResource();
        app.UseEndpoints(endpoints => endpoints.MapBoltwayBroker());
    }
}
