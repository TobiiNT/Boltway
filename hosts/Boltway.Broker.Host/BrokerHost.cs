using Boltway.Broker.Configuration;
using Boltway.Broker.DependencyInjection;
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
            throw new BrokerConfigurationException(
                [.. e.Problems.Select(p => p with { Setting = Settings.GetValueOrDefault(p.Setting, p.Setting) })]);
        }

        // After the broker, because the broker has just proved the issuer is usable; this call would
        // otherwise throw first, about one setting, and hide the rest of the list.
        services.AddJwksSigningKeys(issuer!);
    }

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
