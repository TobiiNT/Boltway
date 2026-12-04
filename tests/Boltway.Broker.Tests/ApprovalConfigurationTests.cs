using Boltway.Broker.Approvals;
using Boltway.Broker.Configuration;
using Boltway.Broker.DependencyInjection;
using Boltway.Broker.Host;
using Boltway.Broker.Matching;
using Boltway.Broker.Rules;
using Boltway.Broker.Secrets;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.Broker.Tests;

/// <summary>
/// S-83 for approvals: what approvals need is checked at startup and reported with everything else,
/// and an <c>approve</c> rule on a broker that cannot ask anybody does not start.
/// </summary>
public sealed class ApprovalConfigurationTests : IDisposable
{
    private readonly TempRuleFile _approveRules = new(ApprovalTests.Rules);
    private readonly string _directory = Directory.CreateTempSubdirectory("broker-passkeys-").FullName;

    public void Dispose()
    {
        _approveRules.Dispose();
        Directory.Delete(_directory, recursive: true);
    }

    private Dictionary<string, string?> Settings(params (string Name, string? Value)[] overrides)
    {
        var settings = BrokerHostFixture.Settings(_approveRules.Path);
        settings["APPROVAL_ORIGIN"] = BrokerHostFixture.Resource;
        settings["APPROVAL_SIGN_IN_CLIENT_ID"] = BrokerHostFixture.SignInClient;
        settings["PASSKEY_FILE"] = Path.Combine(_directory, "passkeys.json");

        foreach (var (name, value) in overrides)
        {
            settings[name] = value;
        }

        return settings;
    }

    private static ServiceCollection Container()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ISecretSource>(new FixedSecretSource());
        return services;
    }

    private static BrokerConfigurationException StartWith(Dictionary<string, string?> settings) =>
        Assert.Throws<BrokerConfigurationException>(() =>
            BrokerHost.AddServices(Container(), new ConfigurationBuilder().AddInMemoryCollection(settings).Build()));

    [Fact]
    public void S83_an_approve_rule_without_approvals_configured_is_a_failed_start()
    {
        var thrown = StartWith(Settings(("APPROVAL_ORIGIN", null), ("APPROVAL_SIGN_IN_CLIENT_ID", null), ("PASSKEY_FILE", null)));

        var problem = Assert.Single(thrown.Problems);
        Assert.Equal("RULE_FILE", problem.Setting);
        Assert.Contains("client-a-admin-needs-a-person", problem.Problem, StringComparison.Ordinal);
        Assert.Contains("approvals are not configured", problem.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public void S83_control_the_same_rules_with_approvals_configured_start()
    {
        var services = Container();

        BrokerHost.AddServices(services, new ConfigurationBuilder().AddInMemoryCollection(Settings()).Build());

        Assert.Contains(services, d => d.ServiceType == typeof(IPasskeyStore) && d.ImplementationInstance is FilePasskeyStore);
    }

    [Fact]
    public void S83_every_approval_problem_is_named_by_its_variable_in_one_exception()
    {
        var thrown = StartWith(Settings(
            ("APPROVAL_ORIGIN", "https://broker.example.com/"),
            ("APPROVAL_SIGN_IN_CLIENT_ID", null),
            ("APPROVAL_TOKEN_ENDPOINT", "http://auth.example.com/token"),
            ("PASSKEY_FILE", Path.Combine(_directory, "missing", "passkeys.json"))));

        Assert.Equal(
            ["APPROVAL_ORIGIN", "APPROVAL_SIGN_IN_CLIENT_ID", "APPROVAL_TOKEN_ENDPOINT", "PASSKEY_FILE"],
            thrown.Problems.Select(p => p.Setting).Order(StringComparer.Ordinal));
    }

    [Theory]
    [InlineData("https://Broker.example.com")]
    [InlineData("https://broker.example.com:443")]
    [InlineData("https://broker.example.com/approve")]
    [InlineData("http://broker.example.com")]
    public void S83_an_origin_not_written_as_a_browser_writes_it_is_refused(string origin)
    {
        // A passkey's client data carries the browser's serialization byte for byte; any other
        // spelling here would refuse every approval as origin_mismatch, so it refuses to start instead.
        var thrown = StartWith(Settings(("APPROVAL_ORIGIN", origin)));

        Assert.Equal("APPROVAL_ORIGIN", Assert.Single(thrown.Problems).Setting);
    }

    [Theory]
    [InlineData("example.com", true)]
    [InlineData("broker.example.com", true)]
    [InlineData("other.example.com", false)]
    [InlineData("example.net", false)]
    public void S83_the_RP_ID_is_the_origins_host_or_a_parent(string rpId, bool starts)
    {
        var settings = Settings(("APPROVAL_RP_ID", rpId));

        if (starts)
        {
            BrokerHost.AddServices(Container(), new ConfigurationBuilder().AddInMemoryCollection(settings).Build());
        }
        else
        {
            Assert.Equal("APPROVAL_RP_ID", Assert.Single(StartWith(settings).Problems).Setting);
        }
    }

    [Fact]
    public void S80_a_challenge_lifetime_over_three_minutes_is_refused()
    {
        var services = Container();

        var thrown = Assert.Throws<BrokerConfigurationException>(() => services.AddBoltwayBroker(o =>
        {
            BrokerHostFixture.Configure(o, _approveRules.Path);
            o.Approval.PublicOrigin = BrokerHostFixture.Resource;
            o.Approval.SignInClientId = BrokerHostFixture.SignInClient;
            o.Approval.ChallengeLifetime = TimeSpan.FromMinutes(3) + TimeSpan.FromSeconds(1);
        }));

        Assert.Equal("Approval.ChallengeLifetime", Assert.Single(thrown.Problems).Setting);
    }

    [Fact]
    public async Task N06_an_approve_rule_from_a_replaced_source_on_a_broker_without_approvals_is_refused_as_approval_not_available()
    {
        // A rule source registered first is not read by the startup check, so this is the one way an
        // approve rule reaches a broker that cannot hold it: it is refused, not held for nobody.
        var rules = new LoadedRuleSource(new RuleSet(
        [
            new BrokerRule(
                "client-a-admin", "client-a", RuleEffect.Approve, ["service-a"],
                [KeyValuePair.Create("administration", PermissionLevel.Write)], approvers: ["approver-1"]),
        ]));

        await using var broker = await BrokerHostFixture.StartAsync(before: services => services.AddSingleton<IBrokerRuleSource>(rules));

        using var response = await broker.MintAsync(ApprovalTests.AskAdmin);

        Assert.Equal(System.Net.HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("\"approval_not_available\"", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }
}
