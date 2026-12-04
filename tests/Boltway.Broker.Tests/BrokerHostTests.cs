using System.Net;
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
/// The host: S-71 a resource server of one authorization server and nothing else, N-06 no route
/// with nothing behind it, and S-76/S-83 configuration reported whole at startup.
/// </summary>
public sealed class BrokerHostTests
{
    // ---- S-71: whose tokens open the broker ---------------------------------------------------

    [Fact]
    public async Task S71_health_answers_without_a_token()
    {
        await using var broker = await BrokerHostFixture.StartAsync();

        using var response = await broker.SendAsync(HttpMethod.Get, "/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("""{"status":"ok"}""", await response.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData("GET", "/")]
    [InlineData("GET", "/v1")]
    [InlineData("POST", "/v1/github/token")]
    [InlineData("GET", "/rules.json")]
    [InlineData("DELETE", "/health/x")]
    public async Task S71_every_other_path_needs_a_token(string method, string path)
    {
        await using var broker = await BrokerHostFixture.StartAsync();

        using var response = await broker.SendAsync(new HttpMethod(method), path);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);

        // The challenge points at a document the broker serves, so a client has somewhere to go.
        var challenge = Assert.Single(response.Headers.WwwAuthenticate);
        Assert.Contains("resource_metadata=\"https://broker.example.com/.well-known/oauth-protected-resource\"", challenge.Parameter, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("GET", "/")]
    [InlineData("POST", "/v1/github/token")]
    [InlineData("GET", "/rules.json")]
    public async Task N06_control_with_a_valid_token_there_is_still_nothing_there(string method, string path)
    {
        // The token is accepted, and the answer is 404: no mint route exists yet, and none is mapped
        // that would answer with nothing behind it.
        await using var broker = await BrokerHostFixture.StartAsync();

        using var response = await broker.SendAsync(new HttpMethod(method), path, BrokerHostFixture.Token());

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task S71_a_token_the_same_server_issued_for_another_resource_is_refused()
    {
        await using var broker = await BrokerHostFixture.StartAsync();

        var elsewhere = BrokerHostFixture.Token(audience: BrokerHostFixture.OtherResource);

        using var response = await broker.SendAsync(HttpMethod.Get, "/v1", elsewhere);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("invalid_token", Assert.Single(response.Headers.WwwAuthenticate).Parameter, StringComparison.Ordinal);
    }

    [Fact]
    public async Task S71_a_token_naming_another_issuer_is_refused()
    {
        await using var broker = await BrokerHostFixture.StartAsync();

        var stranger = BrokerHostFixture.Token(issuer: "https://other-auth.example.com");

        using var response = await broker.SendAsync(HttpMethod.Get, "/v1", stranger);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task S71_control_a_token_for_the_broker_from_its_issuer_is_accepted()
    {
        await using var broker = await BrokerHostFixture.StartAsync();

        using var response = await broker.SendAsync(HttpMethod.Get, "/v1", BrokerHostFixture.Token());

        Assert.NotEqual(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.NotEqual(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task S71_the_metadata_names_the_broker_and_its_one_authorization_server()
    {
        await using var broker = await BrokerHostFixture.StartAsync();

        using var response = await broker.SendAsync(HttpMethod.Get, "/.well-known/oauth-protected-resource");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("\"resource\":\"https://broker.example.com\"", body, StringComparison.Ordinal);
        Assert.Contains("\"authorization_servers\":[\"https://auth.example.com\"]", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task S76_the_host_holds_the_rules_its_file_named()
    {
        await using var broker = await BrokerHostFixture.StartAsync();

        var authorizer = broker.Services.GetRequiredService<CredentialRequestAuthorizer>();

        var allowed = authorizer.Decide("client-a", Rule.Ask(["service-a"], ("contents", PermissionLevel.Read)));
        var refused = authorizer.Decide("client-b", Rule.Ask(["service-a"], ("contents", PermissionLevel.Read)));

        Assert.Equal("client-a-reads", allowed.RuleId);
        Assert.Equal(DecisionReason.NoRuleForClient, refused.Reason);
    }

    // ---- S-76 and S-83: configuration is whole, and reported whole -----------------------------

    /// <summary>A container the way a deployment hands it to the host: with a secret source, unless told otherwise.</summary>
    private static ServiceCollection Container(bool withSecretSource = true)
    {
        var services = new ServiceCollection();

        if (withSecretSource)
        {
            services.AddSingleton<ISecretSource>(new FixedSecretSource());
        }

        return services;
    }

    private static BrokerConfigurationException StartWith(Dictionary<string, string?> settings, bool withSecretSource = true)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();

        return Assert.Throws<BrokerConfigurationException>(() => BrokerHost.AddServices(Container(withSecretSource), configuration));
    }

    [Fact]
    public void S83_every_missing_setting_is_named_in_one_exception()
    {
        var thrown = StartWith([], withSecretSource: false);

        Assert.Equal(
            ["AUTHORIZATION_SERVER", "RESOURCE", "RULE_FILE", "SECRET_DIRECTORY"],
            thrown.Problems.Select(p => p.Setting).Order(StringComparer.Ordinal));

        foreach (var setting in new[] { "AUTHORIZATION_SERVER", "RESOURCE", "RULE_FILE", "SECRET_DIRECTORY" })
        {
            Assert.Contains(setting, thrown.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void S83_a_bad_issuer_a_bad_resource_and_a_bad_rule_file_are_reported_together()
    {
        using var rules = new TempRuleFile("""{ "rules": [ { "id": "a", "client_id": "*", "effect": "permit" } ] }""");

        var thrown = StartWith(new(StringComparer.Ordinal)
        {
            ["AUTHORIZATION_SERVER"] = "http://auth.example.com",
            ["RESOURCE"] = "https://broker.example.com/",
            ["RULE_FILE"] = rules.Path,
        });

        Assert.Contains(thrown.Problems, p => p.Setting == "AUTHORIZATION_SERVER");
        Assert.Contains(thrown.Problems, p => p.Setting == "RESOURCE");

        var ruleProblems = thrown.Problems.Where(p => p.Setting == "RULE_FILE").Select(p => p.Problem).ToList();
        Assert.Contains(ruleProblems, p => p.Contains("rules[0].client_id", StringComparison.Ordinal));
        Assert.Contains(ruleProblems, p => p.Contains("rules[0].effect", StringComparison.Ordinal));
        Assert.Contains(ruleProblems, p => p.Contains("'repositories'", StringComparison.Ordinal));
    }

    [Fact]
    public void S76_a_rule_file_that_does_not_exist_stops_the_host()
    {
        var settings = BrokerHostFixture.Settings(Path.Combine(Path.GetTempPath(), "absent-" + Guid.NewGuid().ToString("N") + ".json"));

        var thrown = StartWith(settings);

        Assert.Equal("RULE_FILE", Assert.Single(thrown.Problems).Setting);
    }

    [Fact]
    public void S83_a_host_with_no_SECRET_DIRECTORY_refuses_to_start_naming_it()
    {
        using var rules = new TempRuleFile(BrokerHostFixture.DefaultRules);

        var thrown = StartWith(BrokerHostFixture.Settings(rules.Path), withSecretSource: false);

        // Named by the variable an operator sets, and only once: the library's own "no ISecretSource"
        // would send somebody looking for a registration call they cannot make.
        var problem = Assert.Single(thrown.Problems);
        Assert.Equal("SECRET_DIRECTORY", problem.Setting);
        Assert.Contains("missing", problem.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public void S83_a_SECRET_DIRECTORY_that_does_not_exist_is_reported_with_every_other_problem()
    {
        var absent = Path.Combine(Path.GetTempPath(), "absent-" + Guid.NewGuid().ToString("N"));

        var thrown = StartWith(new(StringComparer.Ordinal) { ["SECRET_DIRECTORY"] = absent }, withSecretSource: false);

        Assert.Equal(
            ["AUTHORIZATION_SERVER", "RESOURCE", "RULE_FILE", "SECRET_DIRECTORY"],
            thrown.Problems.Select(p => p.Setting).Order(StringComparer.Ordinal));
        Assert.Contains(absent, thrown.Problems.Single(p => p.Setting == "SECRET_DIRECTORY").Problem, StringComparison.Ordinal);
    }

    [Fact]
    public void S83_control_with_SECRET_DIRECTORY_the_host_starts_and_reads_secrets_from_files()
    {
        using var rules = new TempRuleFile(BrokerHostFixture.DefaultRules);
        using var secrets = new TempSecretDirectory();

        var settings = BrokerHostFixture.Settings(rules.Path);
        settings["SECRET_DIRECTORY"] = secrets.Directory;
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();

        var services = Container(withSecretSource: false);
        BrokerHost.AddServices(services, configuration);

        Assert.IsType<FileSecretSource>(Assert.Single(services, d => d.ServiceType == typeof(ISecretSource)).ImplementationInstance);
    }

    [Fact]
    public void A_secret_source_registered_before_the_host_wins_and_SECRET_DIRECTORY_is_not_read()
    {
        // The same rule as the rule source's: a deployment that builds on BrokerHost with a source of
        // its own is not made to point a setting at a directory it does not use.
        using var rules = new TempRuleFile(BrokerHostFixture.DefaultRules);
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(BrokerHostFixture.Settings(rules.Path)).Build();

        var services = Container();
        BrokerHost.AddServices(services, configuration);

        Assert.IsType<FixedSecretSource>(Assert.Single(services, d => d.ServiceType == typeof(ISecretSource)).ImplementationInstance);
    }

    [Fact]
    public void S83_a_library_host_with_no_secret_source_is_told_where_to_register_one()
    {
        using var rules = new TempRuleFile(BrokerHostFixture.DefaultRules);

        var thrown = Assert.Throws<BrokerConfigurationException>(() => new ServiceCollection().AddBoltwayBroker(o =>
        {
            o.AuthorizationServer = BrokerHostFixture.Issuer;
            o.Resource = BrokerHostFixture.Resource;
            o.RuleFile = rules.Path;
        }));

        var problem = Assert.Single(thrown.Problems);
        Assert.Equal(nameof(ISecretSource), problem.Setting);
        Assert.Contains("before AddBoltwayBroker", problem.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public void S76_control_a_complete_configuration_starts()
    {
        using var rules = new TempRuleFile(BrokerHostFixture.DefaultRules);
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(BrokerHostFixture.Settings(rules.Path)).Build();

        BrokerHost.AddServices(Container(), configuration);
    }

    [Fact]
    public void The_secret_source_is_the_one_registered_and_the_library_adds_none_of_its_own()
    {
        using var rules = new TempRuleFile(BrokerHostFixture.DefaultRules);
        var source = new FixedSecretSource();

        var services = new ServiceCollection();
        services.AddSingleton<ISecretSource>(source);
        services.AddBoltwayBroker(o =>
        {
            o.AuthorizationServer = BrokerHostFixture.Issuer;
            o.Resource = BrokerHostFixture.Resource;
            o.RuleFile = rules.Path;
        });

        // One registration: a default added beside it would be a second source that some resolver,
        // an IEnumerable<ISecretSource> one say, could pick up instead.
        Assert.Single(services, d => d.ServiceType == typeof(ISecretSource));
        Assert.Same(source, services.BuildServiceProvider().GetRequiredService<ISecretSource>());
    }

    // ---- Seams: TryAdd, and which side of the call a replacement goes on -----------------------

    [Fact]
    public async Task A_rule_source_registered_before_wins_and_no_rule_file_is_read()
    {
        var replacement = new LoadedRuleSource(Rule.Set(Rule.Allow("from-replacement", "client-b", ["service-b"], ("contents", PermissionLevel.Read))));

        await using var broker = await BrokerHostFixture.StartAsync(
            rules: "this file is never read, so it does not have to parse",
            before: services => services.AddSingleton<IBrokerRuleSource>(replacement));

        var decision = broker.Services.GetRequiredService<CredentialRequestAuthorizer>()
            .Decide("client-b", Rule.Ask(["service-b"], ("contents", PermissionLevel.Read)));

        Assert.Equal("from-replacement", decision.RuleId);
    }

    [Fact]
    public void A_matcher_registered_before_wins()
    {
        using var rules = new TempRuleFile(BrokerHostFixture.DefaultRules);

        var replaced = Container();
        replaced.AddSingleton<IBrokerRuleMatcher, RefuseAll>();
        replaced.AddBoltwayBroker(o => Configure(o, rules.Path));

        var plain = Container();
        plain.AddBoltwayBroker(o => Configure(o, rules.Path));

        Assert.IsType<RefuseAll>(replaced.BuildServiceProvider().GetRequiredService<IBrokerRuleMatcher>());
        Assert.IsType<RuleMatcher>(plain.BuildServiceProvider().GetRequiredService<IBrokerRuleMatcher>());

        static void Configure(BrokerOptions options, string path)
        {
            options.AuthorizationServer = BrokerHostFixture.Issuer;
            options.Resource = BrokerHostFixture.Resource;
            options.RuleFile = path;
        }
    }

    [Fact]
    public void A_rule_source_registered_after_does_not_spare_the_rule_file()
    {
        // The check runs inside AddBoltwayBroker, so it can only see what was registered before it.
        var services = Container();

        var thrown = Assert.Throws<BrokerConfigurationException>(() => services.AddBoltwayBroker(o =>
        {
            o.AuthorizationServer = BrokerHostFixture.Issuer;
            o.Resource = BrokerHostFixture.Resource;
        }));

        Assert.Equal(nameof(BrokerOptions.RuleFile), Assert.Single(thrown.Problems).Setting);
    }

    internal sealed class RefuseAll : IBrokerRuleMatcher
    {
        public BrokerDecision Match(string clientId, CredentialRequest request, RuleSet rules) =>
            BrokerDecision.Refused(clientId, request, DecisionReason.NoRuleForClient);
    }
}
