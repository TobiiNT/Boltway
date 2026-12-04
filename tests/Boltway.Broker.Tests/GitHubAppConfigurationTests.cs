using System.Net;
using Boltway.Broker.Configuration;
using Boltway.Broker.DependencyInjection;
using Boltway.Broker.GitHub;
using Boltway.Broker.Host;
using Boltway.Broker.Secrets;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.Broker.Tests;

/// <summary>
/// The GitHub App's settings: checked at startup with every other setting (S-83), with documented
/// defaults for the API's address and the JWT's lifetime.
/// </summary>
public sealed class GitHubAppConfigurationTests
{
    private static BrokerConfigurationException HostRefuses(Action<Dictionary<string, string?>> change, bool fileSource = false)
    {
        using var rules = new TempRuleFile(BrokerHostFixture.DefaultRules);
        using var secrets = new TempSecretDirectory();

        var settings = BrokerHostFixture.Settings(rules.Path);
        change(settings);

        var services = new ServiceCollection();

        if (fileSource)
        {
            settings["SECRET_DIRECTORY"] = secrets.Directory;
        }
        else
        {
            services.AddSingleton<ISecretSource>(new FixedSecretSource());
        }

        var configuration = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();

        return Assert.Throws<BrokerConfigurationException>(() => BrokerHost.AddServices(services, configuration));
    }

    [Fact]
    public void The_defaults_are_githubs_public_API_and_a_five_minute_JWT()
    {
        var options = new GitHubAppOptions();

        Assert.Equal("https://api.github.com", options.ApiBaseUrl);
        Assert.Equal(TimeSpan.FromMinutes(5), options.JwtLifetime);
        Assert.Equal(TimeSpan.FromMinutes(10), GitHubAppOptions.MaxJwtLifetime);
        Assert.Equal(TimeSpan.FromSeconds(60), GitHubAppOptions.IssuedAtBackdate);
    }

    [Theory]
    [InlineData("GITHUB_APP_ID", "12a")]
    [InlineData("GITHUB_APP_ID", " 12345")]
    [InlineData("GITHUB_APP_ID", "-1")]
    [InlineData("GITHUB_APP_INSTALLATION_ID", "1/2")]
    [InlineData("GITHUB_APP_INSTALLATION_ID", "12345678901234567890")]
    [InlineData("GITHUB_API_URL", "http://api.github.example")]
    [InlineData("GITHUB_API_URL", "https://api.github.example/?x=1")]
    [InlineData("GITHUB_API_URL", "not a url")]
    [InlineData("GITHUB_APP_JWT_LIFETIME_SECONDS", "0")]
    [InlineData("GITHUB_APP_JWT_LIFETIME_SECONDS", "601")]
    [InlineData("GITHUB_APP_JWT_LIFETIME_SECONDS", "five")]
    [InlineData("GITHUB_APP_JWT_LIFETIME_SECONDS", "-30")]
    public void S83_a_bad_GitHub_setting_is_named_by_its_variable(string setting, string value)
    {
        var thrown = HostRefuses(s => s[setting] = value);

        Assert.Equal(setting, Assert.Single(thrown.Problems).Setting);
    }

    [Fact]
    public void S83_every_missing_GitHub_setting_is_reported_with_every_other_problem()
    {
        var thrown = HostRefuses(s =>
        {
            s.Remove("GITHUB_APP_ID");
            s.Remove("GITHUB_APP_INSTALLATION_ID");
            s.Remove("GITHUB_APP_PRIVATE_KEY_SECRET");
            s["GITHUB_API_URL"] = "http://api.github.example";
            s["GITHUB_APP_JWT_LIFETIME_SECONDS"] = "900";
            s["RESOURCE"] = null;
        });

        Assert.Equal(
            ["GITHUB_API_URL", "GITHUB_APP_ID", "GITHUB_APP_INSTALLATION_ID", "GITHUB_APP_JWT_LIFETIME_SECONDS", "GITHUB_APP_PRIVATE_KEY_SECRET", "RESOURCE"],
            thrown.Problems.Select(p => p.Setting).Order(StringComparer.Ordinal));
    }

    [Theory]
    [InlineData("../github-app-key")]
    [InlineData(".github-app-key")]
    [InlineData("keys/github-app-key")]
    public void S83_a_key_id_the_file_source_would_refuse_is_reported_at_startup(string id)
    {
        var thrown = HostRefuses(s => s["GITHUB_APP_PRIVATE_KEY_SECRET"] = id, fileSource: true);

        Assert.Equal("GITHUB_APP_PRIVATE_KEY_SECRET", Assert.Single(thrown.Problems).Setting);
    }

    [Fact]
    public void S83_control_a_plain_key_id_with_the_file_source_starts()
    {
        using var rules = new TempRuleFile(BrokerHostFixture.DefaultRules);
        using var secrets = new TempSecretDirectory();

        var settings = BrokerHostFixture.Settings(rules.Path);
        settings["SECRET_DIRECTORY"] = secrets.Directory;
        settings["GITHUB_APP_JWT_LIFETIME_SECONDS"] = "600";

        BrokerHost.AddServices(new ServiceCollection(), new ConfigurationBuilder().AddInMemoryCollection(settings).Build());
    }

    [Fact]
    public void S83_a_library_host_is_told_the_option_by_its_member_name()
    {
        using var rules = new TempRuleFile(BrokerHostFixture.DefaultRules);
        var services = new ServiceCollection();
        services.AddSingleton<ISecretSource>(new FixedSecretSource());

        var thrown = Assert.Throws<BrokerConfigurationException>(() => services.AddBoltwayBroker(o =>
        {
            BrokerHostFixture.Configure(o, rules.Path);
            o.GitHub.AppId = null;
            o.GitHub.MaxResponseBytes = 0;
        }));

        Assert.Equal(["GitHub.AppId", "GitHub.MaxResponseBytes"], thrown.Problems.Select(p => p.Setting).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task An_enterprise_API_base_URL_is_where_the_mint_goes()
    {
        // GitHub Enterprise Server's REST API lives under a path, by its documentation. The base URL
        // keeps its path and loses a trailing slash.
        await using var gitHub = await FakeGitHub.StartAsync();
        await using var broker = await BrokerHostFixture.StartAsync(gitHub: gitHub, apiPath: "/api/v3/");

        using var response = await broker.MintAsync("""{"repositories":["service-a"],"permissions":{"contents":"read"}}""");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(
            $"/api/v3/app/installations/{BrokerHostFixture.InstallationId}/access_tokens",
            Assert.Single(gitHub.Requests).Path);
    }
}
