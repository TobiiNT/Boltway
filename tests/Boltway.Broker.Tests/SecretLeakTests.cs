using System.Globalization;
using System.Net;
using System.Text.Json;
using Boltway.Broker.Configuration;
using Boltway.Broker.Host;
using Boltway.Broker.Matching;
using Boltway.Broker.Rules;
using Boltway.Broker.Secrets;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Boltway.Broker.Tests;

/// <summary>
/// S-77: no secret and no caller's credential leaves in a log line, an exception or a refusal.
/// </summary>
/// <remarks>
/// <para>
/// Every assertion searches for a distinctive marker rather than for the absence of a word like
/// "secret", because a leak does not announce itself. The markers are long, random-looking and
/// appear nowhere else in the repository, so a hit means the value travelled.
/// </para>
/// <para>
/// <b>What this does not yet prove, said plainly.</b> Nothing in the broker reads a secret on a
/// request today: <c>FileSecretSource</c> exists and the host registers it, but no signer calls it.
/// The paths swept below are every refusal and failure path that exists - the bearer gate's 401s,
/// each matcher refusal, the startup failures, and every way the file source refuses a read - with a
/// secret holding the marker in reach the whole time. The sweep becomes a test of the mint path when
/// it is built, by adding it to the list.
/// </para>
/// </remarks>
public sealed class SecretLeakTests
{
    private const string SecretMarker = "s3cr3t-marker-5b0e8d2c41f7";

    // ---- The type itself ----------------------------------------------------------------------

    [Fact]
    public void S77_every_printed_form_of_a_secret_is_the_redaction()
    {
        var secret = new SecretValue(SecretMarker);

        string[] printed =
        [
            secret.ToString(),
            $"{secret}",
            $"{secret:X}",
            string.Format(CultureInfo.InvariantCulture, "{0}", secret),
            string.Concat("key=", secret),
            JsonSerializer.Serialize(secret),
            JsonSerializer.Serialize(new { key = secret }),
            new InvalidOperationException($"failed with {secret}").Message,
        ];

        foreach (var text in printed)
        {
            Assert.DoesNotContain(SecretMarker, text, StringComparison.Ordinal);
            Assert.Contains(SecretValue.Redacted, text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void S77_a_secret_as_a_structured_log_property_is_the_redaction()
    {
        var sink = new LogSink();
        using var factory = LoggerFactory.Create(b => b.AddProvider(sink).SetMinimumLevel(LogLevel.Trace));
        var logger = factory.CreateLogger("test");

#pragma warning disable CA1848, CA2254 // A caller writing exactly the careless line this guards against.
        logger.LogError("Signing failed with key {Key}", new SecretValue(SecretMarker));
#pragma warning restore CA1848, CA2254

        var line = Assert.Single(sink.Events);
        Assert.DoesNotContain(SecretMarker, line.Everything(), StringComparison.Ordinal);
        Assert.Equal(SecretValue.Redacted, line.Property("Key"));
    }

    [Fact]
    public void S77_a_secret_is_never_read_from_json()
    {
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<SecretValue>("\"" + SecretMarker + "\""));
    }

    [Fact]
    public void S77_control_the_value_is_still_there_for_the_one_permitted_reader()
    {
        // The redaction is a property of printing, not a lost value. Who may call Reveal is held by
        // BrokerRuleTests.Only_the_named_types_reveal_a_secret in the architecture suite.
        Assert.Equal(SecretMarker, new SecretValue(SecretMarker).Reveal());
    }

    // ---- Every refusal and failure path the broker has ---------------------------------------

    [Fact]
    public async Task S77_no_refusal_or_failure_path_logs_or_returns_a_secret_or_the_callers_token()
    {
        await using var broker = await BrokerHostFixture.StartAsync(
            before: services => services.AddSingleton<ISecretSource>(new FixedSecretSource(("upstream-key", SecretMarker))));

        var validToken = BrokerHostFixture.Token();
        var wrongAudience = BrokerHostFixture.Token(audience: BrokerHostFixture.OtherResource);

        // A token that cannot be valid and carries a marker of its own in every segment.
        const string BadTokenMarker = "bearer-marker-9d41a7c3e2b6";
        var badToken = $"eyJ{BadTokenMarker}.eyJ{BadTokenMarker}.{BadTokenMarker}";

        // Each token, and the signature segment on its own: a log line that printed "the token's
        // signature" would not contain the whole token and would still be a leak.
        string[] callerMarkers =
        [
            validToken, validToken.Split('.')[2],
            wrongAudience, wrongAudience.Split('.')[2],
            badToken, BadTokenMarker,
        ];

        var bodies = new List<string>();

        async Task Drive(HttpMethod method, string path, string? token, HttpStatusCode expected)
        {
            using var response = await broker.SendAsync(method, path, token);
            Assert.Equal(expected, response.StatusCode);
            bodies.Add(await response.Content.ReadAsStringAsync());
            bodies.Add(string.Join("\n", response.Headers.Select(h => h.Key + ": " + string.Join(",", h.Value))));
        }

        await Drive(HttpMethod.Post, "/v1/github/token", null, HttpStatusCode.Unauthorized);
        await Drive(HttpMethod.Post, "/v1/github/token", badToken, HttpStatusCode.Unauthorized);
        // Not a b64token at all: RFC 6750 makes that invalid_request, a 400, rather than a 401.
        await Drive(HttpMethod.Post, "/v1/github/token", "two words " + BadTokenMarker, HttpStatusCode.BadRequest);
        await Drive(HttpMethod.Post, "/v1/github/token", wrongAudience, HttpStatusCode.Unauthorized);

        // The control: the same path with a good token is not refused by the gate, so the sweep
        // above was through the gate's refusals rather than through a host that refuses everything.
        await Drive(HttpMethod.Post, "/v1/github/token", validToken, HttpStatusCode.NotFound);

        // Every matcher refusal, through the authorizer that writes the decision line.
        var authorizer = broker.Services.GetRequiredService<CredentialRequestAuthorizer>();
        var decisions = new[]
        {
            authorizer.Decide("client-a", Rule.Ask([])),
            authorizer.Decide("client-z", Rule.Ask(["service-a"], ("contents", PermissionLevel.Read))),
            authorizer.Decide("client-a", Rule.Ask(["service-a"], ("contents", PermissionLevel.Write))),
        };

        Assert.Equal(
            [DecisionReason.EmptyRequest, DecisionReason.NoRuleForClient, DecisionReason.NotCoveredByOneRule],
            decisions.Select(d => d.Reason));

        bodies.AddRange(decisions.Select(d => d.Description));

        var everything = string.Join("\n", broker.Logs.Events.Select(e => e.Everything()).Concat(bodies));

        // The control on the sweep: the gate's rejections and the decisions were logged, so there was
        // something to search.
        Assert.Equal(3, broker.Logs.Decisions.Count);
        Assert.Equal(4, broker.Logs.Events.Count(e => e.EventId.Id == 100 && e.EventId.Name == "Rejection"));

        Assert.DoesNotContain(SecretMarker, everything, StringComparison.Ordinal);

        foreach (var marker in callerMarkers)
        {
            Assert.DoesNotContain(marker, everything, StringComparison.Ordinal);
        }
    }

    // ---- The file source's failure paths ------------------------------------------------------

    [Fact]
    public async Task S77_no_failure_of_the_file_source_carries_the_files_content()
    {
        using var secrets = new TempSecretDirectory();

        // The marker followed by bytes that are not UTF-8: the runtime's decoding error quotes the
        // bytes it could not translate, so the hex of the tail is searched for as well.
        byte[] tail = [0xC3, 0x28, 0xFE, 0xFF];
        secrets.WriteBytes("binary", [.. System.Text.Encoding.ASCII.GetBytes(SecretMarker), .. tail]);
        secrets.Write("open", SecretMarker, TempSecretDirectory.OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        secrets.WriteUnderRoot("outside", SecretMarker);
        Directory.CreateDirectory(Path.Combine(secrets.Directory, "a-directory"));

        string[] ids = ["binary", "absent", "../outside", "a-directory", ".", ""];

        if (!OperatingSystem.IsWindows())
        {
            ids = [.. ids, "open"];
        }

        var source = secrets.Source();
        var failures = new List<string>();

        foreach (var id in ids)
        {
            failures.Add((await Assert.ThrowsAsync<SecretSourceException>(() => source.GetAsync(id, default))).ToString());
        }

        // An operator who points SECRET_DIRECTORY at the key file rather than at its directory.
        failures.AddRange(FileSecretSource.Check(new FileSecretSourceOptions { Directory = Path.Combine(secrets.Directory, "binary") }));

        var everything = string.Join("\n", failures);

        Assert.DoesNotContain(SecretMarker, everything, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToHexString(tail[..1]), everything, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToHexString(tail[2..]), everything, StringComparison.Ordinal);

        // The control: with nothing wrong, the same marker comes back, so the files above held it.
        secrets.Write("good", SecretMarker);
        Assert.Equal(SecretMarker, (await source.GetAsync("good", default)).Reveal());
    }

    [Fact]
    public void S77_a_startup_failure_repeats_nothing_from_the_rule_file()
    {
        using var rules = new TempRuleFile($$"""
            { "rules": [ { "id": "a", "client_id": "client-a", "effect": "{{SecretMarker}}",
              "repositories": ["service-a"], "permissions": { "contents": "{{SecretMarker}}" },
              "token": "{{SecretMarker}}" } ] }
            """);

        var configuration = new ConfigurationBuilder().AddInMemoryCollection(BrokerHostFixture.Settings(rules.Path)).Build();

        var services = new ServiceCollection();
        services.AddSingleton<ISecretSource>(new FixedSecretSource(("upstream-key", SecretMarker)));

        var thrown = Assert.Throws<BrokerConfigurationException>(() => BrokerHost.AddServices(services, configuration));

        Assert.NotEmpty(thrown.Problems);
        Assert.DoesNotContain(SecretMarker, thrown.ToString(), StringComparison.Ordinal);
    }
}
