using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Boltway.OAuth.Tokens;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;

namespace Boltway.AuthorizationServer.Host.Tests;

/// <summary>
/// With <c>OTEL_EXPORTER_OTLP_ENDPOINT</c> set, the host's logs, metrics and traces all arrive there.
/// </summary>
/// <remarks>
/// <para>
/// <b>A version bump stopped every metric, and everything stayed green.</b> The OpenTelemetry SDK
/// went to 1.21.0 and the OTLP exporter stayed at 1.19.1. The exporter reads fields that are internal
/// to the SDK, 1.21.0 no longer had one of them, and every batch that held a histogram was dropped
/// with a <c>MissingFieldException</c> on its way out. The pair restored, because the exporter asks
/// for a minimum SDK and no maximum. It built, because nothing here touches that field. Logs and
/// traces kept arriving, and the one report of it was an event on the exporter's own
/// <c>EventSource</c>, which reaches no log. A deployment ran without metrics for nine days (found
/// 2026-12-24).
/// </para>
/// <para>
/// So the question is put to the whole host, which is the only place those versions meet.
/// </para>
/// </remarks>
public sealed class HostTelemetryTests
{
    [Fact]
    public async Task Every_signal_reaches_the_collector()
    {
        await using var collector = await Collector.StartAsync();
        await using var host = new AuthorizationServerHost(collector.Address);
        using var client = host.CreateClient();

        // A request is measured when it ends, and it ends after its response has gone out. Its trace is
        // written last, and this listener hears of it after the host's, which was added first. It samples
        // for itself, so a host that no longer traces fails below instead of hanging here.
        var ended = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "Microsoft.AspNetCore",
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllData,
            ActivityStopped = _ => ended.TrySetResult(),
        };
        ActivitySource.AddActivityListener(listener);

        using var response = await client.GetAsync("/.well-known/openid-configuration");
        response.EnsureSuccessStatusCode();
        await ended.Task;

        // Each returns once the collector has answered.
        host.Services.GetRequiredService<LoggerProvider>().ForceFlush();
        host.Services.GetRequiredService<MeterProvider>().ForceFlush();
        host.Services.GetRequiredService<TracerProvider>().ForceFlush();

        // All three at once, because the failure then names the missing one and shows that the other
        // two got through the same endpoint.
        Assert.Equal(["/v1/logs", "/v1/metrics", "/v1/traces"], collector.Paths);

        // A histogram by name: that is the instrument that broke, and a request carrying only
        // counters would satisfy the line above.
        Assert.Contains("http.server.request.duration", collector.Sent("/v1/metrics"), StringComparison.Ordinal);
    }

    /// <summary>The host as an image starts it, with the settings it refuses to start without.</summary>
    private sealed class AuthorizationServerHost(string collector) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            // Development would add the user secrets of whoever runs this.
            builder.UseEnvironment(Environments.Production);

            builder.UseSetting("ISSUER", "https://auth.example.com");
            builder.UseSetting("SIGNING_KEYS", "[" + DurableSigningKeys.NewRsaEntry("test") + "]");
            builder.UseSetting("REFRESH_TOKEN_DERIVATION_KEY", Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
            builder.UseSetting("RESOURCES", """{"https://api.example.com":{"name":"API","scopes":"read"}}""");

            // Empty rather than left out, so a DATABASE_URL in the shell that runs this is not used.
            builder.UseSetting("DATABASE_URL", "");
            builder.UseSetting("SQLITE_PATH", ":memory:");

            builder.UseSetting("OTEL_EXPORTER_OTLP_ENDPOINT", collector);
            builder.UseSetting("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf");
        }
    }

    /// <summary>An OTLP endpoint that answers 200 and keeps what it was sent.</summary>
    /// <remarks>
    /// ASP.NET Core in this same process, so the host's instrumentation measures these requests too.
    /// That is why nothing above counts them.
    /// </remarks>
    private sealed class Collector : IAsyncDisposable
    {
        private readonly ConcurrentQueue<(string Path, string Body)> _received = new();
        private readonly IHost _server;

        private Collector()
        {
            _server = new HostBuilder()
                .ConfigureWebHost(web => web
                    .UseKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0))
                    .Configure(app => app.Run(ReceiveAsync)))
                .Build();
        }

        public string Address => _server.Services.GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!.Addresses.Single();

        public IEnumerable<string> Paths => _received.Select(r => r.Path).Distinct().Order(StringComparer.Ordinal);

        public static async Task<Collector> StartAsync()
        {
            var collector = new Collector();
            await collector._server.StartAsync();

            return collector;
        }

        public string Sent(string path) =>
            string.Concat(_received.Where(r => r.Path == path).Select(r => r.Body));

        private async Task ReceiveAsync(HttpContext context)
        {
            // Protobuf, read as text: names travel as UTF-8, and a name is all that is looked for.
            using var reader = new StreamReader(context.Request.Body, Encoding.UTF8);
            _received.Enqueue((context.Request.Path, await reader.ReadToEndAsync()));
        }

        public async ValueTask DisposeAsync()
        {
            await _server.StopAsync();
            _server.Dispose();
        }
    }
}
