using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Boltway.OAuth.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Boltway.Broker.Tests;

/// <summary>One request the fake GitHub received, as it arrived on the socket.</summary>
internal sealed record GitHubRequest(string Method, string Path, IReadOnlyDictionary<string, string> Headers, string Body)
{
    /// <summary>The bearer, without its scheme.</summary>
    internal string Jwt => Headers.GetValueOrDefault("Authorization", string.Empty) is var value
        && value.StartsWith("Bearer ", StringComparison.Ordinal) ? value["Bearer ".Length..] : string.Empty;
}

/// <summary>
/// A GitHub installation-token endpoint on Kestrel, over TLS on a loopback port.
/// </summary>
/// <remarks>
/// <para>
/// Reached through the shipped <see cref="UpstreamEndpointClient"/>, over real TLS, with the real
/// redirect, status and byte-cap handling, so what a test reads off <see cref="Requests"/> is what
/// the guarded transport put on the wire. The two concessions are the federation suite's: the
/// certificate is trusted through the transport's internal test seam, and <see cref="HostName"/>
/// resolves to loopback through an injected resolver.
/// </para>
/// <para>
/// By default it answers as GitHub documents (not measured): <c>201</c> with a token, an expiry, and
/// exactly the repositories and permissions the request asked for. A test replaces
/// <see cref="Respond"/> to make it misbehave.
/// </para>
/// </remarks>
internal sealed class FakeGitHub : IAsyncDisposable
{
    internal const string HostName = "github.example";

    /// <summary>The token it mints. Searched for in every log and refusal.</summary>
    internal const string TokenMarker = "ghs_minted-marker-0c4e7a91b2d6";

    internal const string ExpiresAt = "2026-12-04T13:00:00Z";

    private readonly IHost _host;

    private FakeGitHub(IHost host, int port)
    {
        _host = host;
        BaseUrl = $"https://{HostName}:{port}";
    }

    internal string BaseUrl { get; }

    internal ConcurrentQueue<GitHubRequest> Requests { get; } = new();

    /// <summary>The status and body for a request. <see cref="AsDocumented"/> unless a test sets it.</summary>
    internal Func<GitHubRequest, (int Status, string Body)> Respond { get; set; } = AsDocumented;

    internal static async Task<FakeGitHub> StartAsync()
    {
        FakeGitHub? fake = null;

        var host = await new HostBuilder()
            .ConfigureWebHost(web => web
                .UseKestrel(kestrel => kestrel.Listen(
                    IPAddress.Loopback,
                    0,
                    listen => listen.UseHttps(h => h.ServerCertificate = GitHubCertificate.Certificate)))
                .ConfigureServices(services => services.AddLogging(l => l.SetMinimumLevel(LogLevel.Warning)))
                .Configure(app => app.Run(context => fake!.HandleAsync(context))))
            .StartAsync();

        var address = host.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        fake = new FakeGitHub(host, new Uri(address).Port);

        return fake;
    }

    /// <summary>The shipped transport, pointed at this fake.</summary>
    internal static UpstreamEndpointClient Client() => new(
        new UpstreamEndpointClientOptions
        {
            AllowPrivateAddresses = true,
            ConnectTimeout = TimeSpan.FromSeconds(30),
            TotalTimeout = TimeSpan.FromSeconds(60),
            SslOptionsForTests = GitHubCertificate.ClientOptions(),
        },
        new LoopbackResolver());

    /// <summary>201, a token, and exactly what was asked, in GitHub's documented shape.</summary>
    internal static (int Status, string Body) AsDocumented(GitHubRequest request)
    {
        var asked = JsonNode.Parse(request.Body)!.AsObject();
        var repositories = new JsonArray();
        var id = 1;

        foreach (var name in asked["repositories"]!.AsArray())
        {
            repositories.Add(new JsonObject
            {
                ["id"] = id++,
                ["name"] = name!.GetValue<string>(),
                ["full_name"] = "owner-example/" + name.GetValue<string>(),
            });
        }

        return (201, new JsonObject
        {
            ["token"] = TokenMarker,
            ["expires_at"] = ExpiresAt,
            ["permissions"] = asked["permissions"]!.DeepClone(),
            ["repository_selection"] = "selected",
            ["repositories"] = repositories,
        }.ToJsonString());
    }

    /// <summary>The documented answer with one change made to it.</summary>
    internal static Func<GitHubRequest, (int Status, string Body)> Altered(Action<JsonObject> change) => request =>
    {
        var answer = JsonNode.Parse(AsDocumented(request).Body)!.AsObject();
        change(answer);
        return (201, answer.ToJsonString());
    };

    /// <summary>Verify a JWT with the App key's public half, and read its two halves.</summary>
    internal static (JsonElement Header, JsonElement Payload)? Verify(string jwt, RSA key)
    {
        var parts = jwt.Split('.');

        if (parts.Length != 3)
        {
            return null;
        }

        var signed = key.VerifyData(
            Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]),
            Base64Url.DecodeFromChars(parts[2]),
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        return signed
            ? (JsonDocument.Parse(Base64Url.DecodeFromChars(parts[0])).RootElement,
               JsonDocument.Parse(Base64Url.DecodeFromChars(parts[1])).RootElement)
            : null;
    }

    private async Task HandleAsync(HttpContext context)
    {
        using var reader = new StreamReader(context.Request.Body, Encoding.UTF8);
        var body = await reader.ReadToEndAsync();

        var headers = context.Request.Headers.ToDictionary(h => h.Key, h => h.Value.ToString(), StringComparer.OrdinalIgnoreCase);
        var request = new GitHubRequest(context.Request.Method, context.Request.Path.Value ?? string.Empty, headers, body);
        Requests.Enqueue(request);

        var (status, answer) = Respond(request);
        context.Response.StatusCode = status;
        context.Response.ContentType = "application/json; charset=utf-8";
        await context.Response.WriteAsync(answer);
    }

    public async ValueTask DisposeAsync()
    {
        await _host.StopAsync();
        _host.Dispose();
    }

    private sealed class LoopbackResolver : IAddressResolver
    {
        public Task<IReadOnlyList<IPAddress>> ResolveAsync(string host, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<IPAddress>>([IPAddress.Loopback]);
    }
}

/// <summary>
/// The fake GitHub's certificate, and a client setting that trusts exactly it.
/// </summary>
/// <remarks>
/// A copy of the federation suite's helper rather than a shared one, for the reason it gives: a
/// shared file is a project reference between test assemblies, and this one fronts another host.
/// </remarks>
internal static class GitHubCertificate
{
    internal static X509Certificate2 Certificate { get; } = Create();

    private static X509Certificate2 Create()
    {
        using var rsa = RSA.Create(2048);

        var request = new CertificateRequest($"CN={FakeGitHub.HostName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(FakeGitHub.HostName);
        request.CertificateExtensions.Add(names.Build());

        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), password: null);
    }

    /// <summary>Trust exactly this certificate, so a wrong one still fails.</summary>
    internal static SslClientAuthenticationOptions ClientOptions() => new()
    {
        TargetHost = FakeGitHub.HostName,
        RemoteCertificateValidationCallback = (_, presented, _, _) =>
            presented is not null && presented.GetCertHashString() == Certificate.GetCertHashString(),
    };
}
