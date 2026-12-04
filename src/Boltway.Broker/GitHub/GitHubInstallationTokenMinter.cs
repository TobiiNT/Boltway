using System.Globalization;
using System.Text.Json;
using Boltway.Broker.Matching;
using Boltway.Broker.Rules;
using Boltway.OAuth.Net;

namespace Boltway.Broker.GitHub;

/// <summary>Why a mint that a rule allowed did not produce a credential. Each has its own wire code (S-83).</summary>
internal enum MintFailure
{
    /// <summary><c>secret_unavailable</c>: the secret source could not read the App's private key.</summary>
    SecretUnavailable,

    /// <summary><c>signing_key_invalid</c>: the secret read is not a PEM-encoded RSA private key.</summary>
    SigningKeyInvalid,

    /// <summary><c>upstream_refused</c>: GitHub answered a status other than 201.</summary>
    UpstreamRefused,

    /// <summary><c>upstream_redirected</c>: GitHub answered with a redirect, which is never followed.</summary>
    UpstreamRedirected,

    /// <summary><c>upstream_too_large</c>: the answer was over the configured cap.</summary>
    UpstreamTooLarge,

    /// <summary><c>upstream_timeout</c>: no complete answer within the transport's budget.</summary>
    UpstreamTimeout,

    /// <summary><c>upstream_unreachable</c>: refused by the address check, or the connection failed.</summary>
    UpstreamUnreachable,

    /// <summary><c>upstream_rate_limited</c>: this instance's own outbound budget for the host is spent.</summary>
    UpstreamRateLimited,

    /// <summary><c>upstream_malformed</c>: a 201 whose body is not the documented shape.</summary>
    UpstreamMalformed,

    /// <summary><c>upstream_wider_than_requested</c>: the token GitHub describes covers more than was asked.</summary>
    UpstreamWiderThanRequested,
}

/// <summary>A mint that did not happen, with the operator's detail. Never carries a credential.</summary>
internal sealed class MintFailedException(MintFailure failure, string detail) : Exception(detail)
{
    internal MintFailure Failure { get; } = failure;
}

/// <summary>
/// An installation token GitHub minted and the broker checked. A class with no public member holding
/// the token and no <see cref="object.ToString"/> of its own, so nothing that prints or serializes
/// it by reflection finds the value. Only the two doors in this assembly copy it out, each into the
/// one response that carries it: the route's body, and the MCP tool's result (S-77, S-84).
/// </summary>
internal sealed class MintedInstallationToken
{
    internal MintedInstallationToken(
        string token,
        DateTimeOffset expiresAt,
        IReadOnlyList<string> repositories,
        IReadOnlyList<KeyValuePair<string, string>> permissions)
    {
        Token = token;
        ExpiresAt = expiresAt;
        Repositories = repositories;
        Permissions = permissions;
    }

    internal string Token { get; }

    internal DateTimeOffset ExpiresAt { get; }

    /// <summary>The repositories GitHub says the token covers, each one that was asked for.</summary>
    internal IReadOnlyList<string> Repositories { get; }

    /// <summary>The permissions GitHub says the token carries, each at or below what was asked.</summary>
    internal IReadOnlyList<KeyValuePair<string, string>> Permissions { get; }
}

/// <summary>
/// Asks GitHub for an installation token restricted to exactly an allowed request, and refuses to
/// hand over one that is wider (S-73, S-78).
/// </summary>
/// <remarks>
/// <para>
/// <b>The upstream request carries the request and nothing else.</b> The body is built from the
/// <see cref="CredentialRequest"/> the matcher decided, which holds only what the client named, so
/// the rule's wider allowance is not reachable from here. GitHub documents <c>repositories</c> as
/// accepting repository names for an installation (documentation, not measured).
/// </para>
/// <para>
/// <b>Through the guarded transport, with its defaults.</b> <see cref="UpstreamEndpointClient"/> as
/// the broker registers it: no redirect followed, private and special-use addresses refused, a
/// connection pinned to the address that was checked, 5 seconds to connect and 10 for the whole
/// exchange, at most 600 requests a minute to one host from one instance with a 30 second back-off,
/// and at most <see cref="GitHubAppOptions.MaxResponseBytes"/> read. A replacement registered before
/// <c>AddBoltwayBroker</c> carries its own.
/// </para>
/// <para>
/// <b>GitHub's answer is checked against the request, and a wider one is refused.</b> Every
/// repository it lists must have been asked for, every permission must have been asked for at that
/// level or higher, and <c>repository_selection</c>, where present, must be <c>selected</c>. A token
/// GitHub made wider is not handed out. It still exists at GitHub until it expires, an hour by
/// GitHub's documentation: revoking it is a further call this version does not make. An answer that
/// does not say what the token covers is refused the same way, because "could not tell" is not
/// "not wider". A narrower answer is handed out as GitHub described it, so the reply tells the client
/// what it actually holds.
/// </para>
/// <para>
/// <b>Not measured: whether GitHub adds a permission nobody asked for.</b> If it lists, say,
/// <c>metadata: read</c> on every token, every mint that did not ask for it is refused as wider, and
/// the refusal names the permission. The fix is a rule that allows it and a client that asks for it,
/// not a quiet exception here.
/// </para>
/// <para>
/// <b>Failures name GitHub's status, never its body.</b> An error body can quote the request back,
/// and the request carried the App's JWT.
/// </para>
/// </remarks>
internal sealed class GitHubInstallationTokenMinter
{
    /// <summary>GitHub's documented media type for its REST API.</summary>
    internal const string Accept = "application/vnd.github+json";

    /// <summary>The REST API version the request and the response shape are written against.</summary>
    internal const string ApiVersion = "2022-11-28";

    /// <summary>
    /// GitHub documents that a request without a <c>User-Agent</c> is refused. This names the library,
    /// never a deployment.
    /// </summary>
    internal const string UserAgent = "Boltway.Broker";

    private readonly IUpstreamJsonClient _client;
    private readonly GitHubAppJwtSigner _signer;
    private readonly GitHubAppSettings _settings;

    public GitHubInstallationTokenMinter(IUpstreamJsonClient client, GitHubAppJwtSigner signer, GitHubAppSettings settings)
    {
        _client = client;
        _signer = signer;
        _settings = settings;
    }

    /// <summary>Mint a token for exactly this request.</summary>
    /// <param name="request">What a rule allowed. Not empty.</param>
    /// <param name="cancellationToken">The caller's request being aborted.</param>
    /// <returns>The token, with what GitHub says it covers.</returns>
    /// <exception cref="MintFailedException">Anything stopped the mint. The message is for the operator's log.</exception>
    internal async Task<MintedInstallationToken> MintAsync(CredentialRequest request, CancellationToken cancellationToken)
    {
        var jwt = await _signer.CreateAsync(cancellationToken);

        var outcome = await _client.PostJsonAsync(
            new UpstreamJsonRequest(_settings.TokenUrl, FetchPurpose.UpstreamCredentialMint, Body(request))
            {
                BearerToken = jwt,
                Accept = Accept,
                Headers = [new("X-GitHub-Api-Version", ApiVersion), new("User-Agent", UserAgent)],
                ExpectedStatus = 201,
                MaxBytes = _settings.MaxResponseBytes,
            },
            cancellationToken);

        return outcome switch
        {
            FetchOutcome.Ok ok => Read(ok.Body, request),
            FetchOutcome.NotOk notOk => throw new MintFailedException(
                MintFailure.UpstreamRefused, $"GitHub answered {notOk.Status}, not 201."),
            FetchOutcome.Redirected redirected => throw new MintFailedException(
                MintFailure.UpstreamRedirected, $"GitHub answered {redirected.Status}, a redirect, which is not followed."),
            FetchOutcome.TooLarge => throw new MintFailedException(
                MintFailure.UpstreamTooLarge, $"GitHub's answer was over {_settings.MaxResponseBytes} bytes, the configured cap."),
            FetchOutcome.Timeout timeout => throw new MintFailedException(
                MintFailure.UpstreamTimeout, $"GitHub did not answer within {timeout.Elapsed.TotalSeconds.ToString("0.#", CultureInfo.InvariantCulture)} seconds."),
            FetchOutcome.RateLimited limited => throw new MintFailedException(
                MintFailure.UpstreamRateLimited, $"This instance's outbound budget is spent: {limited.Detail}."),
            FetchOutcome.Blocked blocked => throw new MintFailedException(
                MintFailure.UpstreamUnreachable, $"GitHub was not contacted: {blocked.Detail}"),
            FetchOutcome.TransportFailed failed => throw new MintFailedException(
                MintFailure.UpstreamUnreachable, $"The connection to GitHub failed: {failed.Detail}"),
            _ => throw new MintFailedException(
                MintFailure.UpstreamUnreachable, $"The transport answered {outcome.GetType().Name}."),
        };
    }

    /// <summary><c>{"repositories": [...], "permissions": {...}}</c>, exactly the request.</summary>
    internal static byte[] Body(CredentialRequest request)
    {
        using var buffer = new MemoryStream();

        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteStartArray("repositories");

            foreach (var repository in request.Repositories)
            {
                writer.WriteStringValue(repository);
            }

            writer.WriteEndArray();
            writer.WriteStartObject("permissions");

            foreach (var (name, level) in request.Permissions)
            {
                writer.WriteString(name, PermissionLevels.Name(level));
            }

            writer.WriteEndObject();
            writer.WriteEndObject();
        }

        return buffer.ToArray();
    }

    /// <summary>Read GitHub's 201 and check it covers nothing that was not asked for.</summary>
    private static MintedInstallationToken Read(byte[] body, CredentialRequest request)
    {
        JsonDocument document;

        try
        {
            document = JsonDocument.Parse(body);
        }
        catch (JsonException)
        {
            // The parser's message can quote the input, and the input holds the token.
            throw Malformed("is not JSON");
        }

        using (document)
        {
            var root = document.RootElement;

            if (root.ValueKind is not JsonValueKind.Object)
            {
                throw Malformed("is not a JSON object");
            }

            if (!root.TryGetProperty("token", out var tokenElement)
                || tokenElement.ValueKind is not JsonValueKind.String
                || tokenElement.GetString() is not { Length: > 0 } token)
            {
                throw Malformed("has no token");
            }

            if (!root.TryGetProperty("expires_at", out var expiresElement)
                || expiresElement.ValueKind is not JsonValueKind.String
                || !DateTimeOffset.TryParse(
                    expiresElement.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var expiresAt))
            {
                throw Malformed("has no readable expires_at");
            }

            if (root.TryGetProperty("repository_selection", out var selection)
                && !(selection.ValueKind is JsonValueKind.String && string.Equals(selection.GetString(), "selected", StringComparison.Ordinal)))
            {
                throw Wider("its repository_selection is not 'selected', so it may cover every repository of the installation");
            }

            var repositories = Repositories(root, request);
            var permissions = Permissions(root, request);

            return new MintedInstallationToken(token, expiresAt.ToUniversalTime(), repositories, permissions);
        }
    }

    private static List<string> Repositories(JsonElement root, CredentialRequest request)
    {
        if (!root.TryGetProperty("repositories", out var element) || element.ValueKind is not JsonValueKind.Array)
        {
            throw Wider("it does not list the repositories the token covers, so it could not be checked");
        }

        var listed = new List<string>();
        var extra = new List<string>();

        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind is not JsonValueKind.Object
                || !item.TryGetProperty("name", out var name)
                || name.ValueKind is not JsonValueKind.String
                || name.GetString() is not { } value)
            {
                throw Wider("a repository it lists has no name, so it could not be checked");
            }

            // Ordinal, like every name the broker compares (S-75). A repository GitHub spells
            // differently from the request is refused rather than guessed to be the same one.
            (request.Repositories.Contains(value) ? listed : extra).Add(value);
        }

        if (extra.Count > 0)
        {
            throw Wider("it covers repositories that were not asked for: " + string.Join(", ", extra));
        }

        return listed;
    }

    private static List<KeyValuePair<string, string>> Permissions(JsonElement root, CredentialRequest request)
    {
        if (!root.TryGetProperty("permissions", out var element) || element.ValueKind is not JsonValueKind.Object)
        {
            throw Wider("it does not list the permissions the token carries, so it could not be checked");
        }

        var listed = new List<KeyValuePair<string, string>>();
        var wider = new List<string>();

        foreach (var property in element.EnumerateObject())
        {
            if (property.Value.ValueKind is not JsonValueKind.String
                || !PermissionLevels.TryParse(property.Value.GetString(), out var level))
            {
                throw Wider($"its permission '{property.Name}' has a level that is not read, write or admin, so it could not be checked");
            }

            if (!request.Permissions.TryGetValue(property.Name, out var asked) || !PermissionLevels.Covers(asked, level))
            {
                wider.Add(property.Name + ":" + PermissionLevels.Name(level));
            }
            else
            {
                listed.Add(new(property.Name, PermissionLevels.Name(level)));
            }
        }

        if (wider.Count > 0)
        {
            throw Wider("it carries permissions that were not asked for at that level: " + string.Join(", ", wider));
        }

        return listed;
    }

    private static MintFailedException Malformed(string what) =>
        new(MintFailure.UpstreamMalformed, $"GitHub answered 201 and its body {what}; nothing was handed out.");

    private static MintFailedException Wider(string why) =>
        new(MintFailure.UpstreamWiderThanRequested, $"GitHub minted a token and it was not handed out: {why}.");
}
