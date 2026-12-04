using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Boltway.Broker.Secrets;
using Boltway.OAuth.Net;

namespace Boltway.Broker.GitHub;

/// <summary>
/// Signs the JWT a GitHub App presents to ask for an installation token. The one type in the broker
/// that reads a secret's value (S-77), named in <c>BrokerRuleTests.PermittedSecretReaders</c>.
/// </summary>
/// <remarks>
/// <para>
/// <b>What it signs.</b> RS256, header <c>{"alg":"RS256","typ":"JWT"}</c>, and three claims:
/// <c>iat</c> sixty seconds before now, <c>exp</c> <see cref="GitHubAppOptions.JwtLifetime"/> after
/// now, and <c>iss</c> the App ID as a string. That is GitHub's documented shape (documentation, not
/// measured); GitHub's documentation also accepts the App's client ID as <c>iss</c>, and the App ID
/// is used because it is the value an operator already has for the installation URL. RFC 7519 makes
/// <c>iss</c> a string, so the ID is written as one; whether GitHub would also take a number was not
/// checked and does not need to be.
/// </para>
/// <para>
/// <b>Written by hand with <see cref="RSA"/> rather than with a JWT library.</b> Three fixed claims
/// and one algorithm are fewer lines than configuring one, and the token minter already in the tree
/// is this server's own and is forbidden to the broker (S-71,
/// <c>BrokerRuleTests.The_broker_mints_no_token_of_this_servers_kind</c>).
/// </para>
/// <para>
/// <b>Where the key is, and for how long.</b> It is read through <see cref="ISecretSource"/> on every
/// signature, revealed in <see cref="Sign"/> alone, imported into an <see cref="RSA"/> that is
/// disposed before the method returns, and never stored in a field. The revealed PEM is a managed
/// string, so it stays on the heap until the collector reclaims it; .NET offers no way to clear a
/// string, and that is said rather than papered over. The signed JWT leaves as an
/// <see cref="UpstreamClientSecret"/>, which only the guarded transport can read.
/// </para>
/// </remarks>
internal sealed class GitHubAppJwtSigner
{
    private static readonly string Header = Base64Url.EncodeToString("""{"alg":"RS256","typ":"JWT"}"""u8);

    private readonly ISecretSource _source;
    private readonly GitHubAppSettings _settings;
    private readonly TimeProvider _time;

    public GitHubAppJwtSigner(ISecretSource source, GitHubAppSettings settings, TimeProvider time)
    {
        _source = source;
        _settings = settings;
        _time = time;
    }

    /// <summary>Read the key and sign a JWT valid from now.</summary>
    /// <exception cref="MintFailedException">The key could not be read, or is not an RSA private key.</exception>
    internal async Task<UpstreamClientSecret> CreateAsync(CancellationToken cancellationToken)
    {
        SecretValue key;

        try
        {
            key = await _source.GetAsync(_settings.PrivateKeySecretId, cancellationToken);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // The source's contract puts the id in its message and never the value, so the message
            // is the operator's best lead and goes to the log; the client is told only the code.
            throw new MintFailedException(MintFailure.SecretUnavailable, e.Message);
        }

        return new UpstreamClientSecret(Sign(key, _time.GetUtcNow()));
    }

    private string Sign(SecretValue key, DateTimeOffset now)
    {
        using var rsa = RSA.Create();

        try
        {
            rsa.ImportFromPem(key.Reveal());

            var payload = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["iat"] = (now - GitHubAppOptions.IssuedAtBackdate).ToUnixTimeSeconds(),
                ["exp"] = (now + _settings.JwtLifetime).ToUnixTimeSeconds(),
                ["iss"] = _settings.AppId,
            });

            var signingInput = Header + "." + Base64Url.EncodeToString(payload);
            var signature = rsa.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            return signingInput + "." + Base64Url.EncodeToString(signature);
        }
        catch (Exception e) when (e is ArgumentException or CryptographicException)
        {
            // No inner exception and none of its message: a parser's complaint about a key is the
            // one place a fragment of the key could be quoted back.
            throw new MintFailedException(
                MintFailure.SigningKeyInvalid,
                $"The secret '{_settings.PrivateKeySecretId}' is not a PEM-encoded RSA private key, so no JWT was signed.");
        }
    }
}
