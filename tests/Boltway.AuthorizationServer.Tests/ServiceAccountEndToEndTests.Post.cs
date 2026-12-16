using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Boltway.AuthorizationServer.Configuration;
using Boltway.AuthorizationServer.Endpoints;
using Xunit;

namespace Boltway.AuthorizationServer.Tests;

public sealed partial class ServiceAccountEndToEndTests
{
    /// <summary>
    /// Ask for a token with the credential in the body, RFC 6749 §2.3.1's second form.
    /// </summary>
    private static async Task<HttpResponseMessage> PostTokenAsync(
        FlowFixture server, string clientId, string secret)
    {
        var form = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["grant_type"] = "client_credentials",
            ["resource"] = Build.Resource,
            ["client_id"] = clientId,
            ["client_secret"] = secret,
        };

        return await server.Client.PostAsync(AuthorizationServerPaths.Token, new FormUrlEncodedContent(form));
    }

    /// <summary>
    /// A service account obtains a token with its secret in the request body, as well as in a
    /// Basic header.
    /// </summary>
    /// <remarks>
    /// Measured 2026-12-07 on a live deployment: a client-credentials proxy sends the secret as a form
    /// field, and the server answered <c>ClientCredentialsMissing</c> to every request because the
    /// account was registered for the header alone. Both forms are RFC 6749 §2.3.1, and the same
    /// secret travels over the same TLS in either, so a service account takes whichever its caller
    /// speaks.
    /// </remarks>
    [Fact]
    public async Task A_service_account_obtains_a_token_with_its_secret_in_the_body()
    {
        await using var server = await StartAsync();
        await CreateAccountAsync(server);

        var (clientId, secret) = await CreateServiceAccountAsync(server);

        using var token = await PostTokenAsync(server, clientId, secret);

        await ShouldBeAsync(token, HttpStatusCode.OK);

        var body = await token.Content.ReadFromJsonAsync<JsonElement>();

        Assert.Equal("Bearer", body.GetProperty("token_type").GetString());
        Assert.Equal(Scope, body.GetProperty("scope").GetString());
    }

    /// <summary>
    /// The body form is held to the same secret: a wrong one is <c>invalid_client</c>, and a
    /// missing one is not rescued by the client id alone.
    /// </summary>
    [Fact]
    public async Task A_wrong_or_absent_secret_in_the_body_is_refused()
    {
        await using var server = await StartAsync();
        await CreateAccountAsync(server);

        var (clientId, secret) = await CreateServiceAccountAsync(server);

        // A real secret's shape with its last character changed, so the refusal is the comparison
        // and not the parser.
        var wrong = secret[..^1] + (secret[^1] == 'A' ? 'B' : 'A');

        using var mismatch = await PostTokenAsync(server, clientId, wrong);
        var mismatchBody = await mismatch.Content.ReadFromJsonAsync<JsonElement>();

        // 400, not 401: RFC 6749 section 5.2 reserves 401 for a client that tried the Authorization
        // header, and this one did not.
        Assert.Equal(HttpStatusCode.BadRequest, mismatch.StatusCode);
        Assert.Equal("invalid_client", mismatchBody.GetProperty("error").GetString());

        using var absent = await server.Client.PostAsync(
            AuthorizationServerPaths.Token,
            new FormUrlEncodedContent(new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["grant_type"] = "client_credentials",
                ["resource"] = Build.Resource,
                ["client_id"] = clientId,
            }));
        var absentBody = await absent.Content.ReadFromJsonAsync<JsonElement>();

        // No credentials at all keeps the challenge status it always had.
        Assert.Equal(HttpStatusCode.Unauthorized, absent.StatusCode);
        Assert.Equal("invalid_client", absentBody.GetProperty("error").GetString());
    }

    /// <summary>
    /// The header form still works, and the metadata names both forms: every secret method the
    /// document advertises is one a service account can use.
    /// </summary>
    /// <remarks>
    /// N-06 in the direction that matters: <c>client_secret_post</c> left the default list when no
    /// registration path could produce a client that used it, and comes back with the path that does.
    /// </remarks>
    [Fact]
    public async Task Every_secret_method_the_metadata_advertises_authenticates_a_service_account()
    {
        await using var server = await StartAsync();
        await CreateAccountAsync(server);

        var (clientId, secret) = await CreateServiceAccountAsync(server);

        var document = await server.Client.GetFromJsonAsync<JsonElement>("/.well-known/oauth-authorization-server");
        var advertised = document.GetProperty("token_endpoint_auth_methods_supported")
            .EnumerateArray().Select(m => m.GetString()!).Where(m => m.StartsWith("client_secret_", StringComparison.Ordinal))
            .Order(StringComparer.Ordinal).ToList();

        Assert.Equal(["client_secret_basic", "client_secret_post"], advertised);

        foreach (var method in advertised)
        {
            using var token = method == "client_secret_basic"
                ? await TokenAsync(server, clientId, secret)
                : await PostTokenAsync(server, clientId, secret);

            await ShouldBeAsync(token, HttpStatusCode.OK);
        }
    }
}
