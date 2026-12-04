using Boltway.Broker.Secrets;
using Mono.Cecil;

namespace Boltway.Architecture.Tests;

/// <summary>
/// The credential broker's structural requirements: what it may reference (S-71) and who may read a
/// secret (S-77). <c>docs/decisions/credential-broker-2026-12.md</c> sections 2 and 4.8.
/// </summary>
/// <remarks>
/// Separate from <see cref="StructuralRuleTests"/> because these rules are about two assemblies by
/// name rather than about every assembly in the scan, and a reader looking for "what holds the
/// broker to its design" should find one file.
/// </remarks>
public sealed class BrokerRuleTests
{
    /// <summary>The broker's library and its deployable. Both are scanned by every rule in this project.</summary>
    private static readonly string[] BrokerAssemblies =
    [
        "Boltway.Broker",
        "Boltway.Broker.Host",
    ];

    /// <summary>
    /// S-71. The broker is a resource server of the authorization server and nothing else.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A reference to anything named <c>Boltway.AuthorizationServer*</c> - the server, its
    /// abstractions or its MCP surface - is the first step towards a broker with its own idea of who
    /// a client is: a second identity system to keep in step, where revoking a client works in one of
    /// the two. The client is the token's <c>client_id</c>, and the token is validated by
    /// <c>Boltway.ResourceServer</c>, so that reference is asserted present rather than merely
    /// allowed: a broker that dropped it would be validating tokens some other way.
    /// </para>
    /// <para>
    /// Read off the compiled assembly references rather than the project files, because the
    /// reference that matters is the one the compiler kept.
    /// </para>
    /// </remarks>
    [Fact]
    public void The_broker_references_the_resource_server_and_nothing_of_the_authorization_server()
    {
        foreach (var name in BrokerAssemblies)
        {
            // The control: a broker assembly missing from the scan would make the absence below
            // true of nothing. Every_project_with_code_is_scanned walks src/ only, so the host is
            // held here by name.
            var assembly = Il.Assemblies.SingleOrDefault(a => string.Equals(a.Name.Name, name, StringComparison.Ordinal));
            Assert.True(assembly is not null, $"{name} is not beside the architecture tests, so no rule here scans it.");

            var references = assembly!.Modules
                .SelectMany(m => m.AssemblyReferences)
                .Select(r => r.Name)
                .ToList();

            var forbidden = references
                .Where(r => r.StartsWith("Boltway.AuthorizationServer", StringComparison.Ordinal))
                .ToList();

            Assert.True(
                forbidden.Count == 0,
                $"{name} references {string.Join(", ", forbidden)}. The broker accepts this server's tokens "
                + "through Boltway.ResourceServer and issues none of its own (S-71).");
        }

        var library = Il.Assemblies.Single(a => string.Equals(a.Name.Name, "Boltway.Broker", StringComparison.Ordinal));

        Assert.Contains(
            "Boltway.ResourceServer",
            library.Modules.SelectMany(m => m.AssemblyReferences).Select(r => r.Name));
    }

    /// <summary>
    /// S-71, the other half: the broker mints no token of this server's kind.
    /// </summary>
    /// <remarks>
    /// <c>JwtTokenMinter</c> lives in <c>Boltway.OAuth.Tokens</c>, which the broker reaches through
    /// <c>Boltway.ResourceServer</c>, so the reference rule above cannot see a call to it. A broker
    /// that signed an access token would be a second issuer whose tokens every resource server of
    /// this deployment accepts.
    /// </remarks>
    [Fact]
    public void The_broker_mints_no_token_of_this_servers_kind()
    {
        static bool IsMinter(MethodReference m) =>
            string.Equals(m.DeclaringType?.FullName, "Boltway.OAuth.Tokens.JwtTokenMinter", StringComparison.Ordinal);

        var minting = Il.CallersOf(IsMinter).ToList();

        var fromBroker = minting
            .Where(c => BrokerAssemblies.Contains(c.Assembly, StringComparer.Ordinal))
            .ToList();

        Assert.True(
            fromBroker.Count == 0,
            "The broker calls the token minter:" + Environment.NewLine
            + string.Join(Environment.NewLine, fromBroker.Select(c => "  " + c)));

        // The control: the authorization server mints with it, so a scan that found no caller at all
        // would be a scan that cannot see the call.
        Assert.Contains(minting, c => string.Equals(c.Assembly, "Boltway.AuthorizationServer", StringComparison.Ordinal));
    }

    /// <summary>
    /// The types allowed to read a secret's value, each with the argument for it.
    /// </summary>
    /// <remarks>
    /// Every entry is a type that holds a secret's value in a local for as long as one call takes,
    /// and the argument for it belongs here beside its name.
    /// </remarks>
    private static readonly string[] PermittedSecretReaders =
    [
        // The GitHub App's private key has to become an RSA key to sign the App's JWT, and nothing
        // short of its PEM text can be imported. Its one call (Sign) imports the PEM into an RSA
        // object disposed at the end of the call, writes nothing but the signature into the JWT,
        // and on a key that will not import throws a message naming the secret's id with no inner
        // exception, so the parser's own message cannot carry key text out. What leaves the type
        // is the signed JWT, which is a credential for one request and expires within ten minutes.
        "Boltway.Broker.GitHub.GitHubAppJwtSigner",
    ];

    /// <summary>
    /// S-77. Exactly the named types read a secret's value; nothing else calls
    /// <see cref="SecretValue.Reveal"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every other way out of <see cref="SecretValue"/> prints a redaction, so the one way that does
    /// not is held here by caller. A log line, an exception message or a refusal body cannot carry a
    /// secret unless something revealed it first, and the call that revealed it is visible in IL
    /// wherever it is written, an async method or a lambda included.
    /// </para>
    /// <para>
    /// The control is a fixture in this test assembly that reveals a secret from inside an async
    /// method. The scan of shipped assemblies excludes test assemblies, so the fixture is scanned
    /// separately with the same predicate: if it is not found, the predicate has stopped matching
    /// and the empty result above means nothing.
    /// </para>
    /// </remarks>
    [Fact]
    public void Only_the_named_types_reveal_a_secret()
    {
        static bool IsReveal(MethodReference m) =>
            string.Equals(m.DeclaringType?.FullName, "Boltway.Broker.Secrets.SecretValue", StringComparison.Ordinal)
            && string.Equals(m.Name, "Reveal", StringComparison.Ordinal);

        // Fails when the member is renamed, which would make both searches below vacuous.
        _ = Il.Method("Boltway.Broker.Secrets.SecretValue", "Reveal");

        var strangers = Il.CallersOf(IsReveal)
            .Where(c => !PermittedSecretReaders.Contains(c.Type, StringComparer.Ordinal))
            .ToList();

        Assert.True(
            strangers.Count == 0,
            "A secret's value is read outside the permitted types, so it can reach a log line, an "
            + "exception or a response (S-77):" + Environment.NewLine
            + string.Join(Environment.NewLine, strangers.Select(s => "  " + s)));

        using var self = AssemblyDefinition.ReadAssembly(typeof(BrokerRuleTests).Assembly.Location);

        var planted = Il.CallersOf(IsReveal, [self]);

        Assert.Contains(planted, c => string.Equals(c.Type, typeof(SecretRevealingFixture).FullName, StringComparison.Ordinal));
    }
}

/// <summary>
/// The violation <see cref="BrokerRuleTests.Only_the_named_types_reveal_a_secret"/> must be able to
/// see. Async on purpose: the call lands in a compiler-generated state machine, and the rule has to
/// attribute it to this type rather than miss it.
/// </summary>
internal static class SecretRevealingFixture
{
    internal static async Task<int> LengthAsync(SecretValue secret)
    {
        await Task.Yield();
        return secret.Reveal().Length;
    }
}
