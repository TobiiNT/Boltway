using Boltway.Broker.Approvals;
using Boltway.Broker.Configuration;
using Boltway.Broker.DependencyInjection;
using Boltway.Broker.GitHub;
using Boltway.Broker.Secrets;
using Boltway.ResourceServer.DependencyInjection;

namespace Boltway.Broker.Host;

/// <summary>
/// The broker host's wiring, shared by <c>Program.cs</c> and the tests.
/// </summary>
/// <remarks>
/// <para>
/// Settings read from configuration (environment variables in an image). <c>README.md</c> beside this
/// file lists them for an operator; this list is the code's.
/// </para>
/// <list type="table">
/// <item><term><c>AUTHORIZATION_SERVER</c></term><description>
/// The issuer of the one authorization server whose tokens are accepted. Its signing keys are
/// fetched from its discovery document at startup, through the guarded transport, and the host does
/// not start without them.
/// </description></item>
/// <item><term><c>RESOURCE</c></term><description>
/// This broker's resource identifier, the <c>aud</c> a token must carry.
/// </description></item>
/// <item><term><c>RULE_FILE</c></term><description>
/// The path of the rule file; <c>RuleFileLoader</c> documents its shape.
/// </description></item>
/// <item><term><c>SECRET_DIRECTORY</c></term><description>
/// The directory the broker reads its secrets from, one file per secret named by its id, readable by
/// the broker's user only: <see cref="FileSecretSource"/> documents the rules. It must exist at
/// startup.
/// </description></item>
/// <item><term><c>GITHUB_APP_ID</c></term><description>
/// The GitHub App's numeric ID, the JWT's <c>iss</c>.
/// </description></item>
/// <item><term><c>GITHUB_APP_INSTALLATION_ID</c></term><description>
/// The numeric ID of the installation tokens are minted for.
/// </description></item>
/// <item><term><c>GITHUB_APP_PRIVATE_KEY_SECRET</c></term><description>
/// The secret id of the App's private key: with the file source, a file name in
/// <c>SECRET_DIRECTORY</c>, checked against its rules at startup. The file itself is read on each mint.
/// </description></item>
/// <item><term><c>GITHUB_API_URL</c></term><description>
/// Optional. The REST API's base URL, <c>https://api.github.com</c> unless set; a GitHub Enterprise
/// Server deployment sets its own.
/// </description></item>
/// <item><term><c>GITHUB_APP_JWT_LIFETIME_SECONDS</c></term><description>
/// Optional. How long the App's JWT lives, 300 unless set, at most 600.
/// </description></item>
/// <item><term><c>APPROVAL_ORIGIN</c></term><description>
/// Optional; turns approvals on (S-80). The broker's origin as a browser writes it,
/// <c>https://broker.example.com</c>: the approval page's address and the origin a passkey must sign.
/// Required when the rule file has an <c>approve</c> rule.
/// </description></item>
/// <item><term><c>APPROVAL_SIGN_IN_CLIENT_ID</c></term><description>
/// With approvals: the public client at the authorization server an approver signs in through, with
/// the redirect URI <c>APPROVAL_ORIGIN/sign-in/callback</c> and the <c>openid</c> scope.
/// </description></item>
/// <item><term><c>APPROVAL_RP_ID</c>, <c>APPROVAL_AUTHORIZATION_ENDPOINT</c>, <c>APPROVAL_TOKEN_ENDPOINT</c></term><description>
/// Optional. The WebAuthn RP ID, the origin's host unless set; the authorization server's endpoints,
/// the issuer followed by <c>/authorize</c> and <c>/token</c> unless set.
/// </description></item>
/// <item><term><c>PASSKEY_FILE</c></term><description>
/// With approvals: the file passkeys and enrolment invitations are kept in, which the host's
/// <c>enrol-passkey</c> command writes too (<see cref="PasskeyCommands"/>). Its directory must exist.
/// </description></item>
/// <item><term><c>EMERGENCY_LOCK</c></term><description>
/// Optional. <c>true</c> refuses every call with <c>423 broker_locked</c> (S-82,
/// <see cref="BrokerOptions.EmergencyLock"/>); <c>false</c>, empty or unset leaves the broker open.
/// Anything else is a failed start rather than either answer.
/// </description></item>
/// </list>
/// <para>
/// <b>Every problem is reported in one exception, before a port is bound (S-76, S-83).</b> The
/// library already collects its own; this class adds the secret directory's and renames each setting
/// to the variable an operator actually sets, because "AuthorizationServer: missing" sends somebody
/// looking for a setting that does not exist in their deployment.
/// </para>
/// <para>
/// <b>The secret source is a file source, and the host's choice rather than the library's.</b> The
/// library registers none (<see cref="ISecretSource"/> says why), and decision record section 4.4 has
/// the owner's reason for files. Like every seam here it is added only when nothing was registered
/// first: an <see cref="ISecretSource"/> in the container before <see cref="AddServices"/> wins, and
/// then <c>SECRET_DIRECTORY</c> is neither required nor read, the way a rule source registered first
/// spares the rule file. The tests use that; a deployment building its own host on this class can too.
/// </para>
/// <para>
/// <b>Not configurable yet, and said so:</b> the guarded transport's defaults apply to the key fetch,
/// so an authorization server reachable only at a private address is refused. A deployment that puts
/// both on one private network reaches the issuer by its public name.
/// </para>
/// </remarks>
public static class BrokerHost
{
    /// <summary>The setting names an operator sets, by the option each fills.</summary>
    private static readonly Dictionary<string, string> Settings = new(StringComparer.Ordinal)
    {
        [nameof(BrokerOptions.AuthorizationServer)] = "AUTHORIZATION_SERVER",
        [nameof(BrokerOptions.Resource)] = "RESOURCE",
        [nameof(BrokerOptions.RuleFile)] = "RULE_FILE",
        [GitHubSetting(nameof(GitHubAppOptions.AppId))] = "GITHUB_APP_ID",
        [GitHubSetting(nameof(GitHubAppOptions.InstallationId))] = "GITHUB_APP_INSTALLATION_ID",
        [GitHubSetting(nameof(GitHubAppOptions.PrivateKeySecretId))] = "GITHUB_APP_PRIVATE_KEY_SECRET",
        [GitHubSetting(nameof(GitHubAppOptions.ApiBaseUrl))] = "GITHUB_API_URL",
        [GitHubSetting(nameof(GitHubAppOptions.JwtLifetime))] = "GITHUB_APP_JWT_LIFETIME_SECONDS",
        [ApprovalSetting(nameof(ApprovalOptions.PublicOrigin))] = ApprovalOrigin,
        [ApprovalSetting(nameof(ApprovalOptions.RelyingPartyId))] = "APPROVAL_RP_ID",
        [ApprovalSetting(nameof(ApprovalOptions.SignInClientId))] = "APPROVAL_SIGN_IN_CLIENT_ID",
        [ApprovalSetting(nameof(ApprovalOptions.AuthorizationEndpoint))] = "APPROVAL_AUTHORIZATION_ENDPOINT",
        [ApprovalSetting(nameof(ApprovalOptions.TokenEndpoint))] = "APPROVAL_TOKEN_ENDPOINT",
    };

    /// <summary>The variable naming the broker's public origin, which turns approvals on.</summary>
    public const string ApprovalOrigin = "APPROVAL_ORIGIN";

    /// <summary>
    /// The variable naming the passkey file, shared by the server and the host's passkey commands.
    /// Required with approvals on, unless an <see cref="IPasskeyStore"/> was registered first.
    /// </summary>
    public const string PasskeyFile = "PASSKEY_FILE";

    /// <summary>The variable that turns the emergency lock on.</summary>
    private const string EmergencyLock = "EMERGENCY_LOCK";

    /// <summary>The variable naming the secret directory. Not a <see cref="BrokerOptions"/> property: the library takes a source, not a directory.</summary>
    private const string SecretDirectory = "SECRET_DIRECTORY";

    /// <summary>Register everything the broker needs, or throw naming every problem.</summary>
    /// <param name="services">The container.</param>
    /// <param name="configuration">Where the settings come from.</param>
    /// <exception cref="BrokerConfigurationException">Anything is wrong; every problem is listed, by variable name.</exception>
    public static void AddServices(IServiceCollection services, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        var issuer = configuration[Settings[nameof(BrokerOptions.AuthorizationServer)]];
        var problems = new List<BrokerConfigurationProblem>();
        var registeredFileSource = false;

        // Before the broker, because AddBoltwayBroker looks for a source when it is called and cannot
        // see one registered after it.
        if (!services.Any(d => d.ServiceType == typeof(ISecretSource)))
        {
            var secretOptions = new FileSecretSourceOptions { Directory = configuration[SecretDirectory] };
            var secretProblems = FileSecretSource.Check(secretOptions);

            if (secretProblems.Count == 0)
            {
                services.AddSingleton<ISecretSource>(new FileSecretSource(secretOptions));
                registeredFileSource = true;
            }
            else
            {
                problems.AddRange(secretProblems.Select(p => new BrokerConfigurationProblem(SecretDirectory, p)));
            }
        }

        var approvalsOn = ApprovalVariables().Any(v => !string.IsNullOrEmpty(configuration[v]));

        // Before the broker, for the same reason as the secret source. The file rather than the
        // library's in-memory default, because the host's enrol-passkey command is a second process
        // and has to write where the server reads (S-81).
        if (approvalsOn && !services.Any(d => d.ServiceType == typeof(IPasskeyStore)))
        {
            var passkeyFile = configuration[PasskeyFile];

            if (FilePasskeyStore.Check(passkeyFile) is { Count: > 0 } passkeyProblems)
            {
                problems.AddRange(passkeyProblems.Select(p => new BrokerConfigurationProblem(PasskeyFile, p)));
            }
            else
            {
                services.AddSingleton<IPasskeyStore>(new FilePasskeyStore(passkeyFile!));
            }
        }

        try
        {
            services.AddBoltwayBroker(options =>
            {
                options.AuthorizationServer = issuer;
                options.Resource = configuration[Settings[nameof(BrokerOptions.Resource)]];
                options.RuleFile = configuration[Settings[nameof(BrokerOptions.RuleFile)]];
                options.EmergencyLock = ReadLock(configuration, problems);
                ConfigureGitHub(options.GitHub, configuration, problems);
                options.Approval.PublicOrigin = configuration[ApprovalOrigin];
                options.Approval.RelyingPartyId = configuration["APPROVAL_RP_ID"];
                options.Approval.SignInClientId = configuration["APPROVAL_SIGN_IN_CLIENT_ID"];
                options.Approval.AuthorizationEndpoint = configuration["APPROVAL_AUTHORIZATION_ENDPOINT"];
                options.Approval.TokenEndpoint = configuration["APPROVAL_TOKEN_ENDPOINT"];
            });
        }
        catch (BrokerConfigurationException e)
        {
            // With no source registered the library says so too. The SECRET_DIRECTORY problem above
            // is the same fact in the words an operator can act on, so it is said once, that way.
            problems.AddRange(e.Problems
                .Where(p => !string.Equals(p.Setting, nameof(ISecretSource), StringComparison.Ordinal))
                .Select(p => p with { Setting = Settings.GetValueOrDefault(p.Setting, p.Setting) }));
        }

        // The key's id against the file source's rules, so a name it would refuse is reported now
        // rather than by the first mint. Only for the host's own source: one registered in its place
        // has its own idea of an id.
        var keyId = configuration[Settings[GitHubSetting(nameof(GitHubAppOptions.PrivateKeySecretId))]];

        if (registeredFileSource && !string.IsNullOrEmpty(keyId) && FileSecretSource.CheckId(keyId) is { } refusal)
        {
            problems.Add(new("GITHUB_APP_PRIVATE_KEY_SECRET", $"is refused as a file name in SECRET_DIRECTORY: {refusal}."));
        }

        if (problems.Count > 0)
        {
            throw new BrokerConfigurationException(problems);
        }

        // After the broker, because the broker has just proved the issuer is usable; this call would
        // otherwise throw first, about one setting, and hide the rest of the list.
        services.AddJwksSigningKeys(issuer!);
    }

    /// <summary>
    /// The lock's value. <c>true</c> or <c>false</c> in any case; empty or unset is <c>false</c>.
    /// </summary>
    /// <remarks>
    /// Anything else is reported rather than read as either answer. An operator who wrote <c>yes</c>
    /// or <c>1</c> meant to lock, and a broker that started open on it would be the one outcome they
    /// did not ask for; one that does not start answers nobody, which is closer to what they meant,
    /// and its log says which word to use.
    /// </remarks>
    private static bool ReadLock(IConfiguration configuration, List<BrokerConfigurationProblem> problems)
    {
        var value = configuration[EmergencyLock];

        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        if (string.Equals(value, "true", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.Equals(value, "false", StringComparison.OrdinalIgnoreCase))
        {
            problems.Add(new(EmergencyLock, "must be true or false; empty or unset is false."));
        }

        return false;
    }

    private static string GitHubSetting(string member) => nameof(BrokerOptions.GitHub) + "." + member;

    private static string ApprovalSetting(string member) => nameof(BrokerOptions.Approval) + "." + member;

    private static IEnumerable<string> ApprovalVariables() =>
        Settings.Where(s => s.Key.StartsWith(nameof(BrokerOptions.Approval) + ".", StringComparison.Ordinal)).Select(s => s.Value);

    /// <summary>Copy the GitHub settings in. An unset optional one keeps the library's default.</summary>
    private static void ConfigureGitHub(GitHubAppOptions gitHub, IConfiguration configuration, List<BrokerConfigurationProblem> problems)
    {
        gitHub.AppId = configuration["GITHUB_APP_ID"];
        gitHub.InstallationId = configuration["GITHUB_APP_INSTALLATION_ID"];
        gitHub.PrivateKeySecretId = configuration["GITHUB_APP_PRIVATE_KEY_SECRET"];

        if (configuration["GITHUB_API_URL"] is { Length: > 0 } apiUrl)
        {
            gitHub.ApiBaseUrl = apiUrl;
        }

        if (configuration["GITHUB_APP_JWT_LIFETIME_SECONDS"] is { Length: > 0 } lifetime)
        {
            // Whole seconds, digits only. A value that is not one is reported here; one out of range
            // is reported by the library's check, in the same list.
            if (lifetime.All(char.IsAsciiDigit) && lifetime.Length <= 6)
            {
                gitHub.JwtLifetime = TimeSpan.FromSeconds(int.Parse(lifetime, System.Globalization.CultureInfo.InvariantCulture));
            }
            else
            {
                problems.Add(new("GITHUB_APP_JWT_LIFETIME_SECONDS", "must be a whole number of seconds."));
            }
        }
    }

    /// <summary>The pipeline: routing, the bearer gate, then the broker's routes.</summary>
    /// <param name="app">The application.</param>
    public static void Configure(IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);

        // After routing so the gate can see which endpoint matched and whether it is anonymous;
        // before the endpoints so nothing protected runs first. The same order every resource
        // server here uses, for the reasons on UseBoltwayProtectedResource.
        app.UseRouting();
        app.UseBoltwayProtectedResource();
        app.UseEndpoints(endpoints => endpoints.MapBoltwayBroker());
    }
}
