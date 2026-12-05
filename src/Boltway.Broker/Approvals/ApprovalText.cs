using System.Globalization;
using System.Net;
using Microsoft.Extensions.Localization;

namespace Boltway.Broker.Approvals;

/// <summary>
/// Every sentence the broker's approval and passkey pages say, and how a deployment replaces one:
/// register an <c>IStringLocalizer&lt;ApprovalTextResources&gt;</c> before <c>AddBoltwayBroker</c>, the same
/// seam the authorization server's pages use.
/// </summary>
/// <remarks>
/// <para>
/// <b>The same three rules as the authorization server's <c>InteractionText</c></b>, which the broker
/// cannot reference (S-71): English lives here and a missing translation falls back to it
/// explicitly, because a localizer with no entry answers the key itself; a translation is
/// HTML-encoded before values are spliced into its placeholders, so it can never add markup; and a
/// translation whose placeholders differ from the English is refused, because a sentence that
/// silently lost the client's name or the request's expiry is a page that tells the approver less
/// than they are signing.
/// </para>
/// <para>
/// <b>Refused at startup, for the cultures the broker can name.</b> <c>MapBoltwayBroker</c> reads every
/// key through the registered localizer in each culture <c>RequestLocalizationOptions</c> supports
/// and the current UI culture, and refuses to map the approval pages, with every problem at once,
/// when <see cref="Problems"/> finds any. A localizer cannot list the cultures it holds, so one it
/// answers only for a culture outside that set is not seen there.
/// </para>
/// <para>
/// <b>And where it is rendered,</b> for exactly that case: a translation whose placeholders differ
/// from the English is not used, that key renders in English with every value in place, and the
/// page is never one that dropped a fact.
/// </para>
/// <para>
/// Refusals keep their English sentence and code on the page: they are the broker's wire, and the
/// code is what an operator searches the log for.
/// </para>
/// </remarks>
public static class ApprovalText
{
    /// <summary>The approval page's title.</summary>
    public const string ApproveTitle = nameof(ApproveTitle);

    /// <summary>Who asks. <c>{0}</c> the client id, <c>{1}</c> the rule id.</summary>
    public const string ApproveAsking = nameof(ApproveAsking);

    /// <summary>The heading above the repositories.</summary>
    public const string ApproveRepositories = nameof(ApproveRepositories);

    /// <summary>The heading above the permissions.</summary>
    public const string ApprovePermissions = nameof(ApprovePermissions);

    /// <summary>When it expires. <c>{0}</c> the time, UTC.</summary>
    public const string ApproveExpires = nameof(ApproveExpires);

    /// <summary>What signing means, said above the button.</summary>
    public const string ApproveWhatSigningMeans = nameof(ApproveWhatSigningMeans);

    /// <summary>The button that signs with a passkey.</summary>
    public const string ApproveButton = nameof(ApproveButton);

    /// <summary>Said once the broker accepted the signature.</summary>
    public const string ApproveDone = nameof(ApproveDone);

    /// <summary>Who is signed in. <c>{0}</c> the subject.</summary>
    public const string SignedInAs = nameof(SignedInAs);

    /// <summary>Said when the broker refused something. Followed by the refusal's own sentence and code.</summary>
    public const string Refused = nameof(Refused);

    /// <summary>Said when the browser offers no passkeys or the person cancelled.</summary>
    public const string PasskeyUnavailable = nameof(PasskeyUnavailable);

    /// <summary>The passkey page's title.</summary>
    public const string PasskeysTitle = nameof(PasskeysTitle);

    /// <summary>What adding a passkey takes.</summary>
    public const string PasskeysIntro = nameof(PasskeysIntro);

    /// <summary>The button that adds one.</summary>
    public const string PasskeysButton = nameof(PasskeysButton);

    /// <summary>Said once one was added.</summary>
    public const string PasskeysDone = nameof(PasskeysDone);

    /// <summary>The page shown for a refusal that has no page of its own.</summary>
    public const string ProblemTitle = nameof(ProblemTitle);

    private static readonly Dictionary<string, string> English = new(StringComparer.Ordinal)
    {
        [ApproveTitle] = "Approve a credential request",
        [ApproveAsking] = "Client {0} asks for a GitHub token that rule {1} says a person must approve.",
        [ApproveRepositories] = "Repositories",
        [ApprovePermissions] = "Permissions",
        [ApproveExpires] = "The request expires at {0} UTC. Nothing is minted unless it is approved and collected before then.",
        [ApproveWhatSigningMeans] =
            "Signing with your passkey approves exactly this request, once, for this client. Nothing else on this page, and "
            + "no reply to a message about it anywhere else, approves anything.",
        [ApproveButton] = "Approve with passkey",
        [ApproveDone] = "Approved. The client can now collect the token, once.",
        [SignedInAs] = "Signed in as {0}.",
        [Refused] = "The broker refused this:",
        [PasskeyUnavailable] = "No passkey answered. Nothing was approved or added.",
        [PasskeysTitle] = "Add a passkey",
        [PasskeysIntro] =
            "A new passkey is added with a passkey you already have here, or, for your first, with the enrolment link the "
            + "operator made for you on the broker's host.",
        [PasskeysButton] = "Add a passkey",
        [PasskeysDone] = "The passkey was added.",
        [ProblemTitle] = "This cannot go ahead",
    };

    /// <summary>Every key, for a deployment building a translation and for the tests.</summary>
    public static IReadOnlyCollection<string> Keys => English.Keys;

    /// <summary>The English text for a key.</summary>
    /// <param name="key">One of the constants on this type.</param>
    /// <returns>The text.</returns>
    public static string Default(string key) =>
        English.TryGetValue(key, out var text) ? text : throw new ArgumentOutOfRangeException(nameof(key), key, "No such approval page string.");

    /// <summary>What is wrong with a deployment's translations: placeholders added or dropped, by culture and key.</summary>
    /// <param name="translations">Culture to key-to-text.</param>
    /// <returns>Empty when there is nothing wrong.</returns>
    public static IReadOnlyList<string> Problems(IReadOnlyDictionary<string, IReadOnlyDictionary<string, string>> translations)
    {
        ArgumentNullException.ThrowIfNull(translations);

        var problems = new List<string>();

        foreach (var (culture, table) in translations)
        {
            foreach (var (key, text) in table ?? new Dictionary<string, string>())
            {
                if (text is null || !English.TryGetValue(key, out var english))
                {
                    continue;
                }

                if (!Placeholders(english).SetEquals(Placeholders(text)))
                {
                    problems.Add($"{culture}/{key} does not carry the same placeholders as the English, so a value would be missing or show as literal text.");
                }
            }
        }

        return problems;
    }

    /// <summary>
    /// What <paramref name="localizer"/> answers for every key, in each of <paramref name="cultures"/>:
    /// the input <see cref="Problems"/> reads. A key the localizer has no entry for is left out.
    /// </summary>
    internal static IReadOnlyDictionary<string, IReadOnlyDictionary<string, string>> Read(IStringLocalizer localizer, IEnumerable<CultureInfo> cultures)
    {
        var read = new Dictionary<string, IReadOnlyDictionary<string, string>>(StringComparer.Ordinal);
        var previous = CultureInfo.CurrentUICulture;

        try
        {
            foreach (var culture in cultures)
            {
                var name = culture.Name.Length == 0 ? "(invariant)" : culture.Name;

                if (read.ContainsKey(name))
                {
                    continue;
                }

                // A localizer answers for the current UI culture; there is no other way to ask it.
                CultureInfo.CurrentUICulture = culture;

                var table = new Dictionary<string, string>(StringComparer.Ordinal);

                foreach (var key in English.Keys)
                {
                    if (localizer[key] is { ResourceNotFound: false } text)
                    {
                        table[key] = text.Value;
                    }
                }

                read[name] = table;
            }
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }

        return read;
    }

    /// <summary>The text as encoded HTML, with already-safe values spliced into its placeholders.</summary>
    internal static string Html(IStringLocalizer? localizer, string key, params string[] safeHtml)
    {
        var encoded = WebUtility.HtmlEncode(Localized(localizer, key));

        for (var i = 0; i < safeHtml.Length; i++)
        {
            encoded = encoded.Replace("{" + i.ToString(CultureInfo.InvariantCulture) + "}", safeHtml[i], StringComparison.Ordinal);
        }

        return encoded;
    }

    private static string Localized(IStringLocalizer? localizer, string key)
    {
        if (localizer is null)
        {
            return Default(key);
        }

        var localized = localizer[key];

        return localized.ResourceNotFound || !Placeholders(localized.Value).SetEquals(Placeholders(Default(key)))
            ? Default(key)
            : localized.Value;
    }

    private static HashSet<int> Placeholders(string text)
    {
        var found = new HashSet<int>();

        for (var i = 0; i + 2 < text.Length; i++)
        {
            if (text[i] == '{' && text[i + 2] == '}' && char.IsAsciiDigit(text[i + 1]))
            {
                found.Add(text[i + 1] - '0');
            }
        }

        return found;
    }
}
