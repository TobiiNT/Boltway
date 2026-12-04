using System.Text.Json;

namespace Boltway.Broker.Rules;

/// <summary>The outcome of reading a rule file: the rules, or every problem with it.</summary>
public sealed class RuleFileResult
{
    internal RuleFileResult(RuleSet? rules, IReadOnlyList<string> problems)
    {
        Rules = rules;
        Problems = problems;
    }

    /// <summary>The rules, or <see langword="null"/> when <see cref="Problems"/> is not empty.</summary>
    public RuleSet? Rules { get; }

    /// <summary>Every problem found, each naming the file and where in it. Empty when it loaded.</summary>
    public IReadOnlyList<string> Problems { get; }
}

/// <summary>
/// Reads the rule file. Decision record section 4.2; S-75 and S-76.
/// </summary>
/// <remarks>
/// <para>The file is JSON, comments allowed, in this shape:</para>
/// <code>
/// {
///   "rules": [
///     {
///       "id": "client-a-writes",
///       "client_id": "client-a",
///       "effect": "allow",
///       "repositories": ["service-a", "service-b"],
///       "permissions": { "contents": "write", "pull_requests": "write" },
///       "unless": { "permissions": { "administration": "read" } }
///     },
///     {
///       "id": "client-a-admin-needs-a-person",
///       "client_id": "client-a",
///       "effect": "approve",
///       "repositories": ["service-a"],
///       "permissions": { "administration": "write" },
///       "approvers": ["user-1"]
///     }
///   ]
/// }
/// </code>
/// <list type="bullet">
/// <item><description><c>id</c>: required, unique in the file. Logged with every decision the rule makes.</description></item>
/// <item><description><c>client_id</c>: required. The one client the rule is about.</description></item>
/// <item><description><c>effect</c>: required, exactly <c>deny</c>, <c>approve</c> or <c>allow</c>.</description></item>
/// <item><description><c>repositories</c>: required, a non-empty array of names.</description></item>
/// <item><description><c>permissions</c>: required, a non-empty object of permission name to <c>read</c>, <c>write</c> or <c>admin</c>.</description></item>
/// <item><description>
/// <c>unless</c>: optional, not on a <c>deny</c>. An object with <c>repositories</c>,
/// <c>permissions</c> or both, each non-empty when present. See <see cref="RuleCondition"/>.
/// </description></item>
/// <item><description>
/// <c>approvers</c>: required on an <c>approve</c> rule and refused on any other, a non-empty array
/// of subjects (<c>sub</c>) at the authorization server. See <see cref="BrokerRule.Approvers"/>.
/// </description></item>
/// </list>
/// <para>
/// <b>Everything wrong is reported, and nothing wrong is tolerated (S-76).</b> A missing or
/// unreadable file, invalid JSON, a missing or unknown member, a member named twice in one object, an
/// unknown effect or level, an empty set, a repository listed twice, a duplicate rule id, an
/// <c>unless</c> on a <c>deny</c>, and any value that is empty, padded with whitespace or contains
/// <c>*</c> are all problems, collected together so an operator fixes the file in one pass. A file
/// with a problem yields no rules at all: there is no partial load, because the rule that failed to
/// load might have been the deny.
/// </para>
/// <para>
/// <b>A <c>*</c> is refused rather than compared literally (S-75).</b> Nothing here is a pattern, and
/// a configured <c>service-*</c> read literally would be a rule that silently matches nothing, written
/// by somebody who believed it matched everything.
/// </para>
/// <para>
/// <b>A problem names where, never what.</b> Each one carries the file and a path such as
/// <c>rules[2].effect</c> or <c>rules[0].permissions.contents</c>, and no value read from the file:
/// member names appear because they are the path, values never do, and neither does the JSON
/// reader's own message, which can quote the input. A secret pasted into the wrong file is then not
/// repeated into a startup log (S-77), and the path is enough to find the line.
/// </para>
/// </remarks>
public static class RuleFileLoader
{
    /// <summary>Read and validate a rule file.</summary>
    /// <param name="path">The file.</param>
    /// <returns>The rules, or every problem.</returns>
    public static RuleFileResult Load(string path)
    {
        ArgumentNullException.ThrowIfNull(path);

        var reader = new Reader(path);
        var rules = reader.Read();

        return reader.Problems.Count == 0
            ? new RuleFileResult(new RuleSet(rules), [])
            : new RuleFileResult(null, reader.Problems);
    }

    /// <summary>One pass over one file, collecting problems as it goes.</summary>
    private sealed class Reader(string path)
    {
        private static readonly string[] TopMembers = ["rules"];
        private static readonly string[] RuleMembers = ["id", "client_id", "effect", "repositories", "permissions", "unless", "approvers"];
        private static readonly string[] RequiredRuleMembers = ["id", "client_id", "effect", "repositories", "permissions"];
        private static readonly string[] UnlessMembers = ["repositories", "permissions"];

        internal List<string> Problems { get; } = [];

        private void Problem(string where, string what) => Problems.Add($"{path}: {where}: {what}");

        internal List<BrokerRule> Read()
        {
            if (!File.Exists(path))
            {
                Problems.Add($"{path}: the rule file does not exist.");
                return [];
            }

            string text;

            try
            {
                text = File.ReadAllText(path);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // The type and not the message: the message names nothing the path does not, and an
                // exception message is not something this class has read to know it is safe.
                Problems.Add($"{path}: the rule file could not be read ({e.GetType().Name}).");
                return [];
            }

            JsonDocument document;

            try
            {
                document = JsonDocument.Parse(text, new JsonDocumentOptions
                {
                    // Comments, because the reason for a rule belongs beside it. Trailing commas no:
                    // the file is read by other tools too, and most of them refuse one.
                    CommentHandling = JsonCommentHandling.Skip,
                    AllowTrailingCommas = false,
                });
            }
            catch (JsonException e)
            {
                // Position only. The reader's message can quote the offending input.
                Problems.Add(
                    $"{path}: the rule file is not valid JSON (line {(e.LineNumber ?? 0) + 1}, "
                    + $"byte {(e.BytePositionInLine ?? 0) + 1}).");
                return [];
            }

            using (document)
            {
                return ReadRoot(document.RootElement);
            }
        }

        private List<BrokerRule> ReadRoot(JsonElement root)
        {
            const string Top = "(top level)";

            if (root.ValueKind is not JsonValueKind.Object)
            {
                Problem(Top, "is not an object with a 'rules' array.");
                return [];
            }

            var members = Members(root, Top, TopMembers, TopMembers);

            if (!members.TryGetValue("rules", out var array))
            {
                return [];
            }

            if (array.ValueKind is not JsonValueKind.Array)
            {
                Problem("rules", "is not an array.");
                return [];
            }

            var rules = new List<BrokerRule>();
            var ids = new Dictionary<string, int>(StringComparer.Ordinal);
            var index = 0;

            foreach (var element in array.EnumerateArray())
            {
                var where = $"rules[{index}]";

                var rule = ReadRule(element, where, out var id);

                // Unique, because a decision names the rule that made it (S-79) and two rules
                // answering to one name make that line ambiguous exactly when it is read. Checked on
                // every id that parsed, whatever else is wrong with its rule, so the duplicate is in
                // the first report rather than the second.
                if (id is not null && !ids.TryAdd(id, index))
                {
                    Problem(where + ".id", $"is a duplicate of rules[{ids[id]}].id; a rule id names one rule.");
                }
                else if (rule is not null)
                {
                    rules.Add(rule);
                }

                index++;
            }

            return rules;
        }

        private BrokerRule? ReadRule(JsonElement element, string where, out string? id)
        {
            id = null;

            if (element.ValueKind is not JsonValueKind.Object)
            {
                Problem(where, "is not an object.");
                return null;
            }

            var before = Problems.Count;
            var members = Members(element, where, RuleMembers, RequiredRuleMembers);

            id = members.TryGetValue("id", out var idElement) ? Name(idElement, where + ".id", "an id") : null;
            var clientId = members.TryGetValue("client_id", out var clientElement) ? Name(clientElement, where + ".client_id", "a client_id") : null;

            RuleEffect? effect = null;

            if (members.TryGetValue("effect", out var effectElement))
            {
                if (effectElement.ValueKind is JsonValueKind.String && RuleEffects.TryParse(effectElement.GetString(), out var parsed))
                {
                    effect = parsed;
                }
                else
                {
                    Problem(where + ".effect", "is not exactly one of deny, approve, allow.");
                }
            }

            var repositories = members.TryGetValue("repositories", out var repositoriesElement)
                ? Repositories(repositoriesElement, where + ".repositories")
                : null;

            var permissions = members.TryGetValue("permissions", out var permissionsElement)
                ? Permissions(permissionsElement, where + ".permissions")
                : null;

            RuleCondition? unless = null;

            if (members.TryGetValue("unless", out var unlessElement))
            {
                if (effect is RuleEffect.Deny)
                {
                    Problem(
                        where + ".unless",
                        "is on a deny rule, where it would read as an exception that allows, which no rule "
                        + "here can express. Write a narrower deny instead.");
                }
                else
                {
                    unless = Unless(unlessElement, where + ".unless");
                }
            }

            List<string>? approvers = null;

            if (members.TryGetValue("approvers", out var approversElement))
            {
                if (effect is RuleEffect.Approve)
                {
                    approvers = Approvers(approversElement, where + ".approvers");
                }
                else if (effect is not null)
                {
                    // Refused rather than ignored: somebody who wrote approvers on an allow believed
                    // the rule asked a person, and it would mint without asking anybody.
                    Problem(where + ".approvers", "is on a rule whose effect is not approve, where nobody is asked.");
                }
            }
            else if (effect is RuleEffect.Approve)
            {
                // No default approver. A request held for nobody is a request that expires, and a
                // rule that reads as "a person decides" should name the person.
                Problem(where, "missing 'approvers': an approve rule names who may approve.");
            }

            if (Problems.Count != before || id is null || clientId is null || effect is null
                || repositories is null || permissions is null || (effect is RuleEffect.Approve && approvers is null))
            {
                return null;
            }

            return new BrokerRule(id, clientId, effect.Value, repositories, permissions, unless, approvers);
        }

        private RuleCondition? Unless(JsonElement element, string where)
        {
            if (element.ValueKind is not JsonValueKind.Object)
            {
                Problem(where, "is not an object.");
                return null;
            }

            var members = Members(element, where, UnlessMembers, required: []);

            if (members.Count == 0)
            {
                Problem(where, "names neither repositories nor permissions, so it would refuse everything its rule allows.");
                return null;
            }

            var repositories = members.TryGetValue("repositories", out var r) ? Repositories(r, where + ".repositories") : null;
            var permissions = members.TryGetValue("permissions", out var p) ? Permissions(p, where + ".permissions") : null;

            return new RuleCondition(repositories, permissions);
        }

        private List<string>? Repositories(JsonElement element, string where)
        {
            if (element.ValueKind is not JsonValueKind.Array)
            {
                Problem(where, "is not an array of repository names.");
                return null;
            }

            var repositories = new List<string>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var index = 0;
            var valid = true;

            foreach (var item in element.EnumerateArray())
            {
                var at = $"{where}[{index++}]";

                if (Name(item, at, "a repository name") is not { } name)
                {
                    valid = false;
                }
                else if (!seen.Add(name))
                {
                    Problem(at, "lists a repository twice.");
                    valid = false;
                }
                else
                {
                    repositories.Add(name);
                }
            }

            if (index == 0)
            {
                Problem(where, "is empty. A rule names at least one repository; nothing is read as everything.");
                return null;
            }

            return valid ? repositories : null;
        }

        private List<string>? Approvers(JsonElement element, string where)
        {
            if (element.ValueKind is not JsonValueKind.Array)
            {
                Problem(where, "is not an array of subjects.");
                return null;
            }

            var approvers = new List<string>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var index = 0;
            var valid = true;

            foreach (var item in element.EnumerateArray())
            {
                var at = $"{where}[{index++}]";

                if (Name(item, at, "a subject") is not { } subject)
                {
                    valid = false;
                }
                else if (!seen.Add(subject))
                {
                    Problem(at, "lists a subject twice.");
                    valid = false;
                }
                else
                {
                    approvers.Add(subject);
                }
            }

            if (index == 0)
            {
                Problem(where, "is empty. An approve rule names at least one person who may approve.");
                return null;
            }

            return valid ? approvers : null;
        }

        private List<KeyValuePair<string, PermissionLevel>>? Permissions(JsonElement element, string where)
        {
            if (element.ValueKind is not JsonValueKind.Object)
            {
                Problem(where, "is not an object of permission name to level.");
                return null;
            }

            var permissions = new List<KeyValuePair<string, PermissionLevel>>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var count = 0;
            var valid = true;

            foreach (var property in element.EnumerateObject())
            {
                count++;

                if (!Acceptable(property.Name, where, "a permission name"))
                {
                    valid = false;
                    continue;
                }

                if (!seen.Add(property.Name))
                {
                    Problem(where, $"'{property.Name}' appears twice, and neither occurrence is chosen over the other.");
                    valid = false;
                    continue;
                }

                if (property.Value.ValueKind is JsonValueKind.String
                    && PermissionLevels.TryParse(property.Value.GetString(), out var level))
                {
                    permissions.Add(KeyValuePair.Create(property.Name, level));
                }
                else
                {
                    Problem($"{where}.{property.Name}", "is not exactly one of read, write, admin.");
                    valid = false;
                }
            }

            if (count == 0)
            {
                Problem(where, "is empty. A rule names at least one permission; nothing is read as everything.");
                return null;
            }

            return valid ? permissions : null;
        }

        /// <summary>A string value that is a name: non-empty, unpadded, no <c>*</c>.</summary>
        private string? Name(JsonElement element, string where, string what)
        {
            if (element.ValueKind is not JsonValueKind.String)
            {
                Problem(where, $"is not a string, and {what} is one.");
                return null;
            }

            var value = element.GetString()!;

            return Acceptable(value, where, what) ? value : null;
        }

        private bool Acceptable(string value, string where, string what)
        {
            if (value.Length == 0)
            {
                Problem(where, $"{what} is empty.");
                return false;
            }

            if (char.IsWhiteSpace(value[0]) || char.IsWhiteSpace(value[^1]))
            {
                Problem(where, $"{what} begins or ends with whitespace. Nothing is trimmed (S-75), so it would never match.");
                return false;
            }

            if (value.Contains('*', StringComparison.Ordinal))
            {
                Problem(
                    where,
                    $"{what} contains '*'. Nothing here is a pattern (S-75), and a '*' compared literally would "
                    + "match nothing while reading as if it matched everything.");
                return false;
            }

            return true;
        }

        /// <summary>
        /// The members of an object, each known one once, reporting unknown, repeated and missing ones.
        /// </summary>
        /// <remarks>
        /// A repeated member is refused rather than resolved. Most JSON readers keep the last one, so a
        /// reviewer reading the first <c>"effect": "deny"</c> would be approving a rule whose effect is
        /// whatever comes after it.
        /// </remarks>
        private Dictionary<string, JsonElement> Members(
            JsonElement element, string where, string[] known, string[] required)
        {
            var members = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            var repeated = new HashSet<string>(StringComparer.Ordinal);

            foreach (var property in element.EnumerateObject())
            {
                if (!known.Contains(property.Name, StringComparer.Ordinal))
                {
                    Problem(where, $"unknown member '{property.Name}'.");
                }
                else if (!members.TryAdd(property.Name, property.Value) && repeated.Add(property.Name))
                {
                    Problem(where, $"'{property.Name}' appears twice, and neither occurrence is chosen over the other.");
                }
            }

            foreach (var name in required)
            {
                if (!members.ContainsKey(name))
                {
                    Problem(where, $"missing '{name}'.");
                }
            }

            foreach (var name in repeated)
            {
                members.Remove(name);
            }

            return members;
        }
    }
}
