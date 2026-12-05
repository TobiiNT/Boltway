using System.Text.RegularExpressions;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// Every JSON setting the authorization server host reads into an entry type is read strictly: a
/// member the image does not know refuses startup, naming the setting, rather than being ignored.
/// </summary>
/// <remarks>
/// <para>
/// <b>Ignored is the dangerous reading.</b> A misspelled member of <c>CLIENTS</c> or
/// <c>RESOURCES</c> was dropped without a word, and one of them, <c>allowedRoles</c>, is the list that
/// decides who may use a client or a resource at all (X-45): misspelled, the entry admitted every
/// account and looked as though it did not. <c>SEED_ROLES</c> is the same shape one step earlier - a
/// misspelled <c>permissions</c> defines a role that stands for nothing. <c>FEDERATED_CLIENTS</c> was
/// already strict, for the reason its own comment gives.
/// </para>
/// <para>
/// <b>Read off disk, like <see cref="HostConfigurationDocumentationTests"/></b>, because no test
/// project references the host and that test's remarks say why none should. The rule is stated over
/// the file's own declarations, so a new <c>*Entry</c> type is held to it without this test being
/// edited: each one must be read through <c>ReadStrict</c>, and nothing may hand one to
/// <c>JsonSerializer.Deserialize</c> directly.
/// </para>
/// </remarks>
public sealed partial class HostStrictConfigurationTests
{
    private static string ProgramSource()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);

        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "Boltway.slnx")))
        {
            directory = directory.Parent;
        }

        Assert.NotNull(directory);

        return File.ReadAllText(Path.Combine(
            directory.FullName, "hosts", "Boltway.AuthorizationServer.Host", "Program.cs"));
    }

    [GeneratedRegex(@"internal sealed class (\w+Entry)\b")]
    private static partial Regex EntryDeclaration();

    [GeneratedRegex(@"ReadStrict<Dictionary<string, (\w+Entry)>>\(")]
    private static partial Regex StrictRead();

    [GeneratedRegex(@"JsonSerializer\.Deserialize<[^(]*\b(\w+Entry)\b[^(]*>\(")]
    private static partial Regex DirectRead();

    /// <summary>The control: the scan finds the entry types it is about, so an empty match is not a pass.</summary>
    [Fact]
    public void The_scan_finds_the_entry_types()
    {
        var declared = EntryDeclaration().Matches(ProgramSource()).Select(m => m.Groups[1].Value).ToHashSet();

        Assert.Superset(new HashSet<string> { "ClientEntry", "ResourceEntry", "RoleSeedEntry", "FederatedClientEntry" }, declared);
    }

    /// <summary>Every entry type is read through <c>ReadStrict</c>.</summary>
    [Fact]
    public void Every_entry_type_is_read_strictly()
    {
        var source = ProgramSource();

        var declared = EntryDeclaration().Matches(source).Select(m => m.Groups[1].Value)

            // Nested inside another entry, so it is read by the call that reads its parent.
            .Where(name => name is not "FederatedIssuerEntry")
            .ToHashSet();

        var strict = StrictRead().Matches(source).Select(m => m.Groups[1].Value).ToHashSet();

        Assert.Empty(declared.Except(strict));
    }

    /// <summary>Nothing hands an entry type to the serializer around <c>ReadStrict</c>.</summary>
    [Fact]
    public void No_entry_type_is_deserialized_directly()
    {
        var direct = DirectRead().Matches(ProgramSource()).Select(m => m.Groups[1].Value).ToList();

        Assert.Empty(direct);
    }
}
