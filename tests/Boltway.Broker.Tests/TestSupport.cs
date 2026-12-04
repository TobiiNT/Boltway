using System.Collections.Concurrent;
using Boltway.Broker.Matching;
using Boltway.Broker.Rules;
using Boltway.Broker.Secrets;
using Microsoft.Extensions.Logging;

namespace Boltway.Broker.Tests;

/// <summary>Short ways to write rules and requests, so a test reads as the rule file would.</summary>
internal static class Rule
{
    internal static BrokerRule Allow(string id, string client, string[] repositories, params (string Name, PermissionLevel Level)[] permissions) =>
        new(id, client, RuleEffect.Allow, repositories, Map(permissions));

    internal static BrokerRule Approve(string id, string client, string[] repositories, params (string Name, PermissionLevel Level)[] permissions) =>
        new(id, client, RuleEffect.Approve, repositories, Map(permissions));

    internal static BrokerRule Deny(string id, string client, string[] repositories, params (string Name, PermissionLevel Level)[] permissions) =>
        new(id, client, RuleEffect.Deny, repositories, Map(permissions));

    internal static BrokerRule AllowUnless(
        string id,
        string client,
        string[] repositories,
        (string Name, PermissionLevel Level)[] permissions,
        string[]? unlessRepositories,
        (string Name, PermissionLevel Level)[]? unlessPermissions) =>
        new(id, client, RuleEffect.Allow, repositories, Map(permissions),
            new RuleCondition(unlessRepositories, unlessPermissions is null ? null : Map(unlessPermissions)));

    internal static CredentialRequest Ask(string[] repositories, params (string Name, PermissionLevel Level)[] permissions) =>
        new(repositories, Map(permissions));

    internal static RuleSet Set(params BrokerRule[] rules) => new(rules);

    private static KeyValuePair<string, PermissionLevel>[] Map((string Name, PermissionLevel Level)[] permissions) =>
        [.. permissions.Select(p => KeyValuePair.Create(p.Name, p.Level))];
}

/// <summary>
/// A secret source answering from a fixed table, and refusing every id it was not given.
/// </summary>
/// <remarks>
/// It builds each <see cref="SecretValue"/> from the string it was handed and never reads one back,
/// so it adds no caller of <c>Reveal</c> for the architecture rule to argue with.
/// </remarks>
internal sealed class FixedSecretSource : ISecretSource
{
    private readonly Dictionary<string, string> _values;

    internal FixedSecretSource(params (string Id, string Value)[] values)
    {
        _values = values.ToDictionary(v => v.Id, v => v.Value, StringComparer.Ordinal);
    }

    public Task<SecretValue> GetAsync(string secretId, CancellationToken cancellationToken) =>
        _values.TryGetValue(secretId, out var value)
            ? Task.FromResult(new SecretValue(value))
            : throw new KeyNotFoundException($"No secret with id '{secretId}'.");
}

/// <summary>A rule file on disk for one test, deleted after.</summary>
internal sealed class TempRuleFile : IDisposable
{
    internal TempRuleFile(string content)
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "broker-rules-" + Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(Path, content);
    }

    internal string Path { get; }

    public void Dispose() => File.Delete(Path);
}

/// <summary>One captured log event, with its structured properties.</summary>
internal sealed record CapturedLog(
    string Category,
    EventId EventId,
    LogLevel Level,
    IReadOnlyDictionary<string, string?> Properties,
    string Message,
    Exception? Exception)
{
    internal string? Property(string name) => Properties.GetValueOrDefault(name);

    /// <summary>Everything this event could put in front of a reader, for the "never in a log" sweeps.</summary>
    internal string Everything() =>
        Message + "\n" + string.Join("\n", Properties.Values) + "\n" + Exception;
}

/// <summary>
/// Captures everything logged, at every level, through the real <see cref="ILoggerProvider"/> seam.
/// </summary>
/// <remarks>
/// Trace and up, so an assertion that something was not logged is measuring the code rather than a
/// level filter.
/// </remarks>
internal sealed class LogSink : ILoggerProvider
{
    private readonly ConcurrentQueue<CapturedLog> _events = new();

    internal IReadOnlyList<CapturedLog> Events => [.. _events];

    internal IReadOnlyList<CapturedLog> Decisions =>
        [.. _events.Where(e => e.EventId.Id == 300 && string.Equals(e.EventId.Name, "BrokerDecision", StringComparison.Ordinal))];

    public ILogger CreateLogger(string categoryName) => new SinkLogger(categoryName, _events);

    public void Dispose() { }

    private sealed class SinkLogger(string category, ConcurrentQueue<CapturedLog> events) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            var properties = new Dictionary<string, string?>(StringComparer.Ordinal);

            if (state is IReadOnlyList<KeyValuePair<string, object?>> pairs)
            {
                foreach (var (key, value) in pairs)
                {
                    properties[key] = value?.ToString();
                }
            }

            events.Enqueue(new CapturedLog(category, eventId, logLevel, properties, formatter(state, exception), exception));
        }
    }
}

/// <summary>
/// A directory laid out the way a deployment mounts secrets, for one test, deleted after.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="Root"/> holds <see cref="Directory"/>, the secret directory a source is pointed at, and
/// anything a test plants beside it to prove a read cannot reach it. Every file is written with the
/// mode a test names, <c>0600</c> unless told otherwise, so a test about permissions is measuring the
/// mode it set rather than whatever the process umask produced.
/// </para>
/// <para>
/// Modes are set only off Windows, where <see cref="File.SetUnixFileMode(string, UnixFileMode)"/>
/// throws; the tests that depend on a mode are <see cref="UnixOnlyFactAttribute"/>.
/// </para>
/// </remarks>
internal sealed class TempSecretDirectory : IDisposable
{
    internal const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    internal TempSecretDirectory()
    {
        Root = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "broker-secrets-" + Guid.NewGuid().ToString("N"));
        Directory = System.IO.Path.Combine(Root, "secrets");
        System.IO.Directory.CreateDirectory(Directory);
    }

    /// <summary>The parent of <see cref="Directory"/>: outside the secret directory.</summary>
    internal string Root { get; }

    /// <summary>The secret directory.</summary>
    internal string Directory { get; }

    /// <summary>Write a secret file inside <see cref="Directory"/>.</summary>
    internal string Write(string name, string content, UnixFileMode mode = OwnerOnly) =>
        WriteAt(System.IO.Path.Combine(Directory, name), System.Text.Encoding.UTF8.GetBytes(content), mode);

    /// <summary>Write raw bytes inside <see cref="Directory"/>.</summary>
    internal string WriteBytes(string name, byte[] content, UnixFileMode mode = OwnerOnly) =>
        WriteAt(System.IO.Path.Combine(Directory, name), content, mode);

    /// <summary>Write a file anywhere under <see cref="Root"/>, creating its directory.</summary>
    internal string WriteUnderRoot(string relativePath, string content, UnixFileMode mode = OwnerOnly) =>
        WriteAt(System.IO.Path.Combine(Root, relativePath), System.Text.Encoding.UTF8.GetBytes(content), mode);

    internal FileSecretSource Source() => new(new FileSecretSourceOptions { Directory = Directory });

    public void Dispose() => System.IO.Directory.Delete(Root, recursive: true);

    private static string WriteAt(string path, byte[] content, UnixFileMode mode)
    {
        System.IO.Directory.CreateDirectory(System.IO.Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, content);

        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, mode);
        }

        return path;
    }
}

/// <summary>
/// A fact about Unix file modes, which do not exist on Windows. Reported as skipped there, by name,
/// rather than passing: a test that cannot measure anything says so.
/// </summary>
internal sealed class UnixOnlyFactAttribute : FactAttribute
{
    public UnixOnlyFactAttribute()
    {
        if (OperatingSystem.IsWindows())
        {
            Skip = "Unix file modes do not exist on Windows, and FileSecretSource does not check them there.";
        }
    }
}
