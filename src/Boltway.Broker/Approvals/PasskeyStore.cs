using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Boltway.Broker.Approvals;

/// <summary>A passkey enrolled to a person.</summary>
/// <param name="CredentialId">The credential id, base64url.</param>
/// <param name="Subject">The person it is enrolled to: their <c>sub</c> at the authorization server.</param>
/// <param name="PublicKey">Its COSE public key, base64url.</param>
/// <param name="SignCount">The highest signature counter seen; zero for an authenticator that keeps none.</param>
/// <param name="CreatedAt">When it was enrolled.</param>
public sealed record PasskeyCredential(
    [property: JsonPropertyName("id")] string CredentialId,
    [property: JsonPropertyName("subject")] string Subject,
    [property: JsonPropertyName("public_key")] string PublicKey,
    [property: JsonPropertyName("sign_count")] uint SignCount,
    [property: JsonPropertyName("created_at")] DateTimeOffset CreatedAt);

/// <summary>
/// A one-time permission, made on the host, for one person to enrol a passkey (S-81). Only the
/// SHA-256 of its code is kept; the code itself is printed once, to the operator who made it.
/// </summary>
/// <param name="CodeHash">SHA-256 of the code, lower-case hex.</param>
/// <param name="Subject">The person it is for.</param>
/// <param name="ExpiresAt">When it stops working.</param>
public sealed record EnrolmentInvitation(
    [property: JsonPropertyName("code_sha256")] string CodeHash,
    [property: JsonPropertyName("subject")] string Subject,
    [property: JsonPropertyName("expires_at")] DateTimeOffset ExpiresAt)
{
    /// <summary>A new invitation for <paramref name="subject"/>, and the code to hand that person, once.</summary>
    /// <param name="subject">The person's <c>sub</c> at the authorization server.</param>
    /// <param name="expiresAt">When it stops working.</param>
    /// <returns>The invitation to store, and its code: 32 random bytes, base64url. Only the code's hash is stored.</returns>
    public static (EnrolmentInvitation Invitation, string Code) Create(string subject, DateTimeOffset expiresAt)
    {
        ArgumentException.ThrowIfNullOrEmpty(subject);

        var code = WebAuthn.WebAuthnEncoding.Encode(RandomNumberGenerator.GetBytes(32));
        return (new EnrolmentInvitation(HashOf(code), subject, expiresAt), code);
    }

    /// <summary>The SHA-256 of a code, lower-case hex, as the store keeps it.</summary>
    /// <param name="code">The code.</param>
    /// <returns>64 hex characters.</returns>
    public static string HashOf(string code)
    {
        ArgumentNullException.ThrowIfNull(code);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(code)));
    }
}

/// <summary>
/// Where passkeys and enrolment invitations live. Replaceable, registered with <c>TryAdd</c>; the
/// library's default is in memory, and the host registers <see cref="FilePasskeyStore"/>.
/// </summary>
/// <remarks>
/// <para>
/// <b>What this holds decides who can approve,</b> so writing to it is the boundary S-81 draws: the
/// broker adds a passkey only after an assertion from one the same person already holds, or against
/// an invitation made on the host. A replacement that let anything else write here would be a web
/// enrolment path by another name.
/// </para>
/// <para>
/// Nothing here is secret: a public key and a hash. It is integrity that matters, so a store's file
/// or table is writable by the broker and the host's operator and nobody else.
/// </para>
/// </remarks>
public interface IPasskeyStore
{
    /// <summary>The passkey with this id, or <see langword="null"/>.</summary>
    Task<PasskeyCredential?> FindAsync(string credentialId, CancellationToken cancellationToken);

    /// <summary>Every passkey enrolled to a subject.</summary>
    Task<IReadOnlyList<PasskeyCredential>> ForSubjectAsync(string subject, CancellationToken cancellationToken);

    /// <summary>Every passkey, for the host's list command.</summary>
    Task<IReadOnlyList<PasskeyCredential>> AllAsync(CancellationToken cancellationToken);

    /// <summary>Add a passkey. <see langword="false"/> when its id is already enrolled.</summary>
    Task<bool> AddAsync(PasskeyCredential credential, CancellationToken cancellationToken);

    /// <summary>Move a passkey's counter from <paramref name="expected"/> to <paramref name="advanced"/>, only if it is still <paramref name="expected"/>.</summary>
    Task<bool> AdvanceCounterAsync(string credentialId, uint expected, uint advanced, CancellationToken cancellationToken);

    /// <summary>Remove a passkey. <see langword="false"/> when there was none.</summary>
    Task<bool> RemoveAsync(string credentialId, CancellationToken cancellationToken);

    /// <summary>Keep an invitation. A store may drop the ones that have expired by its clock as it does.</summary>
    Task AddInvitationAsync(EnrolmentInvitation invitation, CancellationToken cancellationToken);

    /// <summary>The invitation with this code hash, or <see langword="null"/>.</summary>
    Task<EnrolmentInvitation?> FindInvitationAsync(string codeHash, CancellationToken cancellationToken);

    /// <summary>
    /// Remove an invitation and answer it, to the one caller that removed it; <see langword="null"/>
    /// to every other caller and for a hash that names none.
    /// </summary>
    /// <remarks>
    /// Answered rather than a yes or no, so the caller checks the expiry of the invitation it actually
    /// spent, at the moment it spent it: the one read when the enrolment began may have expired since.
    /// </remarks>
    Task<EnrolmentInvitation?> TakeInvitationAsync(string codeHash, CancellationToken cancellationToken);
}

/// <summary>
/// The library's default <see cref="IPasskeyStore"/>: memory in this process.
/// </summary>
/// <remarks>
/// Empty at every start, and the host's enrolment command runs in another process, so with this
/// store nobody can enrol and nobody can approve. It is the default for a library host that enrols
/// in code and for tests; a deployment uses <see cref="FilePasskeyStore"/> or its own.
/// </remarks>
public sealed class InMemoryPasskeyStore : IPasskeyStore
{
    private readonly Lock _lock = new();
    private readonly PasskeyFile _state = new();
    private readonly TimeProvider _time;

    /// <summary>A store in memory, reading the time from <paramref name="time"/>.</summary>
    /// <param name="time">The clock an invitation's expiry is read against; the system's when <see langword="null"/>.</param>
    public InMemoryPasskeyStore(TimeProvider? time = null)
    {
        _time = time ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public Task<PasskeyCredential?> FindAsync(string credentialId, CancellationToken cancellationToken) =>
        Task.FromResult(Read(s => s.Find(credentialId)));

    /// <inheritdoc />
    public Task<IReadOnlyList<PasskeyCredential>> ForSubjectAsync(string subject, CancellationToken cancellationToken) =>
        Task.FromResult(Read(s => s.ForSubject(subject)));

    /// <inheritdoc />
    public Task<IReadOnlyList<PasskeyCredential>> AllAsync(CancellationToken cancellationToken) =>
        Task.FromResult(Read<IReadOnlyList<PasskeyCredential>>(s => [.. s.Credentials]));

    /// <inheritdoc />
    public Task<bool> AddAsync(PasskeyCredential credential, CancellationToken cancellationToken) =>
        Task.FromResult(Read(s => s.Add(credential)));

    /// <inheritdoc />
    public Task<bool> AdvanceCounterAsync(string credentialId, uint expected, uint advanced, CancellationToken cancellationToken) =>
        Task.FromResult(Read(s => s.Advance(credentialId, expected, advanced)));

    /// <inheritdoc />
    public Task<bool> RemoveAsync(string credentialId, CancellationToken cancellationToken) =>
        Task.FromResult(Read(s => s.Remove(credentialId)));

    /// <inheritdoc />
    public Task AddInvitationAsync(EnrolmentInvitation invitation, CancellationToken cancellationToken)
    {
        Read(s => s.AddInvitation(invitation, _time.GetUtcNow()));
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<EnrolmentInvitation?> FindInvitationAsync(string codeHash, CancellationToken cancellationToken) =>
        Task.FromResult(Read(s => s.FindInvitation(codeHash)));

    /// <inheritdoc />
    public Task<EnrolmentInvitation?> TakeInvitationAsync(string codeHash, CancellationToken cancellationToken) =>
        Task.FromResult(Read(s => s.TakeInvitation(codeHash)));

    private T Read<T>(Func<PasskeyFile, T> operation)
    {
        lock (_lock)
        {
            return operation(_state);
        }
    }
}

/// <summary>
/// A <see cref="IPasskeyStore"/> over one JSON file, shared by the running broker and the host's
/// enrolment command.
/// </summary>
/// <remarks>
/// <para>
/// <b>Why a file:</b> the host command that enrols the first passkey runs as a separate process,
/// over a shell on the host (decision record section 4.5), and has to write somewhere the running
/// broker reads. Every operation reads the file, changes it, and replaces it whole by renaming a
/// temporary file over it, under an exclusive lock on a sibling <c>.lock</c> file that both processes
/// take. Nothing is cached, so a passkey the command removed is refused from the next request.
/// </para>
/// <para>
/// <b>Written owner-only</b> (<c>0600</c>) on Unix. A missing file is an empty store, created on the
/// first write. A file that does not parse is an error on every call rather than an empty store,
/// because an empty store answers "nobody can approve" and a corrupted one should be noticed.
/// </para>
/// <para>
/// Fine for the handful of people who approve; not a database. One host only: a file on two replicas
/// is two stores.
/// </para>
/// </remarks>
public sealed class FilePasskeyStore : IPasskeyStore, IDisposable
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    private readonly string _path;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim _gate = new(1, 1);

    /// <summary>A store over <paramref name="path"/>. Its directory must exist.</summary>
    /// <param name="path">The file.</param>
    /// <param name="time">The clock an invitation's expiry is read against; the system's when <see langword="null"/>.</param>
    public FilePasskeyStore(string path, TimeProvider? time = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        _path = Path.GetFullPath(path);
        _time = time ?? TimeProvider.System;
    }

    /// <summary>What is wrong with a path for this store, or nothing.</summary>
    /// <param name="path">The configured path.</param>
    /// <returns>Problems, each a sentence.</returns>
    public static IReadOnlyList<string> Check(string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return ["missing. Approvals need a file to keep passkeys in, which the host's enrol-passkey command writes too."];
        }

        var directory = Path.GetDirectoryName(Path.GetFullPath(path));

        return directory is null || !Directory.Exists(directory)
            ? [$"names a file in '{directory}', which does not exist."]
            : [];
    }

    /// <inheritdoc />
    public Task<PasskeyCredential?> FindAsync(string credentialId, CancellationToken cancellationToken) =>
        WithFileAsync(s => (s.Find(credentialId), false), cancellationToken);

    /// <inheritdoc />
    public Task<IReadOnlyList<PasskeyCredential>> ForSubjectAsync(string subject, CancellationToken cancellationToken) =>
        WithFileAsync(s => (s.ForSubject(subject), false), cancellationToken);

    /// <inheritdoc />
    public Task<IReadOnlyList<PasskeyCredential>> AllAsync(CancellationToken cancellationToken) =>
        WithFileAsync<IReadOnlyList<PasskeyCredential>>(s => ([.. s.Credentials], false), cancellationToken);

    /// <inheritdoc />
    public Task<bool> AddAsync(PasskeyCredential credential, CancellationToken cancellationToken) =>
        WithFileAsync(s => Changed(s.Add(credential)), cancellationToken);

    /// <inheritdoc />
    public Task<bool> AdvanceCounterAsync(string credentialId, uint expected, uint advanced, CancellationToken cancellationToken) =>
        WithFileAsync(s => Changed(s.Advance(credentialId, expected, advanced)), cancellationToken);

    /// <inheritdoc />
    public Task<bool> RemoveAsync(string credentialId, CancellationToken cancellationToken) =>
        WithFileAsync(s => Changed(s.Remove(credentialId)), cancellationToken);

    /// <inheritdoc />
    public Task AddInvitationAsync(EnrolmentInvitation invitation, CancellationToken cancellationToken) =>
        WithFileAsync(s => (s.AddInvitation(invitation, _time.GetUtcNow()), true), cancellationToken);

    /// <inheritdoc />
    public Task<EnrolmentInvitation?> FindInvitationAsync(string codeHash, CancellationToken cancellationToken) =>
        WithFileAsync(s => (s.FindInvitation(codeHash), false), cancellationToken);

    /// <inheritdoc />
    public Task<EnrolmentInvitation?> TakeInvitationAsync(string codeHash, CancellationToken cancellationToken) =>
        WithFileAsync(s => s.TakeInvitation(codeHash) is { } taken ? (taken, true) : ((EnrolmentInvitation?)null, false), cancellationToken);

    /// <inheritdoc />
    public void Dispose() => _gate.Dispose();

    private static (bool, bool) Changed(bool changed) => (changed, changed);

    private async Task<T> WithFileAsync<T>(Func<PasskeyFile, (T Result, bool Write)> operation, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            using var held = await LockAsync(cancellationToken).ConfigureAwait(false);

            var state = File.Exists(_path)
                ? JsonSerializer.Deserialize<PasskeyFile>(await File.ReadAllBytesAsync(_path, cancellationToken).ConfigureAwait(false), Json)
                    ?? throw new InvalidDataException($"The passkey file '{_path}' is empty JSON.")
                : new PasskeyFile();

            var (result, write) = operation(state);

            if (write)
            {
                var temporary = _path + ".tmp";
                await File.WriteAllBytesAsync(temporary, JsonSerializer.SerializeToUtf8Bytes(state, Json), cancellationToken).ConfigureAwait(false);

                if (!OperatingSystem.IsWindows())
                {
                    File.SetUnixFileMode(temporary, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }

                File.Move(temporary, _path, overwrite: true);
            }

            return result;
        }
        catch (JsonException e)
        {
            // Position only: the reader's message can quote the file.
            throw new InvalidDataException($"The passkey file '{_path}' is not valid (line {(e.LineNumber ?? 0) + 1}).");
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>The cross-process lock: an exclusive handle on the sibling lock file, retried briefly.</summary>
    private async Task<FileStream> LockAsync(CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                return new FileStream(_path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException) when (attempt < 100)
            {
                await Task.Delay(50, cancellationToken).ConfigureAwait(false);
            }
        }
    }
}

/// <summary>The stored shape, shared by both stores so they cannot come to disagree about a rule.</summary>
internal sealed class PasskeyFile
{
    [JsonPropertyName("credentials")]
    public List<PasskeyCredential> Credentials { get; set; } = [];

    [JsonPropertyName("invitations")]
    public List<EnrolmentInvitation> Invitations { get; set; } = [];

    internal PasskeyCredential? Find(string id) =>
        Credentials.Find(c => string.Equals(c.CredentialId, id, StringComparison.Ordinal));

    internal IReadOnlyList<PasskeyCredential> ForSubject(string subject) =>
        [.. Credentials.Where(c => string.Equals(c.Subject, subject, StringComparison.Ordinal))];

    internal bool Add(PasskeyCredential credential)
    {
        ArgumentNullException.ThrowIfNull(credential);

        if (Find(credential.CredentialId) is not null)
        {
            return false;
        }

        Credentials.Add(credential);
        return true;
    }

    internal bool Advance(string id, uint from, uint to)
    {
        var index = Credentials.FindIndex(c => string.Equals(c.CredentialId, id, StringComparison.Ordinal));

        if (index < 0 || Credentials[index].SignCount != from)
        {
            return false;
        }

        Credentials[index] = Credentials[index] with { SignCount = to };
        return true;
    }

    internal bool Remove(string id) =>
        Credentials.RemoveAll(c => string.Equals(c.CredentialId, id, StringComparison.Ordinal)) > 0;

    internal bool AddInvitation(EnrolmentInvitation invitation, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(invitation);

        // Expired ones go when a new one comes, so the file does not grow with every command run. By
        // the store's clock, the one every expiry here is read against, not the machine's.
        Invitations.RemoveAll(i => i.ExpiresAt < now);
        Invitations.Add(invitation);
        return true;
    }

    internal EnrolmentInvitation? FindInvitation(string hash) =>
        Invitations.Find(i => string.Equals(i.CodeHash, hash, StringComparison.Ordinal));

    internal EnrolmentInvitation? TakeInvitation(string hash)
    {
        var taken = FindInvitation(hash);

        if (taken is not null)
        {
            Invitations.RemoveAll(i => string.Equals(i.CodeHash, hash, StringComparison.Ordinal));
        }

        return taken;
    }
}
