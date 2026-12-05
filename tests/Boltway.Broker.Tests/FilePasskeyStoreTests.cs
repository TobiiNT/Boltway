using Boltway.Broker.Approvals;

namespace Boltway.Broker.Tests;

/// <summary>
/// S-81: the file the host's passkey commands and the running broker share. Two stores over one file
/// see each other's writes, the counter only moves forward from what it was, an invitation is taken
/// once, and the file is readable by its owner only.
/// </summary>
public sealed class FilePasskeyStoreTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("broker-passkeys-").FullName;

    private string Path => System.IO.Path.Combine(_directory, "passkeys.json");

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private static PasskeyCredential Passkey(string id = "credential-1", uint count = 5) =>
        new(id, "approver-1", "pQECAyYgASFYIA", count, DateTimeOffset.UnixEpoch);

    [Fact]
    public async Task S81_two_stores_over_one_file_see_each_others_writes()
    {
        using var command = new FilePasskeyStore(Path);
        using var server = new FilePasskeyStore(Path);

        Assert.True(await command.AddAsync(Passkey(), CancellationToken.None));
        Assert.False(await server.AddAsync(Passkey(), CancellationToken.None));

        Assert.Equal("approver-1", (await server.FindAsync("credential-1", CancellationToken.None))!.Subject);
        Assert.True(await server.RemoveAsync("credential-1", CancellationToken.None));
        Assert.Empty(await command.AllAsync(CancellationToken.None));
    }

    [Fact]
    public async Task S80_the_counter_moves_only_from_the_value_the_caller_read()
    {
        using var store = new FilePasskeyStore(Path);
        await store.AddAsync(Passkey(count: 5), CancellationToken.None);

        Assert.True(await store.AdvanceCounterAsync("credential-1", 5, 6, CancellationToken.None));

        // A second signature checked against the same read loses: the stored value is no longer 5.
        Assert.False(await store.AdvanceCounterAsync("credential-1", 5, 7, CancellationToken.None));
        Assert.Equal(6u, (await store.FindAsync("credential-1", CancellationToken.None))!.SignCount);
    }

    [Fact]
    public async Task S81_an_invitation_is_kept_as_a_hash_and_taken_once()
    {
        using var store = new FilePasskeyStore(Path);
        var (invitation, code) = EnrolmentInvitation.Create("approver-1", DateTimeOffset.UtcNow.AddMinutes(15));

        await store.AddInvitationAsync(invitation, CancellationToken.None);

        Assert.DoesNotContain(code, await File.ReadAllTextAsync(Path), StringComparison.Ordinal);
        Assert.Equal("approver-1", (await store.FindInvitationAsync(EnrolmentInvitation.HashOf(code), CancellationToken.None))!.Subject);
        Assert.Equal(invitation, await store.TakeInvitationAsync(EnrolmentInvitation.HashOf(code), CancellationToken.None));
        Assert.Null(await store.TakeInvitationAsync(EnrolmentInvitation.HashOf(code), CancellationToken.None));
    }

    [Theory]
    [InlineData("file")]
    [InlineData("memory")]
    public async Task S81_an_invitation_is_pruned_as_expired_by_the_stores_clock_not_the_machines(string kind)
    {
        // A clock a day ahead of the machine's: by it, the first invitation expired long ago.
        var time = new ManualTime();
        time.Advance(TimeSpan.FromDays(1));

        using var file = new FilePasskeyStore(Path, time);
        IPasskeyStore store = kind == "file" ? file : new InMemoryPasskeyStore(time);

        var (expired, expiredCode) = EnrolmentInvitation.Create("approver-1", DateTimeOffset.UtcNow.AddMinutes(15));
        var (current, currentCode) = EnrolmentInvitation.Create("approver-2", time.GetUtcNow().AddMinutes(15));

        await store.AddInvitationAsync(expired, CancellationToken.None);
        await store.AddInvitationAsync(current, CancellationToken.None);

        Assert.Null(await store.FindInvitationAsync(EnrolmentInvitation.HashOf(expiredCode), CancellationToken.None));

        // Control: the one unexpired by that clock stays.
        Assert.NotNull(await store.FindInvitationAsync(EnrolmentInvitation.HashOf(currentCode), CancellationToken.None));
    }

    [UnixOnlyFact]
    public async Task S81_the_file_is_readable_by_its_owner_only()
    {
        using var store = new FilePasskeyStore(Path);
        await store.AddAsync(Passkey(), CancellationToken.None);

        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path));
        }
    }

    [Fact]
    public async Task S81_a_damaged_file_is_refused_without_repeating_its_content()
    {
        const string Marker = "not-json-marker-5d1e";
        await File.WriteAllTextAsync(Path, "{ \"credentials\": " + Marker);
        using var store = new FilePasskeyStore(Path);

        var thrown = await Assert.ThrowsAsync<InvalidDataException>(() => store.AllAsync(CancellationToken.None));

        Assert.DoesNotContain(Marker, thrown.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void S83_a_path_in_a_directory_that_does_not_exist_is_reported()
    {
        Assert.NotEmpty(FilePasskeyStore.Check(System.IO.Path.Combine(_directory, "missing", "passkeys.json")));
        Assert.NotEmpty(FilePasskeyStore.Check(null));
        Assert.Empty(FilePasskeyStore.Check(Path));
    }
}
