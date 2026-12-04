using System.Text;
using Boltway.Broker.Secrets;

namespace Boltway.Broker.Tests;

/// <summary>
/// <see cref="FileSecretSource"/>: an id cannot leave the directory, a file anyone else can read is
/// refused, a failure names the id and the directory and never the content, and the value is the
/// file's content less one trailing newline. S-76, S-77, S-83; decision record section 4.4.
/// </summary>
public sealed class FileSecretSourceTests
{
    private const string Inside = "inside-marker-3f9a0c27d1e5";
    private const string Outside = "outside-marker-a81d4e6b07c2";

    // ---- An id cannot leave the directory -----------------------------------------------------

    /// <summary>
    /// Each id, and the file it would reach if it were joined to the directory as written. Every one
    /// of those files is planted with a marker, so a refusal is what stops the read, not a missing
    /// file: the control half of each case is that the file is there.
    /// </summary>
    public static TheoryData<string, string> RefusedIds => new()
    {
        { "../outside", "outside" },
        { "..", "." },
        { "sub/inner", "secrets/sub/inner" },
        { "sub\\inner", "secrets/sub\\inner" },
        { ".hidden", "secrets/.hidden" },
        { "a..b", "secrets/a..b" },
        { "*", "secrets/*" },
        { "key*", "secrets/key*" },
        { "C:outside", "secrets/C:outside" },
    };

    [Theory]
    [MemberData(nameof(RefusedIds))]
    public async Task S76_an_id_that_could_name_another_file_is_refused_before_anything_is_read(string id, string plantedUnderRoot)
    {
        using var secrets = new TempSecretDirectory();

        if (OperatingSystem.IsWindows() && plantedUnderRoot.IndexOfAny(['\\', ':', '*']) >= 0)
        {
            // Those names cannot be files on Windows; the refusal is still asserted below.
        }
        else if (plantedUnderRoot != ".")
        {
            secrets.WriteUnderRoot(plantedUnderRoot, Outside);
        }

        var thrown = await Assert.ThrowsAsync<SecretSourceException>(() => secrets.Source().GetAsync(id, default));

        Assert.Equal(id, thrown.SecretId);
        Assert.Contains("refused", thrown.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Outside, thrown.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task S76_an_empty_id_is_refused()
    {
        using var secrets = new TempSecretDirectory();

        var thrown = await Assert.ThrowsAsync<SecretSourceException>(() => secrets.Source().GetAsync(string.Empty, default));

        Assert.Contains("empty", thrown.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task S76_an_absolute_path_as_an_id_is_refused()
    {
        // Path.Combine returns its second argument when that is rooted, so an absolute id joined
        // naively reads whatever it names. The file is there; the refusal is what stops it.
        using var secrets = new TempSecretDirectory();
        var outside = secrets.WriteUnderRoot("outside", Outside);

        var thrown = await Assert.ThrowsAsync<SecretSourceException>(() => secrets.Source().GetAsync(outside, default));

        Assert.DoesNotContain(Outside, thrown.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("github-app-key")]
    [InlineData("key.pem")]
    [InlineData("a.b.c")]
    [InlineData("KEY_2026-12")]
    public async Task S76_control_an_ordinary_file_name_is_read(string id)
    {
        using var secrets = new TempSecretDirectory();
        secrets.Write(id, Inside);

        var value = await secrets.Source().GetAsync(id, default);

        Assert.Equal(Inside, value.Reveal());
    }

    // ---- A file anyone else can read is refused ------------------------------------------------

    [UnixOnlyFact]
    public async Task S76_a_group_readable_file_is_refused()
    {
        await AssertRefusedForMode(TempSecretDirectory.OwnerOnly | UnixFileMode.GroupRead, "0640");
    }

    [UnixOnlyFact]
    public async Task S76_a_world_readable_file_is_refused()
    {
        await AssertRefusedForMode(TempSecretDirectory.OwnerOnly | UnixFileMode.OtherRead, "0604");
    }

    [UnixOnlyFact]
    public async Task S76_a_file_written_the_way_a_default_umask_writes_it_is_refused()
    {
        await AssertRefusedForMode(
            TempSecretDirectory.OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.OtherRead, "0644");
    }

    [UnixOnlyFact]
    public async Task S76_a_file_another_user_can_write_is_refused()
    {
        // Not readable by anyone else, and still refused: a key somebody else can replace is a key
        // somebody else chooses.
        await AssertRefusedForMode(TempSecretDirectory.OwnerOnly | UnixFileMode.GroupWrite, "0620");
    }

    [UnixOnlyFact]
    public async Task S76_control_an_owner_only_file_is_read()
    {
        using var secrets = new TempSecretDirectory();
        secrets.Write("rw", Inside, TempSecretDirectory.OwnerOnly);
        secrets.Write("r", Inside, UnixFileMode.UserRead);

        Assert.Equal(Inside, (await secrets.Source().GetAsync("rw", default)).Reveal());
        Assert.Equal(Inside, (await secrets.Source().GetAsync("r", default)).Reveal());
    }

    [UnixOnlyFact]
    public async Task S76_a_link_is_followed_and_the_mode_checked_is_its_targets()
    {
        // Kubernetes mounts each secret as a link into a hidden, timestamped directory, so a source
        // that refused links would refuse every such mount. A link's own mode is always 0777 on
        // Linux, so checking the link rather than its target would refuse those too, and would pass a
        // link to a world-readable file.
        using var secrets = new TempSecretDirectory();
        var tight = secrets.WriteUnderRoot("data/tight", Inside);
        var loose = secrets.WriteUnderRoot("data/loose", Outside, TempSecretDirectory.OwnerOnly | UnixFileMode.OtherRead);

        File.CreateSymbolicLink(Path.Combine(secrets.Directory, "tight"), tight);
        File.CreateSymbolicLink(Path.Combine(secrets.Directory, "loose"), loose);

        Assert.Equal(Inside, (await secrets.Source().GetAsync("tight", default)).Reveal());

        var thrown = await Assert.ThrowsAsync<SecretSourceException>(() => secrets.Source().GetAsync("loose", default));
        Assert.Contains("0604", thrown.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Outside, thrown.ToString(), StringComparison.Ordinal);
    }

    private static async Task AssertRefusedForMode(UnixFileMode mode, string octal)
    {
        using var secrets = new TempSecretDirectory();
        secrets.Write("github-app-key", Inside, mode);

        var thrown = await Assert.ThrowsAsync<SecretSourceException>(() => secrets.Source().GetAsync("github-app-key", default));

        Assert.Contains(octal, thrown.Message, StringComparison.Ordinal);
        Assert.Contains("github-app-key", thrown.Message, StringComparison.Ordinal);
        Assert.Contains(secrets.Directory, thrown.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Inside, thrown.ToString(), StringComparison.Ordinal);
    }

    // ---- A failure names the id and the directory ---------------------------------------------

    [Fact]
    public async Task S76_a_missing_file_names_the_id_and_the_directory()
    {
        using var secrets = new TempSecretDirectory();

        var thrown = await Assert.ThrowsAsync<SecretSourceException>(() => secrets.Source().GetAsync("absent-key", default));

        Assert.Equal("absent-key", thrown.SecretId);
        Assert.Contains("'absent-key'", thrown.Message, StringComparison.Ordinal);
        Assert.Contains(secrets.Directory, thrown.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task S76_a_directory_where_a_file_belongs_is_refused()
    {
        using var secrets = new TempSecretDirectory();
        Directory.CreateDirectory(Path.Combine(secrets.Directory, "not-a-file"));

        var thrown = await Assert.ThrowsAsync<SecretSourceException>(() => secrets.Source().GetAsync("not-a-file", default));

        Assert.Contains("'not-a-file'", thrown.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task S76_a_file_that_is_not_utf8_is_refused_without_repeating_its_bytes()
    {
        // The runtime's own decoding error quotes the bytes it could not translate, which for a
        // secret file are the secret's bytes. The refusal must not carry it, not even as an inner
        // exception.
        using var secrets = new TempSecretDirectory();
        byte[] content = [.. Encoding.ASCII.GetBytes(Inside), 0xC3, 0x28, 0xFF, 0xFE];
        secrets.WriteBytes("binary", content);

        var thrown = await Assert.ThrowsAsync<SecretSourceException>(() => secrets.Source().GetAsync("binary", default));

        Assert.Contains("UTF-8", thrown.Message, StringComparison.Ordinal);
        Assert.Null(thrown.InnerException);
        Assert.DoesNotContain(Inside, thrown.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("C3", thrown.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("FF", thrown.ToString(), StringComparison.Ordinal);
    }

    // ---- The value: one trailing newline trimmed, and nothing else ------------------------------

    [Theory]
    [InlineData("value\n", "value")]
    [InlineData("value\r\n", "value")]
    [InlineData("value\n\n", "value\n")]
    [InlineData("value \n", "value ")]
    [InlineData("\nvalue", "\nvalue")]
    [InlineData("line one\nline two\n", "line one\nline two")]
    [InlineData("value", "value")]
    public async Task One_trailing_newline_is_trimmed_and_nothing_else(string content, string expected)
    {
        using var secrets = new TempSecretDirectory();
        secrets.Write("k", content);

        Assert.Equal(expected, (await secrets.Source().GetAsync("k", default)).Reveal());
    }

    [Theory]
    [InlineData("")]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public async Task S76_a_file_with_nothing_but_a_newline_is_refused_as_empty(string content)
    {
        using var secrets = new TempSecretDirectory();
        secrets.Write("k", content);

        var thrown = await Assert.ThrowsAsync<SecretSourceException>(() => secrets.Source().GetAsync("k", default));

        Assert.Contains("empty", thrown.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_pem_file_comes_back_whole_with_its_last_newline_trimmed()
    {
        using var secrets = new TempSecretDirectory();
        const string Pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----";
        secrets.Write("key.pem", Pem + "\n");

        Assert.Equal(Pem, (await secrets.Source().GetAsync("key.pem", default)).Reveal());
    }

    // ---- Read on every call: no cache to outlive anything (S-76) --------------------------------

    [Fact]
    public async Task S76_every_read_sees_the_file_as_it_is_now()
    {
        using var secrets = new TempSecretDirectory();
        var source = secrets.Source();
        var path = secrets.Write("k", "first");

        Assert.Equal("first", (await source.GetAsync("k", default)).Reveal());

        // Rotated in place: the next read has the new value.
        secrets.Write("k", "second");
        Assert.Equal("second", (await source.GetAsync("k", default)).Reveal());

        // Removed: the next read refuses rather than answering the value it read a moment ago.
        File.Delete(path);
        await Assert.ThrowsAsync<SecretSourceException>(() => source.GetAsync("k", default));
    }

    // ---- The directory, checked at startup (S-83) -----------------------------------------------

    [Fact]
    public void S83_a_missing_directory_setting_is_a_problem()
    {
        Assert.Contains("missing", Assert.Single(FileSecretSource.Check(new FileSecretSourceOptions())), StringComparison.Ordinal);
        Assert.Single(FileSecretSource.Check(new FileSecretSourceOptions { Directory = string.Empty }));
    }

    [Fact]
    public void S83_a_directory_that_does_not_exist_is_a_problem_naming_it()
    {
        var absent = Path.Combine(Path.GetTempPath(), "absent-" + Guid.NewGuid().ToString("N"));

        var problem = Assert.Single(FileSecretSource.Check(new FileSecretSourceOptions { Directory = absent }));

        Assert.Contains(absent, problem, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => new FileSecretSource(new FileSecretSourceOptions { Directory = absent }));
    }

    [Fact]
    public void S83_a_file_where_the_directory_belongs_is_a_problem()
    {
        using var secrets = new TempSecretDirectory();
        var file = secrets.Write("k", "value");

        Assert.Single(FileSecretSource.Check(new FileSecretSourceOptions { Directory = file }));
    }

    [Fact]
    public void S83_control_an_existing_directory_has_no_problem()
    {
        using var secrets = new TempSecretDirectory();

        Assert.Empty(FileSecretSource.Check(new FileSecretSourceOptions { Directory = secrets.Directory }));
        _ = secrets.Source();
    }
}
