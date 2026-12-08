using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Boltway.AuthorizationServer.Administration;
using Boltway.AuthorizationServer.Configuration;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// The display name through <c>PATCH /admin/users/{handle}</c>: set, clear, refuse, audit.
/// </summary>
/// <remarks>
/// The same surface and fixture as the rest of <see cref="AdminSurfaceTests"/>, in a file of its own
/// so the field's rules read together. The name is free text a person is shown by - never an
/// identity - so what is pinned here is that an administrator can give and take one, that a name
/// which would break a screen or a log line is refused before any write, and that every change
/// leaves a line in the audit trail naming who made it.
/// </remarks>
public sealed partial class AdminSurfaceTests
{
    private static async Task<JsonElement> UserAsync(FlowFixture fixture, string handle = Handle) =>
        await fixture.Client.GetFromJsonAsync<JsonElement>(new Uri("/admin/users/" + handle, UriKind.Relative));

    /// <summary>The name an account view carries, or null when it carries none.</summary>
    /// <remarks>
    /// Absent and an explicit <c>null</c> are the same answer to a reader, and which of them the
    /// view writes is not what these tests are about.
    /// </remarks>
    private static string? NameOf(JsonElement user) =>
        user.TryGetProperty("display_name", out var name) && name.ValueKind is JsonValueKind.String
            ? name.GetString()
            : null;

    private static async Task<HttpResponseMessage> PatchAsync(FlowFixture fixture, object body, string handle = Handle) =>
        await fixture.Client.PatchAsJsonAsync(new Uri("/admin/users/" + handle, UriKind.Relative), body);

    [Fact]
    public async Task An_administrator_gives_an_account_a_display_name_and_it_reads_back()
    {
        await using var fixture = await StartAsync();

        SignedInAs("Bearer", AdminScopes.Read + " " + AdminScopes.Write);

        await fixture.Client.PostAsJsonAsync(new Uri("/admin/users", UriKind.Relative), new { handle = Handle });

        Assert.Null(NameOf(await UserAsync(fixture)));

        var patched = await PatchAsync(fixture, new { display_name = "Ada Lovelace" });

        Assert.Equal(HttpStatusCode.OK, patched.StatusCode);
        Assert.Equal("Ada Lovelace", NameOf(await patched.Content.ReadFromJsonAsync<JsonElement>()));
        Assert.Equal("Ada Lovelace", NameOf(await UserAsync(fixture)));

        // The handle is untouched: the name is for reading, and sign-in and every grant key on the
        // handle and the subject.
        Assert.Equal(Handle, (await UserAsync(fixture)).GetProperty("handle").GetString());
    }

    [Fact]
    public async Task A_listed_account_carries_its_display_name()
    {
        await using var fixture = await StartAsync();

        SignedInAs("Bearer", AdminScopes.Read + " " + AdminScopes.Write);

        await fixture.Client.PostAsJsonAsync(new Uri("/admin/users", UriKind.Relative), new { handle = Handle });
        await PatchAsync(fixture, new { display_name = "Ada Lovelace" });

        var list = await fixture.Client.GetFromJsonAsync<JsonElement>(new Uri("/admin/users", UriKind.Relative));

        var listed = list.GetProperty("users").EnumerateArray().Single(u => u.GetProperty("handle").GetString() == Handle);

        Assert.Equal("Ada Lovelace", NameOf(listed));
    }

    /// <summary>An empty string takes the name away, and the account reads as unnamed afterwards.</summary>
    /// <remarks>
    /// Not "named blank": the clear is spelled <c>""</c> on the wire because a JSON <c>null</c> is
    /// how every field of a PATCH says "not mentioned", and what it must leave behind is no name at
    /// all, so a page showing "the name if there is one" has nothing to show.
    /// </remarks>
    [Fact]
    public async Task An_empty_display_name_clears_it()
    {
        await using var fixture = await StartAsync();

        SignedInAs("Bearer", AdminScopes.Read + " " + AdminScopes.Write);

        await fixture.Client.PostAsJsonAsync(new Uri("/admin/users", UriKind.Relative), new { handle = Handle });
        await PatchAsync(fixture, new { display_name = "Ada Lovelace" });

        var cleared = await PatchAsync(fixture, new { display_name = "" });

        Assert.Equal(HttpStatusCode.OK, cleared.StatusCode);
        Assert.Null(NameOf(await cleared.Content.ReadFromJsonAsync<JsonElement>()));
        Assert.Null(NameOf(await UserAsync(fixture)));
    }

    /// <summary>A field the patch does not mention is left alone, the name included.</summary>
    [Fact]
    public async Task A_patch_that_does_not_mention_the_name_leaves_it()
    {
        await using var fixture = await StartAsync();

        SignedInAs("Bearer", AdminScopes.Read + " " + AdminScopes.Write);

        await fixture.Client.PostAsJsonAsync(new Uri("/admin/users", UriKind.Relative), new { handle = Handle });
        await PatchAsync(fixture, new { display_name = "Ada Lovelace" });

        var patched = await PatchAsync(fixture, new { email = "ada@example.com" });

        Assert.Equal(HttpStatusCode.OK, patched.StatusCode);
        Assert.Equal("Ada Lovelace", NameOf(await UserAsync(fixture)));
    }

    /// <summary>Surrounding whitespace is not part of a name.</summary>
    [Fact]
    public async Task A_display_name_is_stored_without_surrounding_whitespace()
    {
        await using var fixture = await StartAsync();

        SignedInAs("Bearer", AdminScopes.Read + " " + AdminScopes.Write);

        await fixture.Client.PostAsJsonAsync(new Uri("/admin/users", UriKind.Relative), new { handle = Handle });
        await PatchAsync(fixture, new { display_name = "  Ada Lovelace \t" });

        Assert.Equal("Ada Lovelace", NameOf(await UserAsync(fixture)));
    }

    /// <summary>
    /// A name that is blank, too long or carries a control character is refused before any write.
    /// </summary>
    /// <remarks>
    /// The patch also carries a change that would otherwise land, so "refused" is shown to mean
    /// nothing was written. The length is the group name's, and the control characters are refused
    /// because the name is copied into a token and a log line, where a line break is somebody
    /// forging the next one.
    /// </remarks>
    [Theory]
    [InlineData("   ")]
    [InlineData("\t")]
    [InlineData("Ada\nLovelace")]
    [InlineData("Ada\u0000Lovelace")]
    [InlineData("TooLong")]
    public async Task A_display_name_the_server_will_not_take_is_refused_and_nothing_is_written(string name)
    {
        await using var fixture = await StartAsync();

        SignedInAs("Bearer", AdminScopes.Read + " " + AdminScopes.Write);

        await fixture.Client.PostAsJsonAsync(new Uri("/admin/users", UriKind.Relative), new { handle = Handle });

        var value = name == "TooLong" ? new string('x', 129) : name;

        var patched = await PatchAsync(fixture, new { display_name = value, enabled = false });

        Assert.Equal(HttpStatusCode.BadRequest, patched.StatusCode);

        var read = await UserAsync(fixture);

        Assert.Null(NameOf(read));
        Assert.Equal(JsonValueKind.Null, read.GetProperty("disabled_at").ValueKind);
    }

    /// <summary>The longest allowed name is taken, so the limit is a limit and not a margin.</summary>
    [Fact]
    public async Task A_display_name_of_the_longest_length_is_taken()
    {
        await using var fixture = await StartAsync();

        SignedInAs("Bearer", AdminScopes.Read + " " + AdminScopes.Write);

        await fixture.Client.PostAsJsonAsync(new Uri("/admin/users", UriKind.Relative), new { handle = Handle });

        var name = new string('x', 128);

        Assert.Equal(HttpStatusCode.OK, (await PatchAsync(fixture, new { display_name = name })).StatusCode);
        Assert.Equal(name, NameOf(await UserAsync(fixture)));
    }

    [Fact]
    public async Task Naming_an_account_needs_the_write_scope()
    {
        await using var fixture = await StartAsync();

        SignedInAs("Bearer", AdminScopes.Write);

        await fixture.Client.PostAsJsonAsync(new Uri("/admin/users", UriKind.Relative), new { handle = Handle });

        SignedInAs("Bearer", AdminScopes.Read);

        Assert.Equal(HttpStatusCode.Forbidden, (await PatchAsync(fixture, new { display_name = "Ada" })).StatusCode);

        Assert.Null(NameOf(await UserAsync(fixture)));
    }

    [Fact]
    public async Task An_account_that_does_not_exist_cannot_be_named()
    {
        await using var fixture = await StartAsync();

        SignedInAs("Bearer", AdminScopes.Read + " " + AdminScopes.Write);

        Assert.Equal(
            HttpStatusCode.NotFound, (await PatchAsync(fixture, new { display_name = "Ada" }, "nobody")).StatusCode);
    }

    /// <summary>The refusal for a patch that names nothing lists the new field, so a caller can find it.</summary>
    [Fact]
    public async Task The_refusal_for_an_empty_patch_names_the_display_name()
    {
        await using var fixture = await StartAsync();

        SignedInAs("Bearer", AdminScopes.Write);

        await fixture.Client.PostAsJsonAsync(new Uri("/admin/users", UriKind.Relative), new { handle = Handle });

        var response = await PatchAsync(fixture, new { nickname = "ada" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("display_name", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    /// <summary>Setting and clearing a name are each a line in the audit trail, attributed to the caller.</summary>
    /// <remarks>
    /// The name is a person's own words and an administrator may be the one who changed it, so who
    /// and when is the first question asked when somebody finds theirs wrong.
    /// </remarks>
    [Fact]
    public async Task Setting_and_clearing_a_display_name_are_audited()
    {
        await using var fixture = await StartAsync();

        SignedInAs("Bearer", AdminScopes.Read + " " + AdminScopes.Write);

        await fixture.Client.PostAsJsonAsync(new Uri("/admin/users", UriKind.Relative), new { handle = Handle });
        await PatchAsync(fixture, new { display_name = "Ada Lovelace" });
        await PatchAsync(fixture, new { display_name = "" });

        var entries = (await fixture.Client.GetFromJsonAsync<JsonElement>(new Uri("/admin/audit", UriKind.Relative)))
            .EnumerateArray()
            .Where(e => e.GetProperty("action").GetString() == "user.name")
            .ToList();

        Assert.Equal(2, entries.Count);

        // Newest first.
        Assert.All(entries, e =>
        {
            Assert.Equal("succeeded", e.GetProperty("outcome").GetString());
            Assert.Equal("client", e.GetProperty("actor_kind").GetString());
            Assert.Equal(Handle, e.GetProperty("target_handle").GetString());
        });

        Assert.Contains("Ada Lovelace", entries[1].GetProperty("detail").GetString(), StringComparison.Ordinal);
        Assert.DoesNotContain("Ada Lovelace", entries[0].GetProperty("detail").GetString() ?? string.Empty, StringComparison.Ordinal);
    }

    /// <summary>A refused name is audited as refused, like any other refused change.</summary>
    [Fact]
    public async Task A_refused_display_name_is_not_a_succeeded_audit_line()
    {
        await using var fixture = await StartAsync();

        SignedInAs("Bearer", AdminScopes.Read + " " + AdminScopes.Write);

        await fixture.Client.PostAsJsonAsync(new Uri("/admin/users", UriKind.Relative), new { handle = Handle });
        await PatchAsync(fixture, new { display_name = "   " });

        var entries = (await fixture.Client.GetFromJsonAsync<JsonElement>(new Uri("/admin/audit", UriKind.Relative)))
            .EnumerateArray();

        Assert.DoesNotContain(
            entries,
            e => e.GetProperty("action").GetString() == "user.name"
                && e.GetProperty("outcome").GetString() == "succeeded");
    }
}
