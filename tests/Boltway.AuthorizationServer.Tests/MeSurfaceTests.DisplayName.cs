using System.Net;
using Boltway.AuthorizationServer.Abstractions.Administration;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.OAuth.Primitives.Ids;
using Boltway.Identity.Passwords;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// <c>/me</c> - a person names their own account.
/// </summary>
/// <remarks>
/// The self-service half of the display name. The same rules as an administrator's change - the same
/// refusals, the same audit line - because both go through the one place that applies them, and the
/// same form conventions as every other <c>/me</c> post: cookie session, antiforgery token, a redirect
/// back to the page so a refresh does not re-send. The form carries no subject: whose account it is
/// comes from the session and nowhere else.
/// </remarks>
public sealed partial class MeSurfaceTests
{
    private const string NamePath = "/me/name";

    private static async Task<UserAccount> AccountAsync(World world) =>
        (await world.Users.FindBySubjectAsync(SubjectId.FromStorage(Mine), CancellationToken.None))!;

    private static async Task<HttpResponseMessage> NameAsync(World world, string value, params (string, string)[] extra) =>
        await SubmitAsync(
            world.Fixture, NamePath, [("display_name", value), .. extra], tokenFrom: "/me");

    // ─────────────────────────────────────────────────────────────── the page

    [Fact]
    public async Task The_front_page_shows_the_display_name_and_offers_to_change_it()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        await world.Users.SetDisplayNameAsync(SubjectId.FromStorage(Mine), "Ada Lovelace", CancellationToken.None);

        var html = await fixture.Client.GetStringAsync(new Uri("/me", UriKind.Relative));

        Assert.Contains("Ada Lovelace", html, StringComparison.Ordinal);
        Assert.Contains($"action=\"{NamePath}\"", html, StringComparison.Ordinal);
        Assert.Contains("name=\"display_name\"", html, StringComparison.Ordinal);
        Assert.Contains("value=\"Ada Lovelace\"", html, StringComparison.Ordinal);

        // The handle is still there beside it: it is what signs in, and what every other screen says.
        Assert.Contains("ada", html, StringComparison.Ordinal);
    }

    /// <summary>An account with no name is offered the form, empty, rather than nothing.</summary>
    [Fact]
    public async Task An_unnamed_account_is_offered_an_empty_name_field()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        var html = await fixture.Client.GetStringAsync(new Uri("/me", UriKind.Relative));

        Assert.Contains($"action=\"{NamePath}\"", html, StringComparison.Ordinal);
        Assert.Contains("name=\"display_name\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain("value=\"Ada", html, StringComparison.Ordinal);
    }

    /// <summary>Markup in a name is shown as text, on the page that draws it back into a field.</summary>
    [Fact]
    public async Task A_name_with_markup_is_drawn_as_text()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        await world.Users.SetDisplayNameAsync(
            SubjectId.FromStorage(Mine), "\"><script>alert(1)</script>", CancellationToken.None);

        var html = await fixture.Client.GetStringAsync(new Uri("/me", UriKind.Relative));

        Assert.DoesNotContain("<script>alert(1)</script>", html, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html, StringComparison.Ordinal);
    }

    // ─────────────────────────────────────────────────────────────── the change

    [Fact]
    public async Task A_person_names_their_own_account()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        var response = await NameAsync(world, "Ada Lovelace");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/me", response.Headers.Location?.OriginalString.Split('?')[0]);

        Assert.Equal("Ada Lovelace", (await AccountAsync(world)).DisplayName);

        var html = await fixture.Client.GetStringAsync(new Uri("/me", UriKind.Relative));

        Assert.Contains("Ada Lovelace", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sending_it_empty_takes_the_name_away()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        await world.Users.SetDisplayNameAsync(SubjectId.FromStorage(Mine), "Ada Lovelace", CancellationToken.None);

        var response = await NameAsync(world, string.Empty);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Null((await AccountAsync(world)).DisplayName);
    }

    /// <summary>Naming the account changes nothing else about it, and signs nobody out.</summary>
    [Fact]
    public async Task Naming_the_account_changes_nothing_else()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        var before = await AccountAsync(world);

        await NameAsync(world, "Ada Lovelace");

        var after = await AccountAsync(world);

        Assert.Equal(before.PasswordHash, after.PasswordHash);
        Assert.Equal(before.Email, after.Email);
        Assert.Equal(before.Roles, after.Roles);
        Assert.Equal(before.Username, after.Username);
        Assert.Equal(before.SessionsValidFrom, after.SessionsValidFrom);
        Assert.Equal(0, world.SignIn.SignOuts);
    }

    /// <summary>
    /// A name the server will not take is refused with a sentence on the page, and nothing is stored.
    /// </summary>
    [Theory]
    [InlineData("   ")]
    [InlineData("Ada\nLovelace")]
    [InlineData("TooLong")]
    public async Task A_name_the_server_will_not_take_is_refused_and_changes_nothing(string name)
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        await world.Users.SetDisplayNameAsync(SubjectId.FromStorage(Mine), "Ada Lovelace", CancellationToken.None);

        var response = await NameAsync(world, name == "TooLong" ? new string('x', 129) : name);

        Assert.NotEqual(HttpStatusCode.Redirect, response.StatusCode);

        // The rule is said in the page's own words, with the limit in them: a person who typed too
        // much needs to know how much is allowed.
        Assert.Contains("128", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        Assert.Equal("Ada Lovelace", (await AccountAsync(world)).DisplayName);
    }

    /// <summary>The form names no subject, and one sent anyway is not read.</summary>
    [Fact]
    public async Task A_subject_in_the_form_does_not_name_another_account()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        await world.Users.StoreAsync(
            new UserAccount(
                SubjectId.FromStorage(Theirs), "grace", "grace@example.com", EmailVerified: true,
                new Argon2idPasswordHasher().Hash("another password")),
            CancellationToken.None);

        await NameAsync(world, "Ada Lovelace", ("subject", Theirs), ("handle", "grace"), ("username", "grace"));

        Assert.Equal("Ada Lovelace", (await AccountAsync(world)).DisplayName);

        var theirs = await world.Users.FindBySubjectAsync(SubjectId.FromStorage(Theirs), CancellationToken.None);

        Assert.Null(theirs!.DisplayName);
    }

    /// <summary>A post without the antiforgery token changes nothing.</summary>
    [Fact]
    public async Task A_name_post_without_the_antiforgery_token_is_refused()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        var response = await fixture.Client.PostAsync(
            new Uri(NamePath, UriKind.Relative),
            new FormUrlEncodedContent([new KeyValuePair<string, string>("display_name", "Ada Lovelace")]));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null((await AccountAsync(world)).DisplayName);
    }

    [Fact]
    public async Task The_name_page_is_absent_unless_a_deployment_asked_for_the_pages()
    {
        var world = await StartAsync(pages: false);
        await using var fixture = world.Fixture;

        var response = await fixture.Client.PostAsync(
            new Uri(NamePath, UriKind.Relative),
            new FormUrlEncodedContent([new KeyValuePair<string, string>("display_name", "Ada Lovelace")]));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Null((await AccountAsync(world)).DisplayName);
    }

    // ─────────────────────────────────────────────────────────────── the trail

    /// <summary>A person's own change is audited like an administrator's, attributed to the person.</summary>
    [Fact]
    public async Task Naming_and_clearing_are_in_the_audit_trail_as_the_persons_own_act()
    {
        var world = await StartAsync();
        await using var fixture = world.Fixture;

        await NameAsync(world, "Ada Lovelace");
        await NameAsync(world, string.Empty);

        var audit = fixture.Services.GetRequiredService<IAdminAuditStore>();
        var entries = (await audit.ReadAsync(new AuditQuery(), CancellationToken.None))
            .Where(e => e.Action == "user.name")
            .ToList();

        Assert.Equal(2, entries.Count);

        Assert.All(entries, e =>
        {
            Assert.Equal(AdminAuditOutcome.Succeeded, e.Outcome);
            Assert.Equal("client", e.ActorKind);
            Assert.Equal(Mine, e.ActorSubject?.Value);
            Assert.Equal("ada", e.TargetHandle);
        });
    }
}
