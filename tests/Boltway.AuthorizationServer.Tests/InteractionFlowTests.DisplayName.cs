using Boltway.AuthorizationServer.Abstractions.Clients;
using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.OAuth.Primitives.Ids;
using Boltway.Storage.InMemory;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.AuthorizationServer.Tests;

/// <summary>
/// The consent page says who is signing in when the account has a display name.
/// </summary>
/// <remarks>
/// A person approving access for an application is entitled to see which account they are approving
/// it for - and a handle alone tells somebody with two accounts nothing they did not already know.
/// The line is drawn only for a named account: an account nobody named gets the page exactly as it
/// was, so a deployment that never uses display names sees no change.
/// </remarks>
public sealed partial class InteractionFlowTests
{
    private static async Task<FlowFixture> PublicClientForAccountAsync(string? displayName)
    {
        var users = new InMemoryUserStore();

        await users.StoreAsync(
            new UserAccount(SubjectId.FromStorage("user-1"), "ada", "ada@example.com", EmailVerified: true, PasswordHash: null)
            {
                DisplayName = displayName,
            },
            CancellationToken.None);

        return await FlowFixture.StartAsync(seed =>
        {
            seed.Client = Build.Client(ClientId, ClientType.Public);
            seed.ScopeDescriptions["mcp:tools"] = "Use the tools this server provides";
            seed.ConfigureServices = services => services.AddSingleton<IUserStore>(users);
        });
    }

    private static async Task<string> ConsentPageAsync(FlowFixture fixture)
    {
        var start = await fixture.Client.GetAsync(AuthorizeUrl());

        return await fixture.Client.GetStringAsync(start.Headers.Location!.ToString());
    }

    /// <summary>The page names the account by its display name, with the handle beside it.</summary>
    /// <remarks>
    /// The handle stays because it is what the person signs in with and what every other screen
    /// calls the account; the name alone would make this page the one place the account is called
    /// something else.
    /// </remarks>
    [Fact]
    public async Task The_consent_page_names_the_account_by_its_display_name_with_the_handle_beside_it()
    {
        await using var fixture = await PublicClientForAccountAsync("Ada Lovelace");

        var page = await ConsentPageAsync(fixture);

        Assert.Contains("Ada Lovelace", page, StringComparison.Ordinal);
        Assert.Contains("(ada)", page, StringComparison.Ordinal);

        // And the page still says everything N-14 needs it to, in the same place.
        Assert.Contains("<strong>claude.ai</strong>", page, StringComparison.Ordinal);
        Assert.Contains("Use the tools this server provides", page, StringComparison.Ordinal);
    }

    /// <summary>An account nobody named gets the page it always had.</summary>
    [Fact]
    public async Task The_consent_page_of_an_unnamed_account_says_nothing_about_who_is_signing_in()
    {
        await using var fixture = await PublicClientForAccountAsync(displayName: null);

        var page = await ConsentPageAsync(fixture);

        Assert.DoesNotContain("(ada)", page, StringComparison.Ordinal);
        Assert.DoesNotContain("signed in as", page, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>A name is text a person typed, so markup in it is shown rather than interpreted.</summary>
    [Fact]
    public async Task A_display_name_with_markup_is_shown_as_text_on_the_consent_page()
    {
        await using var fixture = await PublicClientForAccountAsync("<script>alert(1)</script> \"Ada\"");

        var page = await ConsentPageAsync(fixture);

        Assert.DoesNotContain("<script>alert(1)</script>", page, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", page, StringComparison.Ordinal);
    }

    /// <summary>
    /// The name never moves the host: the relying party's real identity is still the first thing said.
    /// </summary>
    /// <remarks>
    /// A name the person chose themselves, or an administrator did, is not what the page is warning
    /// about - but the page's order is a security property (N-14), so a new line may not slip in
    /// above the request.
    /// </remarks>
    [Fact]
    public async Task The_account_line_comes_after_the_client_host()
    {
        await using var fixture = await PublicClientForAccountAsync("Ada Lovelace");

        var page = await ConsentPageAsync(fixture);

        Assert.True(
            page.IndexOf("<strong>claude.ai</strong>", StringComparison.Ordinal)
                < page.IndexOf("Ada Lovelace", StringComparison.Ordinal),
            "The account's name was drawn before the application's host.");
    }
}
