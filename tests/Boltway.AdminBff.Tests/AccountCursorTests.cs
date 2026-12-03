using Xunit;

namespace Boltway.AdminBff.Tests;

/// <summary>
/// The account listing's cursor is read under the name the authorization server writes it.
/// </summary>
/// <remarks>
/// E-25 answers <c>{"users":[...],"next_after":"..."}</c>. This app read <c>next</c> in three places, so
/// the account list never offered a next page, the roles page counted holders among the first fifty
/// accounts only, and the service accounts page never left the first page. The fixtures said
/// <c>next</c> as well, so the tests agreed with the code and nothing in them talked to a server.
/// One function now knows the name, and these hold it to the server's.
/// </remarks>
public sealed class AccountCursorTests
{
    private static readonly DefaultAdminRenderer Renderer = Render.With(adminRoles: ["founder"]);

    [Fact]
    public void The_cursor_is_next_after()
    {
        Assert.Equal("01K", AdminMarkup.NextCursor(Render.Json("""{"users":[],"next_after":"01K"}""")));
    }

    [Fact]
    public void The_last_page_has_no_cursor()
    {
        Assert.Null(AdminMarkup.NextCursor(Render.Json("""{"users":[],"next_after":null}""")));
        Assert.Null(AdminMarkup.NextCursor(Render.Json("""{"users":[]}""")));
        Assert.Null(AdminMarkup.NextCursor(Render.Json("null")));
    }

    /// <summary>The spelling this app used to read is not a cursor: the server never writes it.</summary>
    [Fact]
    public void A_field_called_next_is_not_a_cursor()
    {
        Assert.Null(AdminMarkup.NextCursor(Render.Json("""{"users":[],"next":"01K"}""")));
    }

    [Fact]
    public void The_account_list_offers_the_next_page_when_the_server_names_one()
    {
        var html = Renderer.RenderAccounts(new AccountsViewModel(
            Render.Json("""{"users":[{"handle":"ada","role":"founder"}],"next_after":"01K"}"""),
            Render.Tokens, null, "ada"));

        Assert.Contains("<a href=\"/?after=01K\">", html, StringComparison.Ordinal);
    }

    /// <summary>The control: the last page offers nothing after it.</summary>
    [Fact]
    public void The_last_page_of_accounts_offers_no_next_page()
    {
        var html = Renderer.RenderAccounts(new AccountsViewModel(
            Render.Json("""{"users":[{"handle":"ada","role":"founder"}],"next_after":null}"""),
            Render.Tokens, null, "ada"));

        Assert.DoesNotContain("?after=", html, StringComparison.Ordinal);
    }
}
