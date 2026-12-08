using Xunit;

namespace Boltway.AdminBff.Tests;

/// <summary>
/// The console shows an account's display name beside its handle, and lets an operator set it.
/// </summary>
/// <remarks>
/// The handle stays the way into an account - the link in the list, the first column, the thing in
/// the address bar - because it is what is unique. The name is a second cell beside it for the
/// person reading the list, drawn only as text, and absent for an account nobody named.
/// </remarks>
public sealed class DisplayNameTests
{
    private static readonly DefaultAdminRenderer Renderer = Render.With(adminRoles: ["founder"]);

    private static string List(string users) =>
        Renderer.RenderAccounts(new AccountsViewModel(Render.Json(users), Render.Tokens, null, "ada"));

    [Fact]
    public void The_account_list_shows_a_named_account_by_its_name_with_the_handle_beside_it()
    {
        var html = List("""{"users":[{"handle":"grace","display_name":"Grace Hopper","role":"founder"}]}""");

        Assert.Contains("<th>Name</th>", html, StringComparison.Ordinal);
        Assert.Contains("Grace Hopper", html, StringComparison.Ordinal);

        // The handle is still the link into the account.
        Assert.Contains("<a href=\"/users/grace\">grace</a>", html, StringComparison.Ordinal);
    }

    [Fact]
    public void An_unnamed_account_in_the_list_has_an_empty_name_cell_not_a_placeholder()
    {
        var html = List("""{"users":[{"handle":"grace","role":"founder"}]}""");

        Assert.DoesNotContain("Grace", html, StringComparison.Ordinal);
        Assert.DoesNotContain("null", html, StringComparison.Ordinal);
        Assert.Contains("<a href=\"/users/grace\">grace</a>", html, StringComparison.Ordinal);
    }

    /// <summary>A name is text somebody typed, so the list draws markup in it as text.</summary>
    [Fact]
    public void A_name_with_markup_is_drawn_as_text_in_the_list()
    {
        var html = List("""{"users":[{"handle":"grace","display_name":"<script>alert(1)</script>"}]}""");

        Assert.DoesNotContain("<script>alert(1)</script>", html, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html, StringComparison.Ordinal);
    }

    [Fact]
    public void The_account_page_shows_the_name_and_offers_a_field_to_change_it()
    {
        var html = Render.AccountPage(Render.Json(
            """
            {"handle":"grace","display_name":"Grace Hopper","email":"grace@example.com","email_verified":true,
             "role":"employee","subject":"01JBK7Q2VN8XW4M0ZC3RTA9HDE","realm":"northwind","has_password":true}
            """));

        Assert.Contains("Grace Hopper", html, StringComparison.Ordinal);
        Assert.Contains("name=\"display_name\"", html, StringComparison.Ordinal);
        Assert.Contains("value=\"Grace Hopper\"", html, StringComparison.Ordinal);
    }

    /// <summary>The field is there for an unnamed account too, empty, so a name can be given.</summary>
    [Fact]
    public void An_unnamed_account_is_offered_an_empty_field()
    {
        var html = Render.AccountPage(Render.Account());

        Assert.Contains("name=\"display_name\"", html, StringComparison.Ordinal);
        Assert.Contains("name=\"display_name\" value=\"\"", html, StringComparison.Ordinal);
    }

    [Fact]
    public void A_name_with_quotes_and_markup_cannot_break_out_of_the_field()
    {
        var html = Render.AccountPage(Render.Json(
            """
            {"handle":"grace","display_name":"\"><script>alert(1)</script>","role":"employee",
             "subject":"01JBK7Q2VN8XW4M0ZC3RTA9HDE","realm":"northwind","has_password":true}
            """));

        Assert.DoesNotContain("<script>alert(1)</script>", html, StringComparison.Ordinal);
    }
}
