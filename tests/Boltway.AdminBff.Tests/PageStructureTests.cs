namespace Boltway.AdminBff.Tests;

/// <summary>
/// What the shipped admin pages say about their own structure, for a stylesheet to act on.
/// </summary>
/// <remarks>
/// The pages were a line of links, a bare table, and every button the same button - including the
/// one that anonymises an account, which a sheet could only find by matching the last segment of a
/// form's action. These hold the facts the renderer now states itself: which operation cannot be
/// undone, which button is the point of its form, where a page was reached from, and whether an
/// empty table is an empty answer. Read on the rendered pages at desktop and phone widths,
/// 2026-12-02.
/// </remarks>
public sealed class PageStructureTests
{
    private static readonly DefaultAdminRenderer Renderer = Render.With(adminRoles: ["founder"]);

    private static string Account(string json) =>
        Renderer.RenderAccount(new AccountViewModel(Render.Json(json), Render.Tokens, null, "ada"));

    /// <summary>The irreversible operation is marked by the renderer, and the others are not.</summary>
    /// <remarks>
    /// The control matters here more than the case: a renderer that marked all three would make
    /// "generate a new password" look as final as erasing somebody.
    /// </remarks>
    [Fact]
    public void Anonymising_is_marked_irreversible_and_the_other_operations_are_not()
    {
        var html = Render.AccountPage(Render.Account());

        Assert.Contains(
            "<form method=\"post\" class=\"danger\" action=\"/users/grace/anonymise\">", html, StringComparison.Ordinal);
        Assert.Contains("<form method=\"post\" action=\"/users/grace/password\">", html, StringComparison.Ordinal);
        Assert.Contains("<form method=\"post\" action=\"/users/grace/sessions\">", html, StringComparison.Ordinal);
    }

    /// <summary>Deleting a service account is marked, and replacing its secret is not.</summary>
    [Fact]
    public void Deleting_a_service_account_is_marked_irreversible_and_rotating_is_not()
    {
        var html = Renderer.RenderAccount(new AccountViewModel(Render.Account(), Render.Tokens, null, "ada")
        {
            ServiceAccount = Render.Json("""{"client_id":"svc-grace","scopes":["docs:read"],"enabled":true}"""),
        });

        Assert.Contains(
            "<form method=\"post\" class=\"danger\" action=\"/users/grace/service-account/delete\">",
            html,
            StringComparison.Ordinal);
        Assert.Contains(
            "<form method=\"post\" action=\"/users/grace/service-account/rotate\">", html, StringComparison.Ordinal);
    }

    /// <summary>
    /// An account's page says whether the account can sign in, beside its name.
    /// </summary>
    /// <remarks>
    /// The list said it and the page the list links to did not, so an operator arriving from an
    /// audit row had to read a checkbox to learn the account was disabled.
    /// </remarks>
    [Fact]
    public void An_account_page_says_whether_the_account_can_sign_in()
    {
        var active = Account("""{"handle":"grace","role":"employee"}""");
        var disabled = Account("""{"handle":"grace","role":"employee","disabled_at":"2026-08-13T00:00:00+00:00"}""");

        Assert.Contains("<h1>grace</h1><span class=\"state active\">", active, StringComparison.Ordinal);
        Assert.Contains("<h1>grace</h1><span class=\"state disabled\">", disabled, StringComparison.Ordinal);
    }

    /// <summary>The page marks an account that administers, and only that one.</summary>
    [Fact]
    public void An_account_page_marks_an_administrator_and_nobody_else()
    {
        Assert.Contains(
            "<span class=\"admin-badge\">", Account("""{"handle":"ada","role":["member","founder"]}"""),
            StringComparison.Ordinal);
        Assert.DoesNotContain(
            "admin-badge", Account("""{"handle":"grace","role":["member"]}"""), StringComparison.Ordinal);
    }

    /// <summary>A page reached from the accounts list leads back to it, above its heading.</summary>
    [Fact]
    public void An_account_page_and_the_create_form_lead_back_to_the_list()
    {
        string[] pages =
        [
            Render.AccountPage(Render.Account()),
            Renderer.RenderNewAccount(new NewAccountViewModel(Render.Tokens, null, "ada")),
        ];

        foreach (var html in pages)
        {
            var back = html.IndexOf("<p class=\"back\"><a href=\"/\">", StringComparison.Ordinal);

            Assert.True(back >= 0, "The page has no way back to the accounts list.");
            Assert.True(back < html.IndexOf("<h1>", StringComparison.Ordinal), "The way back is below the heading.");
        }
    }

    /// <summary>The list itself has nowhere to lead back to.</summary>
    [Fact]
    public void The_accounts_list_has_no_way_back()
    {
        Assert.DoesNotContain(
            "class=\"back\"",
            Renderer.RenderAccounts(new AccountsViewModel(Render.Json("""{"users":[]}"""), Render.Tokens, null, "ada")),
            StringComparison.Ordinal);
    }

    /// <summary>
    /// An empty list is said, a full one does not say it, and an answer that was not a list says
    /// nothing either way.
    /// </summary>
    /// <remarks>
    /// The third case is the one worth having. A table with no rows is what a failed read looks
    /// like too, so "there are none" is only said when the API answered with a list that had none
    /// in it - <c>yes</c>, <c>no</c> and <c>could not tell</c> are three answers.
    /// </remarks>
    [Theory]
    [InlineData("""{"users":[]}""", true)]
    [InlineData("""{"users":[{"handle":"ada"}]}""", false)]
    [InlineData("""{"unexpected":true}""", false)]
    [InlineData("\"not an object\"", false)]
    public void An_empty_accounts_page_is_said_only_when_the_answer_was_an_empty_list(string json, bool said)
    {
        var html = Renderer.RenderAccounts(new AccountsViewModel(Render.Json(json), Render.Tokens, null, "ada"));

        Assert.Equal(said, html.Contains("<p class=\"empty\">No accounts on this page.</p>", StringComparison.Ordinal));
    }

    /// <inheritdoc cref="An_empty_accounts_page_is_said_only_when_the_answer_was_an_empty_list"/>
    [Theory]
    [InlineData("[]", true)]
    [InlineData("""[{"at":"2026-08-13T08:00:00+00:00"}]""", false)]
    [InlineData("""{"entries":"somewhere else"}""", false)]
    public void An_empty_audit_log_is_said_only_when_the_answer_was_an_empty_list(string json, bool said)
    {
        var html = Renderer.RenderAudit(new AuditViewModel(Render.Json(json), Render.Tokens, "ada"));

        Assert.Equal(said, html.Contains("<p class=\"empty\">", StringComparison.Ordinal));
    }

    /// <summary>
    /// An audit outcome reaches the page as text and as an attribute, encoded in both.
    /// </summary>
    /// <remarks>
    /// The value is the API's word and this app has never validated it, so it is carried as an
    /// attribute a sheet may match rather than as a class name another process chose. The hostile
    /// row is the reason it is an assertion: an attribute is the one place on this page where a
    /// quote in a value would end the markup around it.
    /// </remarks>
    [Fact]
    public void An_audit_outcome_is_an_attribute_and_cannot_break_out_of_it()
    {
        var html = Renderer.RenderAudit(new AuditViewModel(
            Render.Json(
                """
                [{"at":"2026-08-13T08:00:00+00:00","action":"user.patch","outcome":"refused"},
                 {"at":"2026-08-13T08:00:01+00:00","action":"x","outcome":"\"><script>alert(1)</script>"}]
                """),
            Render.Tokens, "ada"));

        Assert.Contains("<span class=\"outcome\" data-outcome=\"refused\">refused</span>", html, StringComparison.Ordinal);
        Assert.Contains("<code>user.patch</code>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script>alert", html, StringComparison.Ordinal);
        Assert.DoesNotContain("data-outcome=\"\">", html, StringComparison.Ordinal);
    }

    /// <summary>
    /// Each role an account holds is its own marked word, and the cell still reads as the list.
    /// </summary>
    /// <remarks>
    /// The second assertion is the one that keeps this honest: the patch form shows and posts the
    /// roles as a space-separated string, so the list has to read as the same value with the
    /// markup taken away.
    /// </remarks>
    [Fact]
    public void Roles_in_the_list_are_marked_one_by_one_and_read_as_the_same_value()
    {
        var html = Renderer.RenderAccounts(new AccountsViewModel(
            Render.Json("""{"users":[{"handle":"ada","role":["member","founder"]}]}"""), Render.Tokens, null, "ada"));

        Assert.Contains(
            "<span class=\"role-chip\">member</span> <span class=\"role-chip\">founder</span>", html, StringComparison.Ordinal);
    }

    /// <summary>The page's one action is marked as one, and the create button is primary.</summary>
    [Fact]
    public void Creating_an_account_is_the_lists_action_and_the_forms_primary_button()
    {
        Assert.Contains(
            "<a class=\"action\" href=\"/users/new\">",
            Renderer.RenderAccounts(new AccountsViewModel(Render.Json("""{"users":[]}"""), Render.Tokens, null, "ada")),
            StringComparison.Ordinal);

        Assert.Contains(
            "<button type=\"submit\" class=\"primary\">Create</button>",
            Renderer.RenderNewAccount(new NewAccountViewModel(Render.Tokens, null, "ada")),
            StringComparison.Ordinal);
    }
}
