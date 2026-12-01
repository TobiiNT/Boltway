using Microsoft.Extensions.Primitives;

namespace Boltway.AdminBff.Tests;

/// <summary>
/// How an operator does things in the console: assigns a role, finds a service account, and
/// takes back nothing by accident.
/// </summary>
/// <remarks>
/// <para>
/// Four things were hard to do, or easy to do wrong, and none of them was a matter of styling:
/// a role was assigned by typing its id into a box; a service account could only be found by
/// opening the account that held it and scrolling to a closed row at the foot of the page;
/// anonymising an account, deleting a role and deleting a service account were each a single
/// press; and a freshly issued client secret was handed to its own page through a redirect's
/// query string.
/// </para>
/// <para>
/// The last of those is in the routes rather than the renderer, and there is no test of it here:
/// this project has no harness that runs the app's own pipeline. What is held below is the half a
/// renderer owns.
/// </para>
/// </remarks>
public sealed class ConsoleFlowTests
{
    private static readonly DefaultAdminRenderer Renderer = Render.With(adminRoles: ["founder"]);

    private static readonly System.Text.Json.JsonElement Directory = Render.Json(
        """
        {"roles":[{"id":"founder","name":"Founder","permissions":["docs:write"]},
                  {"id":"member","name":"Member","permissions":[]},
                  {"id":"guest","name":"","permissions":[]}]}
        """);

    private static string Account(string roleJson, System.Text.Json.JsonElement roles) =>
        Renderer.RenderAccount(new AccountViewModel(
            Render.Json($$"""{"handle":"grace","role":{{roleJson}},"has_password":true}"""),
            Render.Tokens, null, "ada")
        {
            Roles = roles,
        });

    // ─────────────────────────────────────────────────────────────────────────
    // assigning a role
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// With the directory's roles in hand, the field is the roles to tick and not a box to type in.
    /// </summary>
    /// <remarks>
    /// The server refuses a role the directory does not define (<c>409 no_such_role</c>), so the
    /// box was a way to be refused by a typo. The held role is ticked and the others are not,
    /// which is the control: a picker that ticked everything would post every role on save.
    /// </remarks>
    [Fact]
    public void An_accounts_roles_are_ticked_from_the_directorys_own_list()
    {
        var html = Account("""["member"]""", Directory);

        Assert.Contains("<fieldset class=\"role-pick\">", html, StringComparison.Ordinal);
        Assert.Contains(
            "<input type=\"checkbox\" name=\"roles\" value=\"member\" checked>", html, StringComparison.Ordinal);
        Assert.Contains("<input type=\"checkbox\" name=\"roles\" value=\"founder\">", html, StringComparison.Ordinal);
        Assert.Contains("<input type=\"checkbox\" name=\"roles\" value=\"guest\">", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<input id=\"role\"", html, StringComparison.Ordinal);
    }

    /// <summary>A choice says what the role is called and whether it administers.</summary>
    [Fact]
    public void A_role_to_tick_carries_its_name_and_its_admin_marker()
    {
        var html = Account("[]", Directory);

        Assert.Contains(
            "value=\"founder\"> <code>founder</code> <span class=\"role-title\">Founder</span>"
            + " <span class=\"admin-badge\">",
            html,
            StringComparison.Ordinal);

        // A role with no name is its id alone, and one that does not administer has no marker.
        Assert.Contains("value=\"guest\"> <code>guest</code></label>", html, StringComparison.Ordinal);
        Assert.Contains(
            "value=\"member\"> <code>member</code> <span class=\"role-title\">Member</span></label>",
            html,
            StringComparison.Ordinal);
    }

    /// <summary>
    /// A role the account holds and the directory no longer lists is still drawn, ticked.
    /// </summary>
    /// <remarks>
    /// The form posts every field it shows. A held role left off the list would be stripped by
    /// saving an unrelated change, which is the defect the free-text box once had from the other
    /// direction.
    /// </remarks>
    [Fact]
    public void A_held_role_missing_from_the_directory_is_kept_ticked()
    {
        var html = Account("""["member","retired"]""", Directory);

        Assert.Contains(
            "<input type=\"checkbox\" name=\"roles\" value=\"retired\" checked>", html, StringComparison.Ordinal);
    }

    /// <summary>
    /// When the roles could not be listed, the field is the box it was.
    /// </summary>
    /// <remarks>
    /// "The server did not say" is not "there are none". A listing that failed, or an older server
    /// with no listing, must not become a page on which no role can be set.
    /// </remarks>
    [Fact]
    public void Without_a_listing_the_role_field_is_still_a_box()
    {
        var html = Account("""["member","founder"]""", default);

        Assert.Contains("<input id=\"role\" name=\"roles\" value=\"member founder\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain("role-pick", html, StringComparison.Ordinal);
    }

    /// <summary>A directory with no roles says so, and says where they are defined.</summary>
    [Fact]
    public void A_directory_with_no_roles_says_so_instead_of_drawing_an_empty_picker()
    {
        var html = Account("[]", Render.Json("""{"roles":[]}"""));

        Assert.Contains("This directory defines no roles yet.", html, StringComparison.Ordinal);
        Assert.Contains("<a href=\"/roles\">", html, StringComparison.Ordinal);
        Assert.DoesNotContain("type=\"checkbox\" name=\"roles\"", html, StringComparison.Ordinal);
    }

    /// <summary>Ticked boxes arrive as several values and are read as several roles.</summary>
    /// <remarks>
    /// Reading the field with <c>ToString()</c> joins repeated values with a comma, so two ticked
    /// roles became one role named <c>founder,member</c>.
    /// </remarks>
    [Fact]
    public void Several_ticked_roles_are_several_roles()
    {
        Assert.Equal(["founder", "member"], AdminForm.Roles(new StringValues(["founder", "member"])));
    }

    /// <summary>The fallback box still posts one string, and it still means several roles.</summary>
    [Fact]
    public void A_typed_list_of_roles_is_still_several_roles()
    {
        Assert.Equal(["founder", "member"], AdminForm.Roles(new StringValues("founder  member")));
    }

    /// <summary>Nothing ticked is an empty list, which is how an account is left with no role.</summary>
    [Fact]
    public void No_ticked_role_is_an_empty_list()
    {
        Assert.Empty(AdminForm.Roles(StringValues.Empty));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // creating an account
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// A new account's role is chosen from the directory, and "no role" is the choice already made.
    /// </summary>
    [Fact]
    public void A_new_accounts_role_is_one_of_the_directorys_or_none()
    {
        var html = Renderer.RenderNewAccount(new NewAccountViewModel(Render.Tokens, null, "ada")
        {
            Roles = Directory,
        });

        Assert.Contains(
            "<input type=\"radio\" name=\"role\" value=\"\" checked> No role</label>", html, StringComparison.Ordinal);
        Assert.Contains("<input type=\"radio\" name=\"role\" value=\"member\">", html, StringComparison.Ordinal);

        // One choice is made and it is the empty one: no listed role arrives pre-selected.
        Assert.Equal(1, html.Split(" checked>").Length - 1);
    }

    /// <summary>Without a listing the create form keeps its box.</summary>
    [Fact]
    public void Without_a_listing_the_create_form_keeps_its_box()
    {
        var html = Renderer.RenderNewAccount(new NewAccountViewModel(Render.Tokens, null, "ada"));

        Assert.Contains("<input id=\"role\" name=\"role\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain("type=\"radio\"", html, StringComparison.Ordinal);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // two presses for what cannot be taken back
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Anonymising takes two presses, and generating a password or ending sessions takes one.
    /// </summary>
    /// <remarks>
    /// The control is the point. A page that asked twice about everything would train an operator
    /// to press twice without reading, which is the same as asking nobody.
    /// </remarks>
    [Fact]
    public void Anonymising_is_behind_a_second_press_and_the_recoverable_operations_are_not()
    {
        var html = Render.AccountPage(Render.Account());

        Assert.Contains(
            "<details class=\"confirm\"><summary>Anonymise</summary>"
            + "<form method=\"post\" class=\"danger\" action=\"/users/grace/anonymise\">",
            html,
            StringComparison.Ordinal);

        Assert.Contains(
            "<form method=\"post\" action=\"/users/grace/password\"><input type=\"hidden\"", html,
            StringComparison.Ordinal);
        Assert.DoesNotContain(
            "<summary>Generate a new password</summary>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<summary>End every session</summary>", html, StringComparison.Ordinal);
    }

    /// <summary>The second button is a real submit inside the form, under the sentence that asks.</summary>
    [Fact]
    public void The_second_press_is_a_submit_button_under_the_prompt()
    {
        var html = Render.AccountPage(Render.Account());
        var confirm = html[html.IndexOf("<details class=\"confirm\">", StringComparison.Ordinal)..];

        confirm = confirm[..(confirm.IndexOf("</details>", StringComparison.Ordinal) + "</details>".Length)];

        Assert.Contains("name=\"__field\"", confirm, StringComparison.Ordinal);
        Assert.Contains("cannot be taken back from this page", confirm, StringComparison.Ordinal);
        Assert.EndsWith("<button type=\"submit\">Anonymise</button></form></details>", confirm, StringComparison.Ordinal);
    }

    /// <summary>Both ways a service account's credential ends take two presses.</summary>
    /// <remarks>
    /// Rotating is recoverable and still asks: the old value stops working the moment the new one
    /// is issued. It is not marked destructive, because nothing is removed.
    /// </remarks>
    [Fact]
    public void Rotating_and_deleting_a_service_account_each_take_two_presses()
    {
        var html = Renderer.RenderAccount(new AccountViewModel(Render.Account(), Render.Tokens, null, "ada")
        {
            ServiceAccount = Render.Json("""{"client_id":"svc-grace","scopes":["docs:read"],"enabled":true}"""),
        });

        Assert.Contains(
            "<div class=\"op\"><p>", html, StringComparison.Ordinal);
        Assert.Contains(
            "<summary>Issue a new secret</summary>"
            + "<form method=\"post\" action=\"/users/grace/service-account/rotate\">",
            html,
            StringComparison.Ordinal);
        Assert.Contains(
            "<summary>Delete service account</summary>"
            + "<form method=\"post\" class=\"danger\" action=\"/users/grace/service-account/delete\">",
            html,
            StringComparison.Ordinal);
    }

    /// <summary>Deleting a role takes two presses, and renaming one takes one.</summary>
    [Fact]
    public void Deleting_a_role_is_behind_a_second_press_and_applying_a_change_is_not()
    {
        var html = Renderer.RenderRoles(new RolesViewModel(Directory, Render.Tokens, null, "ada"));

        Assert.Contains(
            "<details class=\"confirm\"><summary>Delete role</summary>"
            + "<form method=\"post\" class=\"danger\" action=\"/roles/member/delete\">",
            html,
            StringComparison.Ordinal);
        Assert.DoesNotContain("<summary>Apply</summary>", html, StringComparison.Ordinal);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // finding a service account
    // ─────────────────────────────────────────────────────────────────────────

    private static ServiceAccountsViewModel Listing(string json, bool incomplete = false) =>
        new(Render.Json(json), Render.Tokens, "ada") { Incomplete = incomplete };

    /// <summary>
    /// A row is the owner, the client id, what it may request, the owner's roles and its state.
    /// </summary>
    [Fact]
    public void A_service_account_row_leads_to_its_section_on_the_owners_page()
    {
        var html = Renderer.RenderServiceAccounts(Listing(
            """
            [{"handle":"ada","role":["founder"],
              "service_account":{"client_id":"svc-ada","scopes":["docs:read","docs:write"],"enabled":true}},
             {"handle":"grace","role":["member"],
              "service_account":{"client_id":"svc-grace","scopes":["docs:read"],"enabled":false}}]
            """));

        Assert.Contains("<a href=\"/users/ada#service-account\">ada</a>", html, StringComparison.Ordinal);
        Assert.Contains("<code>svc-ada</code>", html, StringComparison.Ordinal);
        Assert.Contains(
            "<span class=\"role-chip\">docs:read</span> <span class=\"role-chip\">docs:write</span>", html,
            StringComparison.Ordinal);

        // The reach of the credential: the owner's roles, and the marker when one administers.
        Assert.Contains(
            "<span class=\"role-chip\">founder</span> <span class=\"admin-badge\">", html, StringComparison.Ordinal);

        // One of each state, in the order of the rows.
        var enabled = html.IndexOf("<span class=\"state active\">", StringComparison.Ordinal);
        var disabled = html.IndexOf("<span class=\"state disabled\">", StringComparison.Ordinal);

        Assert.True(enabled >= 0 && disabled > enabled, "ada is enabled and grace, after her, is not.");
    }

    /// <summary>
    /// The link's target exists: the section carries the id, and it arrives open.
    /// </summary>
    /// <remarks>
    /// It used to arrive closed on every account that already held a service account, so a link to
    /// it would have landed on a row that looked like nothing.
    /// </remarks>
    [Fact]
    public void The_section_the_list_links_to_is_there_and_open()
    {
        var html = Renderer.RenderAccount(new AccountViewModel(Render.Account(), Render.Tokens, null, "ada")
        {
            ServiceAccount = Render.Json("""{"client_id":"svc-grace","scopes":["docs:read"],"enabled":true}"""),
        });

        Assert.Contains("<details class=\"service\" id=\"service-account\" open>", html, StringComparison.Ordinal);
    }

    /// <summary>
    /// "None" is said only by a complete walk that found nothing.
    /// </summary>
    /// <remarks>
    /// Three answers. A complete walk with rows says nothing; a complete walk without says there
    /// are none; and a walk that stopped early says the list may be incomplete and never that
    /// there are none, with or without rows.
    /// </remarks>
    [Theory]
    [InlineData("[]", false, true, false)]
    [InlineData("[]", true, false, true)]
    [InlineData("""[{"handle":"ada","service_account":{"client_id":"svc-ada","enabled":true}}]""", false, false, false)]
    [InlineData("""[{"handle":"ada","service_account":{"client_id":"svc-ada","enabled":true}}]""", true, false, true)]
    [InlineData("""{"not":"a list"}""", false, false, false)]
    public void An_empty_list_is_none_only_when_the_walk_was_complete(
        string json, bool incomplete, bool saysNone, bool saysIncomplete)
    {
        var html = Renderer.RenderServiceAccounts(Listing(json, incomplete));

        Assert.Equal(saysNone, html.Contains("No account holds a service account.", StringComparison.Ordinal));
        Assert.Equal(saysIncomplete, html.Contains("This list may be incomplete", StringComparison.Ordinal));
    }

    /// <summary>An entry with no service account in it is not a row.</summary>
    [Fact]
    public void An_account_without_a_service_account_is_not_listed()
    {
        var html = Renderer.RenderServiceAccounts(Listing(
            """[{"handle":"ada","service_account":null},{"handle":"grace"}]"""));

        Assert.DoesNotContain("/users/ada", html, StringComparison.Ordinal);
        Assert.DoesNotContain("/users/grace", html, StringComparison.Ordinal);
        Assert.Contains("No account holds a service account.", html, StringComparison.Ordinal);
    }

    /// <summary>A service account whose state the API did not send reads as disabled.</summary>
    /// <remarks>
    /// Absent is not "enabled". Guessing that a credential works from a value this app did not
    /// understand is the direction not to be wrong in.
    /// </remarks>
    [Fact]
    public void A_service_account_with_no_stated_state_reads_as_disabled()
    {
        var html = Renderer.RenderServiceAccounts(Listing(
            """[{"handle":"ada","service_account":{"client_id":"svc-ada"}}]"""));

        Assert.Contains("<span class=\"state disabled\">", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<span class=\"state active\">", html, StringComparison.Ordinal);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // changing a service account's scopes
    // ─────────────────────────────────────────────────────────────────────────

    private static string WithServiceAccount(string scopesJson, IReadOnlyList<string>? supported) =>
        Renderer.RenderAccount(new AccountViewModel(Render.Account(), Render.Tokens, null, "ada")
        {
            ServiceAccount = Render.Json(
                $$"""{"client_id":"svc-grace","scopes":{{scopesJson}},"enabled":true}"""),
            ScopesSupported = supported,
        });

    /// <summary>
    /// An existing service account's scopes are a form, with the ones it holds ticked.
    /// </summary>
    /// <remarks>
    /// They used to be readable on the row and editable nowhere, so one more scope meant deleting
    /// the service account and creating it again. The unticked box is the control: a form that
    /// ticked everything the server publishes would widen the grant on the first save.
    /// </remarks>
    [Fact]
    public void An_existing_service_accounts_scopes_can_be_changed_in_place()
    {
        var html = WithServiceAccount("""["docs:read"]""", ["docs:read", "docs:write"]);

        Assert.Contains(
            "<form method=\"post\" action=\"/users/grace/service-account/scopes\">", html, StringComparison.Ordinal);
        Assert.Contains(
            "<input type=\"checkbox\" name=\"scopes\" value=\"docs:read\" checked>", html, StringComparison.Ordinal);
        Assert.Contains(
            "<input type=\"checkbox\" name=\"scopes\" value=\"docs:write\">", html, StringComparison.Ordinal);
        Assert.Contains("keeps the client id and the secret", html, StringComparison.Ordinal);
        Assert.Contains(
            "<button type=\"submit\" class=\"primary\">Change scopes</button>", html, StringComparison.Ordinal);
    }

    /// <summary>A held scope the server no longer publishes is kept ticked.</summary>
    [Fact]
    public void A_held_scope_the_server_no_longer_publishes_is_kept_ticked()
    {
        var html = WithServiceAccount("""["docs:read","legacy:export"]""", ["docs:read", "docs:write"]);

        Assert.Contains(
            "<input type=\"checkbox\" name=\"scopes\" value=\"legacy:export\" checked>", html,
            StringComparison.Ordinal);
    }

    /// <summary>Without a published list the form is a box holding what it has.</summary>
    [Fact]
    public void Without_a_published_list_the_scopes_are_a_box_holding_the_current_ones()
    {
        var html = WithServiceAccount("""["docs:read","docs:write"]""", null);

        Assert.Contains(
            "<input id=\"scopes\" name=\"scopes\" value=\"docs:read docs:write\">", html, StringComparison.Ordinal);
    }

    /// <summary>
    /// The create form still starts with nothing ticked, and has no change-scopes form.
    /// </summary>
    /// <remarks>
    /// The two share a picker. An account with no service account must get the create form alone:
    /// a change form posting to a service account that does not exist answers 404.
    /// </remarks>
    [Fact]
    public void An_account_with_no_service_account_gets_the_create_form_and_no_change_form()
    {
        var html = Renderer.RenderAccount(new AccountViewModel(Render.Account(), Render.Tokens, null, "ada")
        {
            ServiceAccount = Render.Json("null"),
            ScopesSupported = ["docs:read", "docs:write"],
        });

        Assert.DoesNotContain("/service-account/scopes", html, StringComparison.Ordinal);
        Assert.Contains("<input type=\"checkbox\" name=\"scopes\" value=\"docs:read\">", html, StringComparison.Ordinal);
        Assert.DoesNotContain("name=\"scopes\" value=\"docs:read\" checked", html, StringComparison.Ordinal);
    }

    /// <summary>The page is a destination, and it marks itself as the current one.</summary>
    [Fact]
    public void The_service_accounts_page_is_in_the_navigation_and_marks_itself()
    {
        var page = Renderer.RenderServiceAccounts(Listing("[]"));
        var elsewhere = Renderer.RenderAudit(new AuditViewModel(Render.Json("[]"), Render.Tokens, "ada"));

        Assert.Contains("<a href=\"/service-accounts\" aria-current=\"page\">", page, StringComparison.Ordinal);
        Assert.Contains("<a href=\"/service-accounts\">", elsewhere, StringComparison.Ordinal);
    }
}
