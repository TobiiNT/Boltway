using Boltway.AuthorizationServer.Configuration;
using Boltway.AuthorizationServer.Interaction;

namespace Boltway.Interaction.Tests;

/// <summary>
/// What the shipped pages say about their own structure, for a stylesheet to act on.
/// </summary>
/// <remarks>
/// <para>
/// The shipped sheet used to make any form's only button the primary one, so "Sign out", "End this
/// session" and "Withdraw this approval" were each the loudest control on their page, and the same
/// blue rectangle as "Sign in". A sheet cannot tell those apart by shape: every one of them is a
/// form holding a single button. So the renderer says which is which, and these tests hold it to
/// that - they are assertions about class names because the class names are the contract.
/// </para>
/// <para>
/// Read on the rendered pages at desktop and phone widths, 2026-12-02. Nothing here was measured
/// with people using the pages.
/// </para>
/// </remarks>
public sealed class PageStructureTests
{
    private static readonly DefaultInteractionRenderer Renderer = DefaultInteractionRenderer.Unthemed;

    private static readonly DateTimeOffset At = new(2026, 12, 2, 9, 30, 0, TimeSpan.Zero);

    private static readonly IReadOnlyList<ConsentScope> Scopes = [new("docs:read", "Read your documents", true)];

    private static SessionsPageModel Sessions(int count, bool confirming = false) =>
        new(
            [.. Enumerable.Range(0, count).Select(i => new SessionLine(
                "grant-" + i, "client-" + i, "client.example", Scopes, ["https://api.example.com"], At))],
            Ended: false, "__t", "value", null, TimeSpan.FromMinutes(10), confirming);

    private static ConsentsPageModel Consents() =>
        new([new ConsentLine("client-0", "client.example", Scopes, [], At)], Withdrawn: false, "__t", "value", null);

    private static LoginViewModel Login(params LoginProviderOption[] providers) => new()
    {
        ReturnUrl = "/authorize?x=1",
        Rejected = false,
        AntiforgeryFieldName = "__t",
        AntiforgeryToken = "value",
        LocalPasswordsEnabled = true,
        ExternalProviders = providers,
        PasswordRecoveryEnabled = false,
        Nonce = null,
    };

    private static AccountPageModel Account() =>
        new("grace", "grace@example.com", true, [], true, null, [], "__t", "value", "/logout");

    // ─────────────────────────────────────────────────────────────────────────
    // which button is which
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>The control that ends a session is marked as one that ends something.</summary>
    [Fact]
    public void Ending_a_session_is_marked_destructive()
    {
        var html = Renderer.RenderSessions(Sessions(1));

        Assert.Contains("<button type=\"submit\" class=\"bw-danger\">End this session</button>", html, StringComparison.Ordinal);
        Assert.Contains("class=\"bw-danger\" name=\"all\" value=\"ask\"", html, StringComparison.Ordinal);
    }

    /// <summary>Both steps of ending every session are marked, the question included.</summary>
    [Fact]
    public void Confirming_the_end_of_every_session_is_marked_destructive()
    {
        var html = Renderer.RenderSessions(Sessions(2, confirming: true));

        Assert.Contains("class=\"bw-danger\" name=\"all\" value=\"confirm\"", html, StringComparison.Ordinal);
        Assert.Contains("<div class=\"bw-confirm\">", html, StringComparison.Ordinal);
    }

    /// <summary>
    /// With no row but grants still on record, the page offers the control and does not say nothing
    /// has access.
    /// </summary>
    [Fact]
    public void A_page_with_no_row_and_hidden_grants_offers_to_end_them_and_does_not_say_none_has_access()
    {
        var html = Renderer.RenderSessions(Sessions(0) with { HiddenSessions = 2 });

        Assert.Contains("class=\"bw-danger\" name=\"all\" value=\"ask\"", html, StringComparison.Ordinal);
        Assert.Contains("2 older session(s) are not shown", html, StringComparison.Ordinal);
        Assert.DoesNotContain("No application currently has access", html, StringComparison.Ordinal);
    }

    /// <summary>The control beside it: nothing listed and nothing hidden offers nothing.</summary>
    [Fact]
    public void A_page_with_no_row_and_nothing_hidden_offers_nothing_to_end()
    {
        var html = Renderer.RenderSessions(Sessions(0));

        Assert.DoesNotContain("name=\"all\"", html, StringComparison.Ordinal);
        Assert.Contains("No application currently has access", html, StringComparison.Ordinal);
    }

    /// <summary>Withdrawing an approval is marked the same way.</summary>
    [Fact]
    public void Withdrawing_an_approval_is_marked_destructive()
    {
        Assert.Contains(
            "<button type=\"submit\" class=\"bw-danger\">Withdraw this approval</button>",
            Renderer.RenderConsents(Consents()),
            StringComparison.Ordinal);
    }

    /// <summary>
    /// Signing in is the primary control, and signing out is neither primary nor destructive.
    /// </summary>
    /// <remarks>
    /// The control. A renderer that marked every button would pass the three tests above and say
    /// nothing, so this holds the other side: the sign-out button on the account page carries no
    /// marker at all, which is what makes it the quiet one.
    /// </remarks>
    [Fact]
    public void Sign_in_is_primary_and_sign_out_is_unmarked()
    {
        Assert.Contains(
            "<button type=\"submit\" class=\"bw-primary\">Sign in</button>",
            Renderer.RenderLogin(Login()),
            StringComparison.Ordinal);

        Assert.Contains(
            "<button type=\"submit\">Sign out</button>",
            Renderer.RenderAccount(Account()),
            StringComparison.Ordinal);
    }

    /// <summary>Approve is primary, and deny is not marked as anything.</summary>
    /// <remarks>
    /// Deny must not be the destructive colour either: refusing a stranger's request is the safe
    /// answer, and a red button is a page arguing against it.
    /// </remarks>
    [Fact]
    public void Approve_is_primary_and_deny_is_unmarked()
    {
        var html = Renderer.RenderConsent(new ConsentViewModel
        {
            ClientHost = "client.example",
            RedirectHost = "client.example",
            RedirectsToThisDevice = false,
            ClientName = null,
            ClientLogoUrl = null,
            Scopes = Scopes,
            Resources = [],
            ReturnUrl = "/authorize?x=1",
            AntiforgeryFieldName = "__t",
            AntiforgeryToken = "value",
            Nonce = null,
        });

        Assert.Contains(
            "<button type=\"submit\" class=\"bw-primary\" name=\"decision\" value=\"approve\">",
            html,
            StringComparison.Ordinal);
        Assert.Contains("<button type=\"submit\" name=\"decision\" value=\"deny\">", html, StringComparison.Ordinal);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // the way back
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// On the pages under the account page, the way back is above the heading.
    /// </summary>
    /// <remarks>
    /// It was the last thing on each page, so on a list of sessions it sat below every row and
    /// below the button that ends all of them. Asserted as an order, because the link existing was
    /// never the defect.
    /// </remarks>
    [Fact]
    public void The_way_back_is_above_the_heading_on_every_page_under_the_account()
    {
        string[] pages =
        [
            Renderer.RenderSessions(Sessions(3)),
            Renderer.RenderConsents(Consents()),
            Renderer.RenderChangePassword(new(ChangePasswordProblem.None, false, 0, "__t", "value", null)),
            Renderer.RenderChangePassword(new(ChangePasswordProblem.None, true, 0, "__t", "value", null)),
            Renderer.RenderChangePassword(new(ChangePasswordProblem.NoPassword, false, 0, "__t", "value", null)),
        ];

        foreach (var html in pages)
        {
            var back = html.IndexOf("<p class=\"bw-back\"><a href=\"/me\">", StringComparison.Ordinal);
            var heading = html.IndexOf("<h1>", StringComparison.Ordinal);

            Assert.True(back >= 0, "The page has no way back to the account page.");
            Assert.True(back < heading, "The way back is below the heading it should sit above.");

            // Once. The link used to be written by each branch of each page, and a second copy at
            // the foot is the shape that drifts.
            Assert.Equal(back, html.LastIndexOf("href=\"/me\"", StringComparison.Ordinal) - "<p class=\"bw-back\"><a ".Length);
        }
    }

    /// <summary>The account page itself has no way back, because it is where the others lead.</summary>
    [Fact]
    public void The_account_page_does_not_link_back_to_itself()
    {
        Assert.DoesNotContain("bw-back", Renderer.RenderAccount(Account()), StringComparison.Ordinal);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // what a sheet can find
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>The shell names the page it wraps.</summary>
    /// <remarks>
    /// A sign-in and a list of sessions want different measures, and the shell was one class on
    /// both. Two kinds are enough to show the name follows the page rather than being a constant.
    /// </remarks>
    [Fact]
    public void The_shell_says_which_page_it_wraps()
    {
        Assert.Contains("<div class=\"bw-shell bw-page-login\">", Renderer.RenderLogin(Login()), StringComparison.Ordinal);
        Assert.Contains(
            "<div class=\"bw-shell bw-page-sessions\">", Renderer.RenderSessions(Sessions(0)), StringComparison.Ordinal);
    }

    /// <summary>A receipt is a paragraph a sheet can find, and it does not interrupt.</summary>
    [Fact]
    public void What_just_happened_is_a_receipt_and_a_refusal_is_a_warning()
    {
        Assert.Contains(
            "<p class=\"bw-notice\" role=\"status\">",
            Renderer.RenderChangePassword(new(ChangePasswordProblem.None, true, 0, "__t", "value", null)),
            StringComparison.Ordinal);

        Assert.Contains(
            "<p class=\"bw-warning\" role=\"alert\">",
            Renderer.RenderChangePassword(new(ChangePasswordProblem.WrongPassword, false, 0, "__t", "value", null)),
            StringComparison.Ordinal);
    }

    /// <summary>The form with nothing wrong and nothing done says neither.</summary>
    [Fact]
    public void A_form_nobody_has_submitted_carries_no_receipt_and_no_warning()
    {
        var html = Renderer.RenderChangePassword(new(ChangePasswordProblem.None, false, 0, "__t", "value", null));

        Assert.DoesNotContain("bw-notice", html, StringComparison.Ordinal);
        Assert.DoesNotContain("bw-warning", html, StringComparison.Ordinal);
    }

    /// <summary>The provider buttons are one block, and there is no block without one.</summary>
    [Fact]
    public void The_providers_are_one_block_and_absent_when_there_are_none()
    {
        var google = new LoginProviderOption("google", "Google", "/external/google/start", true, null);

        Assert.Contains("<div class=\"bw-providers\">", Renderer.RenderLogin(Login(google)), StringComparison.Ordinal);
        Assert.DoesNotContain("bw-providers", Renderer.RenderLogin(Login()), StringComparison.Ordinal);
    }

    /// <summary>
    /// An authorization is drawn with the consent page's own list classes.
    /// </summary>
    /// <remarks>
    /// The sessions and approvals pages show the scopes somebody agreed to on the consent page, and
    /// they were bare lists there - so a sheet that drew a scope one way at the moment of approval
    /// drew it another way on the page listing approvals.
    /// </remarks>
    [Fact]
    public void A_session_lists_its_scopes_the_way_the_consent_page_does()
    {
        var html = Renderer.RenderSessions(Sessions(1));

        Assert.Contains("<li class=\"bw-grant\">", html, StringComparison.Ordinal);
        Assert.Contains("<ul class=\"bw-scopes\">", html, StringComparison.Ordinal);
        Assert.Contains("<ul class=\"bw-resources\">", html, StringComparison.Ordinal);
    }

    /// <summary>An empty list is said as a state, and a full one does not say it.</summary>
    [Fact]
    public void An_empty_list_is_marked_and_a_full_one_is_not()
    {
        Assert.Contains("<p class=\"bw-empty\">", Renderer.RenderSessions(Sessions(0)), StringComparison.Ordinal);
        Assert.DoesNotContain("bw-empty", Renderer.RenderSessions(Sessions(1)), StringComparison.Ordinal);
    }
}
