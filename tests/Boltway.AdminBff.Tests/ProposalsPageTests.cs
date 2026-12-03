using Xunit;

namespace Boltway.AdminBff.Tests;

/// <summary>
/// The page where a person approves or rejects what an agent asked for, and the page that shows what an
/// approval minted.
/// </summary>
public sealed class ProposalsPageTests
{
    private static readonly DefaultAdminRenderer Renderer = Render.With(adminRoles: ["founder"]);

    internal const string Waiting =
        """
        {"proposals":[{"id":"a1b2","action":"role.grant","target":"grace","payload":{"role":"founder"},
          "proposed_by":"01J8XKQ7M3N4P5R6S7T8V9W0AD","proposed_by_client":"https://agent.example.com/client",
          "proposed_at":"2026-12-03T06:00:00+00:00","expires_at":"2026-12-04T06:00:00+00:00","status":"pending"}]}
        """;

    internal const string ApprovedWithSecret =
        """
        {"proposal":{"id":"a1b2","action":"service_account.issue","target":"grace","payload":{"scopes":["users:read"]},"status":"approved"},
         "client_id":"svc-grace","client_secret":"bw_cs_example"}
        """;

    internal const string ApprovedWithPassword =
        """
        {"proposal":{"id":"c3d4","action":"password.reset","target":"grace","payload":{},"status":"approved"},
         "password":"generated-value"}
        """;

    internal const string ApprovedWithNothing =
        """
        {"proposal":{"id":"e5f6","action":"role.grant","target":"grace","payload":{"role":"founder"},"status":"approved"}}
        """;

    [Fact]
    public void A_waiting_proposal_shows_what_it_would_do_and_who_asked()
    {
        var html = Renderer.RenderProposals(new ProposalsViewModel(Render.Json(Waiting), Render.Tokens, "ada"));

        Assert.Contains("role.grant", html, StringComparison.Ordinal);
        Assert.Contains("grace", html, StringComparison.Ordinal);
        Assert.Contains("founder", html, StringComparison.Ordinal);
        Assert.Contains("https://agent.example.com/client", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Approve_and_reject_are_forms_that_carry_the_antiforgery_token()
    {
        var html = Renderer.RenderProposals(new ProposalsViewModel(Render.Json(Waiting), Render.Tokens, "ada"));

        Assert.Contains("<form method=\"post\" action=\"/proposals/a1b2/approve\"", html, StringComparison.Ordinal);
        Assert.Contains("<form method=\"post\" class=\"danger\" action=\"/proposals/a1b2/reject\"", html, StringComparison.Ordinal);
        Assert.Contains(Render.Tokens.Token, html, StringComparison.Ordinal);
    }

    [Fact]
    public void An_empty_queue_says_so()
    {
        var html = Renderer.RenderProposals(new ProposalsViewModel(Render.Json("""{"proposals":[]}"""), Render.Tokens, "ada"));

        Assert.Contains("<p class=\"empty\">", html, StringComparison.Ordinal);
        Assert.DoesNotContain("/approve", html, StringComparison.Ordinal);
    }

    [Fact]
    public void A_minted_secret_is_shown_once_in_the_secret_card()
    {
        var html = Renderer.RenderProposalApproved(new ProposalApprovedViewModel(
            Render.Json(ApprovedWithSecret), Render.Tokens, "ada"));

        Assert.Contains("secret-card", html, StringComparison.Ordinal);
        Assert.Contains("bw_cs_example", html, StringComparison.Ordinal);
        Assert.Contains("svc-grace", html, StringComparison.Ordinal);
    }

    [Fact]
    public void A_generated_password_is_shown_once_in_the_secret_card()
    {
        var html = Renderer.RenderProposalApproved(new ProposalApprovedViewModel(
            Render.Json(ApprovedWithPassword), Render.Tokens, "ada"));

        Assert.Contains("secret-card", html, StringComparison.Ordinal);
        Assert.Contains("generated-value", html, StringComparison.Ordinal);
    }

    [Fact]
    public void An_approval_that_minted_nothing_has_no_secret_card()
    {
        var html = Renderer.RenderProposalApproved(new ProposalApprovedViewModel(
            Render.Json(ApprovedWithNothing), Render.Tokens, "ada"));

        Assert.DoesNotContain("secret-card", html, StringComparison.Ordinal);
        Assert.Contains("role.grant", html, StringComparison.Ordinal);
    }

    [Fact]
    public void The_page_is_in_the_navigation_and_marks_itself()
    {
        var page = Renderer.RenderProposals(new ProposalsViewModel(Render.Json(Waiting), Render.Tokens, "ada"));
        var elsewhere = Renderer.RenderAudit(new AuditViewModel(Render.Json("[]"), Render.Tokens, "ada"));

        Assert.Contains("<a href=\"/proposals\" aria-current=\"page\">", page, StringComparison.Ordinal);
        Assert.Contains("<a href=\"/proposals\">", elsewhere, StringComparison.Ordinal);
    }
}
