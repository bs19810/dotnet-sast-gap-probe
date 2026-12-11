using System.Net;
using Microsoft.AspNetCore.Mvc;

namespace GapProbe.Controllers;

// RULE probes for cs/web/unvalidated-url-redirection.
[ApiController]
[Route("redir")]
public class RedirectRulesController : ControllerBase
{
    [HttpGet("r01")]
    public IActionResult R01([FromQuery] string url)
    {
        return RedirectPermanent(url); // @expect cs/web/unvalidated-url-redirection TP R-RED-01 rule:redirect-permanent
    }

    [HttpGet("r02")]
    public IActionResult R02([FromQuery] string url)
    {
        return new RedirectResult(url); // @expect cs/web/unvalidated-url-redirection TP R-RED-02 rule:redirectresult-ctor
    }

    [HttpGet("r03")]
    public IActionResult R03([FromQuery] string url)
    {
        Response.Redirect(url); // @expect cs/web/unvalidated-url-redirection TP R-RED-03 rule:response-redirect
        return new EmptyResult();
    }

    [HttpGet("r04")]
    public IActionResult R04([FromQuery] string url)
    {
        Response.Headers.Location = url; // @expect cs/web/unvalidated-url-redirection TP R-RED-04 rule:headers-location-property
        return StatusCode(302);
    }

    [HttpGet("r05")]
    public IActionResult R05([FromQuery] string url)
    {
        Response.Headers["Location"] = url; // @expect cs/web/unvalidated-url-redirection TP R-RED-05 rule:headers-location-indexer
        return StatusCode(302);
    }

    [HttpGet("r06")]
    public IActionResult R06([FromQuery] string url)
    {
        if (Url.IsLocalUrl(url))
        {
            return Redirect(url); // @expect cs/web/unvalidated-url-redirection SAFE R-RED-06 rule:islocalurl-guard
        }
        return BadRequest();
    }

    [HttpGet("r07")]
    public IActionResult R07([FromQuery] string url)
    {
        return LocalRedirect(url); // @expect cs/web/unvalidated-url-redirection SAFE R-RED-07 rule:localredirect
    }

    [HttpGet("r08")]
    public IActionResult R08([FromQuery] string url)
    {
        return Redirect("/login?returnUrl=" + url); // @expect cs/web/unvalidated-url-redirection SAFE R-RED-08 rule:fixed-path-query-prefix
    }

    [HttpGet("r09")]
    public IActionResult R09([FromQuery] string url)
    {
        var isLocal = Url.IsLocalUrl(url);
        Response.Headers["X-Local"] = isLocal.ToString();
        return Redirect(url); // @expect cs/web/unvalidated-url-redirection TP R-RED-09 rule:guard-computed-not-enforced
    }

    [HttpGet("r10")]
    public IActionResult R10([FromQuery] string url)
    {
        return Redirect(WebUtility.UrlEncode(url)); // @expect cs/web/unvalidated-url-redirection SAFE R-RED-10 rule:urlencode
    }

    [HttpGet("r11")]
    public IActionResult R11()
    {
        var next = Request.Query["next"].ToString();
        return Redirect(next); // @expect cs/web/unvalidated-url-redirection TP R-RED-11 rule:request-query-source
    }

    [HttpGet("r12")]
    public IActionResult R12([FromQuery] string url)
    {
        if (url != "https://partner.example.com/landing") return BadRequest();
        return Redirect(url); // @expect cs/web/unvalidated-url-redirection SAFE R-RED-12 rule:exact-match-allowlist
    }

    [HttpGet("r13")]
    public IActionResult R13([FromQuery] string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Host != "partner.example.com") return BadRequest();
        return Redirect(url); // @expect cs/web/unvalidated-url-redirection SAFE R-RED-13 rule:uri-host-check
    }

    [HttpGet("r14")]
    public IActionResult R14([FromQuery] string url)
    {
        if (url == "") return BadRequest();
        return Redirect(url); // @expect cs/web/unvalidated-url-redirection TP R-RED-14 rule:equality-rejects-only-one-value
    }

    [HttpGet("r15")]
    public IActionResult R15([FromQuery] string url)
    {
        var u = new Uri(url);
        if (u.Host != "partner.example.com") return BadRequest();
        return Redirect(url); // @expect cs/web/unvalidated-url-redirection SAFE R-RED-15 rule:new-uri-host-check
    }

    [HttpGet("r16")]
    public IActionResult R16([FromQuery] string url)
    {
        var other = new Uri("https://partner.example.com/");
        if (other.Host != "partner.example.com") return BadRequest();
        return Redirect(url); // @expect cs/web/unvalidated-url-redirection TP R-RED-16 rule:host-check-on-unrelated-uri
    }

    [HttpGet("r17")]
    public IActionResult R17([FromQuery] string url)
    {
        if (!string.Equals(url, "https://partner.example.com/landing", StringComparison.Ordinal)) return BadRequest();
        return Redirect(url); // @expect cs/web/unvalidated-url-redirection SAFE R-RED-17 rule:string-equals-allowlist
    }

    [HttpGet("r18")]
    public IActionResult R18([FromQuery] string url)
    {
        var r = new RedirectResult("/");
        r.Url = url; // @expect cs/web/unvalidated-url-redirection TP R-RED-18 rule:redirectresult-url-setter
        return r;
    }

    [HttpGet("r19")]
    public IActionResult R19([FromQuery] string url)
    {
        return new CreatedResult(url, null); // @expect cs/web/unvalidated-url-redirection TP R-RED-19 rule:createdresult-location
    }

    [HttpGet("r20")]
    public IActionResult R20([FromQuery] string url)
    {
        Request.Headers.Location = url; // @expect cs/web/unvalidated-url-redirection SAFE R-RED-20 rule:request-headers-not-sink
        return Ok();
    }
}
