using System.Net;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Html;
using MarkupString = Microsoft.AspNetCore.Components.MarkupString;   // alias: importing the Components namespace makes [Route] ambiguous
using Microsoft.AspNetCore.Mvc;

namespace GapProbe.Controllers;

// RULE probes for cs/web/xss.
[ApiController]
[Route("xssr")]
public class XssRulesController : ControllerBase
{
    [HttpGet("r01")]
    public IActionResult R01([FromQuery] string q)
    {
        var h = new HtmlString("<p>" + q + "</p>"); // @expect cs/web/xss TP R-XSS-01 rule:htmlstring-ctor
        return Content(h.Value, "text/html");
    }

    [HttpGet("r02")]
    public IActionResult R02([FromQuery] string q)
    {
        var m = new MarkupString("<p>" + q + "</p>"); // @expect cs/web/xss TP R-XSS-02 rule:markupstring-ctor
        return Ok(m.Value);
    }

    [HttpGet("r03")]
    public IActionResult R03([FromQuery] string q)
    {
        var m = (MarkupString)("<p>" + q + "</p>"); // @expect cs/web/xss TP R-XSS-03 rule:markupstring-explicit-cast
        return Ok(m.Value);
    }

    [HttpGet("r04")]
    public IActionResult R04([FromQuery] string q)
    {
        return Content("<p>" + q + "</p>", "text/html"); // @expect cs/web/xss TP R-XSS-04 rule:contentresult-text-html
    }

    [HttpGet("r05")]
    public async Task R05([FromQuery] string q)
    {
        Response.ContentType = "text/html";
        await Response.WriteAsync("<p>" + q + "</p>"); // @expect cs/web/xss TP R-XSS-05 rule:response-writeasync-html
    }

    [HttpGet("r06")]
    public IActionResult R06([FromQuery] string q)
    {
        var h = new HtmlString(HtmlEncoder.Default.Encode(q)); // @expect cs/web/xss SAFE R-XSS-06 rule:htmlencoder-encode
        return Content(h.Value, "text/html");
    }

    [HttpGet("r07")]
    public IActionResult R07([FromQuery] string q)
    {
        var h = new HtmlString(WebUtility.HtmlEncode(q)); // @expect cs/web/xss SAFE R-XSS-07 rule:webutility-htmlencode
        return Content(h.Value, "text/html");
    }

    [HttpGet("r08")]
    public IActionResult R08([FromQuery] string q)
    {
        return Content(q, "text/plain"); // @expect cs/web/xss SAFE R-XSS-08 rule:contentresult-text-plain
    }

    [HttpGet("r09")]
    public IActionResult R09([FromQuery] string q)
    {
        var h = new HtmlString(Uri.EscapeDataString(q)); // @expect cs/web/xss SAFE R-XSS-09 rule:uri-escapedatastring
        return Content(h.Value, "text/html");
    }

    [HttpGet("r10")]
    public IActionResult R10([FromQuery] string q)
    {
        return Ok(new { echo = q }); // @expect cs/web/xss SAFE R-XSS-10 rule:json-response
    }

    [HttpGet("r11")]
    public IActionResult R11([FromQuery] int n)
    {
        var h = new HtmlString("<p>" + n + "</p>"); // @expect cs/web/xss SAFE R-XSS-11 rule:int-parameter
        return Content(h.Value, "text/html");
    }

    [HttpGet("r12")]
    public IActionResult R12([FromQuery] string q)
    {
        return new ContentResult { Content = "<p>" + q + "</p>", ContentType = "text/html" }; // @expect cs/web/xss TP R-XSS-12 rule:contentresult-init-text-html
    }

    [HttpGet("r13")]
    public IActionResult R13([FromQuery] string q)
    {
        return new ContentResult { Content = "<p>" + q + "</p>", ContentType = "text/plain" }; // @expect cs/web/xss SAFE R-XSS-13 rule:contentresult-init-text-plain
    }

    [HttpGet("r14")]
    public async Task R14([FromQuery] string q)
    {
        Response.ContentType = "text/plain";
        await Response.WriteAsync("<p>" + q + "</p>"); // @expect cs/web/xss SAFE R-XSS-14 rule:response-writeasync-text-plain
    }

    [HttpGet("r15")]
    public IActionResult R15([FromQuery] string q)
    {
        return Content("<p>" + q + "</p>"); // @expect cs/web/xss SAFE R-XSS-15 rule:contentresult-default-text-plain
    }

    [HttpGet("r16")]
    public IActionResult R16([FromQuery] string q)
    {
        return Content("{\"q\":\"" + q + "\"}", "application/json"); // @expect cs/web/xss SAFE R-XSS-16 rule:contentresult-json
    }
}
