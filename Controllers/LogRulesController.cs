using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using GapProbe.Engine;

namespace GapProbe.Controllers;

// RULE probes for cs/log-forging.
[ApiController]
[Route("logr")]
public class LogRulesController : ControllerBase
{
    private readonly ILogger<LogRulesController> _log;

    public LogRulesController(ILogger<LogRulesController> log) { _log = log; }

    [HttpGet("r01")]
    public IActionResult R01([FromQuery] string user)
    {
        _log.LogInformation("Login {User}", user); // @expect cs/log-forging TP R-LOG-01 rule:structured-params-array
        return Ok();
    }

    [HttpGet("r02")]
    public IActionResult R02([FromQuery] string user)
    {
        _log.LogInformation("Login " + user); // @expect cs/log-forging TP R-LOG-02 rule:message-concat
        return Ok();
    }

    [HttpGet("r03")]
    public IActionResult R03([FromQuery] string user)
    {
        _log.LogWarning($"Login {user}"); // @expect cs/log-forging TP R-LOG-03 rule:message-interpolation
        return Ok();
    }

    [HttpGet("r04")]
    public IActionResult R04([FromQuery] string user)
    {
        _log.Log(LogLevel.Information, "Login {User}", user); // @expect cs/log-forging TP R-LOG-04 rule:log-with-level
        return Ok();
    }

    [HttpGet("r05")]
    public IActionResult R05([FromQuery] string user)
    {
        Trace.WriteLine("Login " + user); // @expect cs/log-forging TP R-LOG-05 rule:trace-writeline
        return Ok();
    }

    [HttpGet("r06")]
    public IActionResult R06([FromQuery] string user)
    {
        var clean = user.Replace("\r", "").Replace("\n", "");
        _log.LogInformation("Login " + clean); // @expect cs/log-forging SAFE R-LOG-06 rule:crlf-strip-both
        return Ok();
    }

    [HttpGet("r07")]
    public IActionResult R07([FromQuery] string user)
    {
        var partial = user.Replace("\n", "");
        _log.LogInformation("Login " + partial); // @expect cs/log-forging TP R-LOG-07 rule:crlf-strip-partial
        return Ok();
    }

    [HttpGet("r08")]
    public IActionResult R08([FromQuery] int attempts)
    {
        _log.LogInformation("Attempts {N}", attempts); // @expect cs/log-forging SAFE R-LOG-08 rule:int-parameter
        return Ok();
    }

    [HttpGet("r09")]
    public IActionResult R09([FromQuery] string user)
    {
        using var scope = _log.BeginScope("user={User}", user); // @expect cs/log-forging TP R-LOG-09 rule:beginscope
        return Ok();
    }

    [HttpGet("r10")]
    public IActionResult R10([FromQuery] Guid id)
    {
        _log.LogInformation("Request {Id}", id); // @expect cs/log-forging SAFE R-LOG-10 rule:guid-parameter
        return Ok();
    }

    [HttpGet("r11")]
    public IActionResult R11([FromQuery] string user)
    {
        new AuditService(_log).Record(user);                                                        // -> Engine/AuditService.cs
        return Ok();
    }

    [HttpGet("r12")]
    public IActionResult R12([FromQuery] string user)
    {
        var norm = user.ReplaceLineEndings("");
        _log.LogInformation("Login " + norm); // @expect cs/log-forging SAFE R-LOG-12 rule:replacelineendings
        return Ok();
    }

    [HttpGet("r13")]
    public IActionResult R13([FromQuery] string user)
    {
        var enc = Uri.EscapeDataString(user);
        _log.LogInformation("Login " + enc); // @expect cs/log-forging SAFE R-LOG-13 rule:uri-escapedatastring
        return Ok();
    }

    [HttpGet("r14")]
    public IActionResult R14()
    {
        _log.LogInformation("UA {UA}", Request.Headers.UserAgent.ToString()); // @expect cs/log-forging TP R-LOG-14 rule:source-useragent-header
        return Ok();
    }

    // ---- near-miss controls for R-LOG-13 ----

    [HttpGet("r15")]
    public IActionResult R15([FromQuery] string user)
    {
        _log.LogInformation("Login " + System.Net.WebUtility.UrlEncode(user)); // @expect cs/log-forging SAFE R-LOG-15 rule:webutility-urlencode
        return Ok();
    }

    [HttpGet("r16")]
    public IActionResult R16([FromQuery] string user)
    {
        _log.LogInformation("Login " + System.Net.WebUtility.HtmlEncode(user)); // @expect cs/log-forging TP R-LOG-16 rule:htmlencode-keeps-newlines
        return Ok();
    }

    [HttpGet("r17")]
    public IActionResult R17([FromQuery] string user)
    {
        _log.LogInformation("Login " + Uri.EscapeUriString(user)); // @expect cs/log-forging TP R-LOG-17 rule:escapeuristring-not-a-barrier
        return Ok();
    }
}
