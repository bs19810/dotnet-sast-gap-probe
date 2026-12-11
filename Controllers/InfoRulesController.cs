using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Mvc;

namespace GapProbe.Controllers;

// RULE probes for cs/information-exposure-through-exception (source = a caught exception).
[ApiController]
[Route("info")]
public class InfoRulesController : ControllerBase
{
    private readonly ILogger<InfoRulesController> _log;

    public InfoRulesController(ILogger<InfoRulesController> log) { _log = log; }

    private static void Fail() { throw new InvalidOperationException("Server=prod-db;Password=hunter2"); }

    [HttpGet("r01")]
    public IActionResult R01()
    {
        try { Fail(); return Ok(); }
        catch (Exception ex)
        {
            var h = new HtmlString(ex.ToString()); // @expect cs/information-exposure-through-exception TP R-INF-01 rule:htmlstring-exception-tostring
            return Content(h.Value, "text/html");
        }
    }

    [HttpGet("r02")]
    public IActionResult R02()
    {
        try { Fail(); return Ok(); }
        catch (Exception ex)
        {
            var h = new HtmlString(ex.StackTrace); // @expect cs/information-exposure-through-exception TP R-INF-02 rule:htmlstring-stacktrace
            return Content(h.Value, "text/html");
        }
    }

    [HttpGet("r03")]
    public IActionResult R03()
    {
        try { Fail(); return Ok(); }
        catch (Exception ex)
        {
            return StatusCode(500, ex.ToString()); // @expect cs/information-exposure-through-exception TP R-INF-03 rule:statuscode-body
        }
    }

    [HttpGet("r04")]
    public IActionResult R04()
    {
        try { Fail(); return Ok(); }
        catch (Exception ex)
        {
            return Content(ex.ToString()); // @expect cs/information-exposure-through-exception TP R-INF-04 rule:contentresult
        }
    }

    [HttpGet("r05")]
    public IActionResult R05()
    {
        try { Fail(); return Ok(); }
        catch (Exception ex)
        {
            return BadRequest(ex); // @expect cs/information-exposure-through-exception TP R-INF-05 rule:serialized-exception-object
        }
    }

    [HttpGet("r06")]
    public IActionResult R06()
    {
        try { Fail(); return Ok(); }
        catch (Exception ex)
        {
            return Problem(detail: ex.ToString()); // @expect cs/information-exposure-through-exception TP R-INF-06 rule:problem-details
        }
    }

    [HttpGet("r07")]
    public IActionResult R07()
    {
        try { Fail(); return Ok(); }
        catch (Exception ex)
        {
            Response.Cookies.Append("err", ex.ToString()); // @expect cs/information-exposure-through-exception TP R-INF-07 rule:aspnetcore-cookie
            return StatusCode(500);
        }
    }

    [HttpGet("r08")]
    public IActionResult R08()
    {
        try { Fail(); return Ok(); }
        catch (Exception ex)
        {
            var h = new HtmlString(ex.Message); // @expect cs/information-exposure-through-exception SAFE R-INF-08 rule:exception-message-only
            return Content(h.Value, "text/html");
        }
    }

    [HttpGet("r09")]
    public IActionResult R09()
    {
        try { Fail(); return Ok(); }
        catch (Exception ex)
        {
            _log.LogError(ex, "Operation failed"); // @expect cs/information-exposure-through-exception SAFE R-INF-09 rule:server-side-logging
            return StatusCode(500, "Something went wrong");
        }
    }

    [HttpGet("r10")]
    public IActionResult R10()
    {
        try { Fail(); return Ok(); }
        catch (Exception ex)
        {
            return StatusCode(500, new { error = "failed", stackTrace = ex.StackTrace }); // @expect cs/information-exposure-through-exception TP R-INF-10 engine:anonymous-object-member
        }
    }

    [HttpGet("r11")]
    public IActionResult R11()
    {
        try { Fail(); return Ok(); }
        catch (Exception ex)
        {
            return StatusCode(500, new { error = "failed", message = ex.Message }); // @expect cs/information-exposure-through-exception SAFE R-INF-11 engine:anonymous-object-message-only
        }
    }
}
