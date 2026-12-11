using System.Diagnostics;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

namespace GapProbe.Controllers;

// RULE probes for cs/command-line-injection.
[ApiController]
[Route("cmdr")]
public class CmdRulesController : ControllerBase
{
    [HttpGet("r01")]
    public IActionResult R01([FromQuery] string host)
    {
        Process.Start("ping", host); // @expect cs/command-line-injection TP R-CMD-01 rule:process-start-arguments
        return Ok();
    }

    [HttpGet("r02")]
    public IActionResult R02([FromQuery] string host)
    {
        var psi = new ProcessStartInfo("/bin/sh", "-c \"ping " + host + "\""); // @expect cs/command-line-injection TP R-CMD-02 rule:psi-ctor
        return Ok(psi.FileName);
    }

    [HttpGet("r03")]
    public IActionResult R03([FromQuery] string tool)
    {
        var psi = new ProcessStartInfo();
        psi.FileName = tool; // @expect cs/command-line-injection TP R-CMD-03 rule:psi-filename-setter
        return Ok();
    }

    [HttpGet("r04")]
    public IActionResult R04([FromQuery] string dir)
    {
        var psi = new ProcessStartInfo("ls");
        psi.WorkingDirectory = dir; // @expect cs/command-line-injection TP R-CMD-04 rule:psi-workingdirectory-setter
        return Ok();
    }

    [HttpGet("r05")]
    public IActionResult R05([FromQuery] string host)
    {
        var psi = new ProcessStartInfo("/bin/sh");
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("ping " + host); // @expect cs/command-line-injection TP R-CMD-05 rule:psi-argumentlist-into-shell
        Process.Start(psi);
        return Ok();
    }

    [HttpGet("r06")]
    public IActionResult R06([FromQuery] string env)
    {
        var target = env == "prod" ? "prod.internal" : "dev.internal";
        Process.Start("ping", target); // @expect cs/command-line-injection SAFE R-CMD-06 rule:allowlist-ternary
        return Ok();
    }

    [HttpGet("r07")]
    public IActionResult R07([FromQuery] int port)
    {
        Process.Start("nc", "-z localhost " + port); // @expect cs/command-line-injection SAFE R-CMD-07 rule:int-parameter
        return Ok();
    }

    [HttpGet("r08")]
    public IActionResult R08([FromQuery] string host)
    {
        if (!Regex.IsMatch(host, "^[a-z0-9.-]+$")) return BadRequest();
        Process.Start("ping", host); // @expect cs/command-line-injection SAFE R-CMD-08 rule:regex-allowlist-guard
        return Ok();
    }

    // ---- near-miss controls for R-CMD-05 / R-CMD-08 ----

    [HttpGet("r09")]
    public IActionResult R09([FromQuery] string host)
    {
        var psi = new ProcessStartInfo("ping");
        psi.ArgumentList.Add(host); // @expect cs/command-line-injection SAFE R-CMD-09 rule:argumentlist-non-shell
        Process.Start(psi);
        return Ok();
    }

    [HttpGet("r10")]
    public IActionResult R10([FromQuery] string host)
    {
        var psi = new ProcessStartInfo("/bin/sh");
        psi.ArgumentList.Add("/opt/tools/ping.sh");
        psi.ArgumentList.Add(host); // @expect cs/command-line-injection SAFE R-CMD-10 rule:argumentlist-shell-script-no-command-flag
        Process.Start(psi);
        return Ok();
    }

    [HttpGet("r11")]
    public IActionResult R11([FromQuery] string cmd)
    {
        var psi = new ProcessStartInfo { FileName = "cmd.exe" };
        psi.ArgumentList.Add("/c");
        psi.ArgumentList.Add(cmd); // @expect cs/command-line-injection TP R-CMD-11 rule:argumentlist-shell-initializer
        Process.Start(psi);
        return Ok();
    }

    [HttpGet("r12")]
    public IActionResult R12([FromQuery] string host)
    {
        if (!Regex.IsMatch(host, "[a-z0-9.-]+")) return BadRequest();
        Process.Start("ping", host); // @expect cs/command-line-injection TP R-CMD-12 rule:regex-unanchored
        return Ok();
    }

    [HttpGet("r13")]
    public IActionResult R13([FromQuery] string host)
    {
        if (!Regex.IsMatch(host, "^[a-z0-9 ;|&-]+$")) return BadRequest();
        Process.Start("ping", host); // @expect cs/command-line-injection TP R-CMD-13 rule:regex-class-admits-metachars
        return Ok();
    }

    [HttpGet("r14")]
    public IActionResult R14([FromQuery] string host)
    {
        var ok = Regex.IsMatch(host, "^[a-z0-9.-]+$");
        Process.Start("ping", host); // @expect cs/command-line-injection TP R-CMD-14 rule:regex-result-not-enforced
        return Ok(ok);
    }

    [HttpGet("r15")]
    public IActionResult R15([FromQuery] string host)
    {
        if (Regex.IsMatch(host, "^\\w+$")) Process.Start("ping", host); // @expect cs/command-line-injection SAFE R-CMD-15 rule:regex-word-class-positive-branch
        return Ok();
    }
}
