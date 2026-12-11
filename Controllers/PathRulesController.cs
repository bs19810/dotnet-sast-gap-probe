using Microsoft.AspNetCore.Mvc;

namespace GapProbe.Controllers;

// RULE probes for cs/path-injection.
[ApiController]
[Route("pathr")]
public class PathRulesController : ControllerBase
{
    private const string Root = "/srv/files/";

    [HttpGet("r01")]
    public IActionResult R01([FromQuery] string name)
    {
        var text = System.IO.File.ReadAllText(Path.Combine(Root, name)); // @expect cs/path-injection TP R-PATH-01 rule:file-read-path-combine
        return Ok(text);
    }

    [HttpGet("r02")]
    public IActionResult R02([FromQuery] string dir)
    {
        var files = Directory.GetFiles(dir); // @expect cs/path-injection TP R-PATH-02 rule:directory-getfiles
        return Ok(files);
    }

    [HttpGet("r03")]
    public IActionResult R03([FromQuery] string name)
    {
        System.IO.File.Delete(Root + name); // @expect cs/path-injection TP R-PATH-03 rule:file-delete
        return Ok();
    }

    [HttpGet("r04")]
    public IActionResult R04([FromQuery] string name)
    {
        using var w = new StreamWriter(Root + name); // @expect cs/path-injection TP R-PATH-04 rule:streamwriter-ctor
        return Ok();
    }

    [HttpGet("r05")]
    public IActionResult R05([FromQuery] string name)
    {
        if (!name.EndsWith(".txt")) return BadRequest();
        var text = System.IO.File.ReadAllText(Root + name); // @expect cs/path-injection TP R-PATH-05 rule:weak-endswith-guard
        return Ok(text);
    }

    [HttpGet("r06")]
    public IActionResult R06([FromQuery] string name)
    {
        var safe = Path.GetFileName(name);
        var text = System.IO.File.ReadAllText(Path.Combine(Root, safe)); // @expect cs/path-injection SAFE R-PATH-06 rule:getfilename-sanitizer
        return Ok(text);
    }

    [HttpGet("r07")]
    public IActionResult R07([FromQuery] string name)
    {
        var full = Path.GetFullPath(Path.Combine(Root, name));
        if (!full.StartsWith(Root)) return BadRequest();
        var text = System.IO.File.ReadAllText(full); // @expect cs/path-injection SAFE R-PATH-07 rule:containment-guard-enforced
        return Ok(text);
    }

    [HttpGet("r08")]
    public IActionResult R08([FromQuery] string name)
    {
        var full = Path.GetFullPath(Path.Combine(Root, name));
        var inside = full.StartsWith(Root);
        var text = System.IO.File.ReadAllText(full); // @expect cs/path-injection TP R-PATH-08 rule:containment-guard-not-enforced
        return Ok(new { inside, text });
    }

    [HttpGet("r09")]
    public IActionResult R09([FromQuery] string name)
    {
        return PhysicalFile(Root + name, "text/plain"); // @expect cs/path-injection TP R-PATH-09 rule:controller-physicalfile
    }

    [HttpGet("r10")]
    public IActionResult R10([FromQuery] string name)
    {
        using var s = System.IO.File.OpenRead(Root + name); // @expect cs/path-injection TP R-PATH-10 rule:file-openread
        return Ok(s.Length);
    }

    [HttpGet("r11")]
    public IActionResult R11([FromQuery] int id)
    {
        var text = System.IO.File.ReadAllText(Root + id + ".txt"); // @expect cs/path-injection SAFE R-PATH-11 rule:int-parameter
        return Ok(text);
    }

    [HttpGet("r12")]
    public IActionResult R12([FromQuery] string name)
    {
        if (name.Contains("..") || name.Contains('/') || name.Contains('\\')) return BadRequest();
        var text = System.IO.File.ReadAllText(Root + name); // @expect cs/path-injection SAFE R-PATH-12 rule:separator-reject-guard
        return Ok(text);
    }

    // ---- near-miss controls for R-PATH-09 ----

    [HttpGet("r13")]
    public IActionResult R13([FromQuery] string name)
    {
        return new PhysicalFileResult(Root + name, "text/plain"); // @expect cs/path-injection TP R-PATH-13 rule:physicalfileresult-ctor
    }

    [HttpGet("r14")]
    public IActionResult R14([FromQuery] string name)
    {
        return PhysicalFile(Path.Combine(Root, Path.GetFileName(name)), "text/plain"); // @expect cs/path-injection SAFE R-PATH-14 rule:physicalfile-getfilename
    }

    [HttpGet("r15")]
    public IActionResult R15([FromQuery] string name)
    {
        return File(name, "text/plain"); // @expect cs/path-injection SAFE R-PATH-15 rule:controller-file-virtual-path
    }
}
