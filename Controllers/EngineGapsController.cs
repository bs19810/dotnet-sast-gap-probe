using System.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using GapProbe.Engine;
using GapProbe.Models;

namespace GapProbe.Controllers;

// ENGINE-gap probes. Every case routes user input to the SAME well-modelled sink (SqlCommand ctor arg #0,
// rule cs/sql-injection). Only the data-flow shape varies, so a miss (FN) or false alarm (FP) here is an
// ENGINE gap (sources / propagation / dispatch / sensitivity), not a rule (sink / barrier) gap.
// Cases whose sink sits in another file carry their @expect marker in that file (Engine/*.cs).
[ApiController]
[Route("engine")]
public class EngineGapsController : ControllerBase
{
    private readonly IUserStore _store;
    private readonly BaseFinder _finder = new DerivedFinder();
    private static string _lastName;
    private static string _fixedName = "admin";

    public EngineGapsController(IUserStore store) { _store = store; }

    // =============================== TP: must be flagged ===============================

    [HttpGet("e01")]
    public IActionResult E01([FromQuery] string name) { _store.Find(name); return Ok(); }          // -> Engine/SqlUserStore.cs (interface via DI)

    [HttpGet("e02")]
    public IActionResult E02([FromQuery] string name) { _finder.Find(name); return Ok(); }         // -> Engine/Finders.cs (abstract -> override)

    [HttpGet("e03")]
    public IActionResult E03([FromQuery] string name)
    {
        Func<string, SqlCommand> make = s =>
        {
            return new SqlCommand("SELECT * FROM U WHERE n='" + s + "'"); // @expect cs/sql-injection TP E03 engine:lambda-parameter
        };
        make(name);
        return Ok();
    }

    [HttpGet("e03b")]
    public IActionResult E03b([FromQuery] string name)
    {
        Func<SqlCommand> make = () =>
        {
            return new SqlCommand("SELECT * FROM U WHERE n='" + name + "'"); // @expect cs/sql-injection TP E03b engine:lambda-captured-variable
        };
        make();
        return Ok();
    }

    [HttpGet("e04")]
    public async Task<IActionResult> E04([FromQuery] string name) { await new AsyncRepo().FindAsync(name); return Ok(); }   // -> Engine/AsyncRepo.cs

    [HttpGet("e05")]
    public IActionResult E05([FromQuery] string name)
    {
        var h = new QueryHolder();
        h.Name = name;
        h.Run();                                                                                    // -> Engine/Holders.cs (field set here, read there)
        return Ok();
    }

    [HttpGet("e06")]
    public IActionResult E06([FromQuery] string name)
    {
        _lastName = name;
        RunLast();
        return Ok();
    }

    private static void RunLast()
    {
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + _lastName + "'"); // @expect cs/sql-injection TP E06 engine:static-field
    }

    [HttpGet("e07")]
    public IActionResult E07([FromQuery] string name)
    {
        var list = new List<string>();
        list.Add(name);
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + list[0] + "'"); // @expect cs/sql-injection TP E07 engine:list-element
        return Ok();
    }

    [HttpGet("e08")]
    public IActionResult E08([FromQuery] string name)
    {
        var map = new Dictionary<string, string>();
        map["n"] = name;
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + map["n"] + "'"); // @expect cs/sql-injection TP E08 engine:dictionary-value
        return Ok();
    }

    [HttpGet("e09")]
    public IActionResult E09([FromQuery] string name)
    {
        QueryBuilder.Build(name, out var q);
        using var cmd = new SqlCommand(q); // @expect cs/sql-injection TP E09 engine:out-parameter
        return Ok();
    }

    [HttpGet("e10")]
    public IActionResult E10([FromQuery] string name)
    {
        var sb = new StringBuilder("SELECT * FROM U WHERE n='");
        sb.Append(name).Append("'");
        using var cmd = new SqlCommand(sb.ToString()); // @expect cs/sql-injection TP E10 engine:stringbuilder
        return Ok();
    }

    [HttpGet("e11")]
    public IActionResult E11([FromQuery] string name)
    {
        var q = string.Format("SELECT * FROM U WHERE n='{0}'", name);
        using var cmd = new SqlCommand(q); // @expect cs/sql-injection TP E11 engine:string-format
        return Ok();
    }

    [HttpGet("e12")]
    public IActionResult E12([FromQuery] string name)
    {
        var q = $"SELECT * FROM U WHERE n='{name}'";
        using var cmd = new SqlCommand(q); // @expect cs/sql-injection TP E12 engine:string-interpolation
        return Ok();
    }

    [HttpGet("e13")]
    public IActionResult E13([FromQuery] string name, [FromQuery] bool flag)
    {
        var q = flag ? "SELECT * FROM U WHERE n='" + name + "'" : "SELECT 1";
        using var cmd = new SqlCommand(q); // @expect cs/sql-injection TP E13 engine:ternary-branch
        return Ok();
    }

    [HttpGet("e14")]
    public IActionResult E14([FromQuery] string name)
    {
        var n = name ?? "anon";
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + n + "'"); // @expect cs/sql-injection TP E14 engine:null-coalesce
        return Ok();
    }

    [HttpGet("e15")]
    public IActionResult E15([FromQuery] string name) { new OrderService().Lookup(name); return Ok(); }   // -> Engine/OrderService.cs -> Engine/OrderRepo.cs

    [HttpGet("e16")]
    public IActionResult E16([FromQuery] string name)
    {
        var v = Pass.Through(name);
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + v + "'"); // @expect cs/sql-injection TP E16 engine:generic-method-return
        return Ok();
    }

    [HttpGet("e17")]
    public IActionResult E17([FromQuery] string name)
    {
        var q = name.AsUserQuery();
        using var cmd = new SqlCommand(q); // @expect cs/sql-injection TP E17 engine:extension-method-return
        return Ok();
    }

    [HttpGet("e18")]
    public IActionResult E18([FromQuery] string name)
    {
        var v = new[] { name }.Select(x => x.Trim()).First();
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + v + "'"); // @expect cs/sql-injection TP E18 engine:linq-pipeline
        return Ok();
    }

    [HttpPost("e19")]
    public IActionResult E19([FromBody] NameRequest req)
    {
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + req.Name + "'"); // @expect cs/sql-injection TP E19 engine:body-model-depth1
        return Ok();
    }

    [HttpPost("e20")]
    public IActionResult E20([FromBody] OuterRequest req)
    {
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + req.Inner.Name + "'"); // @expect cs/sql-injection TP E20 engine:body-model-depth2
        return Ok();
    }

    [HttpGet("e21")]
    public IActionResult E21()
    {
        var n = Request.Headers["X-Name"].ToString();
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + n + "'"); // @expect cs/sql-injection TP E21 engine:source-request-header
        return Ok();
    }

    [HttpGet("e22")]
    public IActionResult E22()
    {
        var n = Request.Cookies["n"];
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + n + "'"); // @expect cs/sql-injection TP E22 engine:source-request-cookie
        return Ok();
    }

    [HttpPost("e23")]
    public IActionResult E23()
    {
        var n = Request.Form["n"].ToString();
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + n + "'"); // @expect cs/sql-injection TP E23 engine:source-request-form
        return Ok();
    }

    [HttpGet("e24")]
    public IActionResult E24()
    {
        var n = Request.Query["n"].ToString();
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + n + "'"); // @expect cs/sql-injection TP E24 engine:source-request-query
        return Ok();
    }

    [HttpGet("e25/{name}")]
    public IActionResult E25([FromRoute] string name)
    {
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + name + "'"); // @expect cs/sql-injection TP E25 engine:source-route-param
        return Ok();
    }

    [HttpGet("e26")]
    public IActionResult E26([FromQuery] string name)
    {
        string Wrap(string s) { return "SELECT * FROM U WHERE n='" + s + "'"; }
        using var cmd = new SqlCommand(Wrap(name)); // @expect cs/sql-injection TP E26 engine:local-function
        return Ok();
    }

    [HttpGet("e27")]
    public IActionResult E27([FromQuery] string name)
    {
        var q = string.Concat("SELECT * FROM U WHERE n='", name, "'");
        using var cmd = new SqlCommand(q); // @expect cs/sql-injection TP E27 engine:string-concat-call
        return Ok();
    }

    [HttpGet("e28")]
    public IActionResult E28([FromQuery] string name)
    {
        var n = name.Trim().ToUpperInvariant().Substring(0, 3);
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + n + "'"); // @expect cs/sql-injection TP E28 engine:string-method-chain
        return Ok();
    }

    [HttpGet("e29")]
    public IActionResult E29([FromQuery] string[] names)
    {
        var q = "SELECT * FROM U WHERE n IN ('" + string.Join("','", names) + "')";
        using var cmd = new SqlCommand(q); // @expect cs/sql-injection TP E29 engine:array-param-join
        return Ok();
    }

    // ============================ SAFE: must NOT be flagged ============================

    [HttpGet("s01")]
    public IActionResult S01([FromQuery] string name)
    {
        var q = "SELECT * FROM U WHERE n='" + name + "'";
        q = "SELECT 1";
        using var cmd = new SqlCommand(q); // @expect cs/sql-injection SAFE S01 engine:overwritten-before-sink
        return Ok(name.Length);
    }

    [HttpGet("s02")]
    public IActionResult S02([FromQuery] string id)
    {
        var n = int.Parse(id);
        using var cmd = new SqlCommand("SELECT * FROM U WHERE id=" + n); // @expect cs/sql-injection SAFE S02 engine:int-parse
        return Ok();
    }

    [HttpGet("s03")]
    public IActionResult S03([FromQuery] int id)
    {
        using var cmd = new SqlCommand("SELECT * FROM U WHERE id=" + id); // @expect cs/sql-injection SAFE S03 engine:int-parameter
        return Ok();
    }

    [HttpGet("s04")]
    public IActionResult S04([FromQuery] string id)
    {
        var g = Guid.Parse(id);
        using var cmd = new SqlCommand("SELECT * FROM U WHERE id='" + g + "'"); // @expect cs/sql-injection SAFE S04 engine:guid-parse
        return Ok();
    }

    [HttpGet("s05")]
    public IActionResult S05([FromQuery] string name)
    {
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='admin'"); // @expect cs/sql-injection SAFE S05 engine:constant-only
        return Ok(name.Length);
    }

    [HttpGet("s06")]
    public IActionResult S06([FromQuery] string color)
    {
        var c = Enum.Parse<Color>(color);
        using var cmd = new SqlCommand("SELECT * FROM U WHERE c='" + c + "'"); // @expect cs/sql-injection SAFE S06 engine:enum-parse
        return Ok();
    }

    [HttpGet("s07")]
    public IActionResult S07([FromQuery] string name)
    {
        var a = Util.Id(name);
        var b = Util.Id("SELECT 1");
        using var cmd = new SqlCommand(b); // @expect cs/sql-injection SAFE S07 engine:context-sensitive-return
        return Ok(a.Length);
    }

    [HttpGet("s08")]
    public IActionResult S08([FromQuery] string name)
    {
        var tainted = new SafeHolder { Name = name };
        var clean = new SafeHolder { Name = "admin" };
        clean.RunSafe();                                                                            // -> Engine/Holders.cs (only the clean instance runs)
        return Ok(tainted.Name.Length);
    }

    [HttpGet("s09")]
    public IActionResult S09([FromQuery] string name)
    {
        var col = name == "a" ? "colA" : "colB";
        using var cmd = new SqlCommand("SELECT " + col + " FROM U"); // @expect cs/sql-injection SAFE S09 engine:allowlist-ternary
        return Ok();
    }

    [HttpGet("s10")]
    public IActionResult S10([FromQuery] string name)
    {
        var len = name.Length;
        using var cmd = new SqlCommand("SELECT TOP " + len + " * FROM U"); // @expect cs/sql-injection SAFE S10 engine:length-int
        return Ok();
    }

    [HttpGet("s11")]
    public IActionResult S11([FromQuery] string name)
    {
        var empty = string.IsNullOrEmpty(name);
        using var cmd = new SqlCommand("SELECT * FROM U WHERE e=" + empty); // @expect cs/sql-injection SAFE S11 engine:bool-derived
        return Ok();
    }

    // ---- near-miss controls for the engine fixes (each sits next to the mechanism it could over-apply) ----

    [HttpGet("e30")]
    public IActionResult E30([FromQuery] string name, [FromQuery] bool c)
    {
        var q = "SELECT * FROM U WHERE n='" + name + "'";
        if (c) q = "SELECT 1";
        using var cmd = new SqlCommand(q); // @expect cs/sql-injection TP E30 engine:overwrite-only-on-one-branch
        return Ok();
    }

    [HttpGet("e31")]
    public IActionResult E31([FromQuery] string name)
    {
        string q = "SELECT 1";
        QueryBuilder.Build(name, out q);
        using var cmd = new SqlCommand(q); // @expect cs/sql-injection TP E31 engine:constant-then-out-argument
        return Ok();
    }

    [HttpGet("e32")]
    public IActionResult E32([FromQuery] string name)
    {
        var parts = new string[2];
        parts[0] = name;
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + parts[0] + "'"); // @expect cs/sql-injection TP E32 engine:array-element-store
        return Ok();
    }

    [HttpGet("e33")]
    public IActionResult E33([FromQuery] string name)
    {
        var names = new List<string> { name };
        names.ForEach(n => { using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + n + "'"); }); // @expect cs/sql-injection TP E33 engine:list-foreach-lambda
        return Ok();
    }

    [HttpGet("s12")]
    public IActionResult S12([FromQuery] string name)
    {
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + _fixedName + "'"); // @expect cs/sql-injection SAFE S12 engine:static-field-constant-only
        return Ok(name.Length);
    }

    [HttpGet("s13")]
    public IActionResult S13([FromQuery] string name)
    {
        var dirty = new Dictionary<string, string>();
        var clean = new Dictionary<string, string>();
        dirty["n"] = name;
        clean["n"] = "admin";
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + clean["n"] + "'"); // @expect cs/sql-injection SAFE S13 engine:other-dictionary-instance
        return Ok(dirty.Count);
    }

    [HttpGet("s14")]
    public IActionResult S14([FromQuery] string name)
    {
        Func<string, string> wrap = s => "SELECT * FROM U WHERE n='" + s + "'";
        var safe = wrap("admin");
        using var cmd = new SqlCommand(safe); // @expect cs/sql-injection SAFE S14 engine:lambda-called-with-constant
        return Ok(name.Length);
    }

    [HttpGet("s15")]
    public IActionResult S15([FromQuery] string name)
    {
        var v = new[] { "admin", "guest" }.Where(x => x != name).First();
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + v + "'"); // @expect cs/sql-injection SAFE S15 engine:linq-filter-predicate-only
        return Ok();
    }

    [HttpGet("s16")]
    public IActionResult S16([FromQuery] string name)
    {
        QueryBuilder.BuildFixed(name, out var q);
        using var cmd = new SqlCommand(q); // @expect cs/sql-injection SAFE S16 engine:out-parameter-constant
        return Ok();
    }

    [HttpGet("s17")]
    public IActionResult S17([FromQuery] string name)
    {
        string Fixed(string s) { return "SELECT 1"; }
        using var cmd = new SqlCommand(Fixed(name)); // @expect cs/sql-injection SAFE S17 engine:local-function-ignores-arg
        return Ok();
    }
}
