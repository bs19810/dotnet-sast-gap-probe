using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using GapProbe.Data;

namespace GapProbe.Controllers;

// RULE probes for cs/sql-injection: sink coverage (TP) and safe APIs / parameterisation (SAFE).
[ApiController]
[Route("sqlr")]
public class SqlRulesController : ControllerBase
{
    private static AppDb Db() => new AppDb(new DbContextOptionsBuilder<AppDb>().Options);

    [HttpGet("r01")]
    public IActionResult R01([FromQuery] string name)
    {
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + name + "'"); // @expect cs/sql-injection TP R-SQL-01 rule:sqlcommand-ctor
        return Ok();
    }

    [HttpGet("r02")]
    public IActionResult R02([FromQuery] string name)
    {
        using var cmd = new SqlCommand();
        cmd.CommandText = "SELECT * FROM U WHERE n='" + name + "'"; // @expect cs/sql-injection TP R-SQL-02 rule:commandtext-setter
        return Ok();
    }

    [HttpGet("r03")]
    public IActionResult R03([FromQuery] string name)
    {
        using var db = Db();
        var rows = db.Users.FromSqlRaw("SELECT * FROM Users WHERE Name='" + name + "'").ToList(); // @expect cs/sql-injection TP R-SQL-03 rule:ef-fromsqlraw
        return Ok(rows.Count);
    }

    [HttpGet("r04")]
    public IActionResult R04([FromQuery] string name)
    {
        using var db = Db();
        db.Database.ExecuteSqlRaw("DELETE FROM Users WHERE Name='" + name + "'"); // @expect cs/sql-injection TP R-SQL-04 rule:ef-executesqlraw
        return Ok();
    }

    [HttpGet("r05")]
    public IActionResult R05([FromQuery] string name)
    {
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n=@n");
        cmd.Parameters.AddWithValue("@n", name); // @expect cs/sql-injection SAFE R-SQL-05 rule:parameterized-addwithvalue
        return Ok();
    }

    [HttpGet("r06")]
    public IActionResult R06([FromQuery] string name)
    {
        using var db = Db();
        var rows = db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Name={name}").ToList(); // @expect cs/sql-injection SAFE R-SQL-06 rule:ef-fromsqlinterpolated
        return Ok(rows.Count);
    }

    [HttpGet("r07")]
    public IActionResult R07([FromQuery] string name)
    {
        using var db = Db();
        db.Database.ExecuteSqlRaw("DELETE FROM Users WHERE Name={0}", name); // @expect cs/sql-injection SAFE R-SQL-07 rule:ef-executesqlraw-with-params
        return Ok();
    }

    [HttpGet("r08")]
    public IActionResult R08([FromQuery] string name)
    {
        using var db = Db();
        var rows = db.Users.Where(u => u.Name == name).ToList(); // @expect cs/sql-injection SAFE R-SQL-08 rule:linq-to-entities
        return Ok(rows.Count);
    }

    [HttpGet("r09")]
    public IActionResult R09([FromQuery] string name)
    {
        using var db = Db();
        db.Database.ExecuteSqlInterpolated($"DELETE FROM Users WHERE Name={name}"); // @expect cs/sql-injection SAFE R-SQL-09 rule:ef-executesqlinterpolated
        return Ok();
    }
}
