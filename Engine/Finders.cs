using Microsoft.Data.SqlClient;

namespace GapProbe.Engine;

// E02: called through a BaseFinder-typed field; the body lives only in the override.
public abstract class BaseFinder { public abstract void Find(string name); }

public class DerivedFinder : BaseFinder
{
    public override void Find(string name)
    {
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + name + "'"); // @expect cs/sql-injection TP E02 engine:virtual-override-dispatch
    }
}
