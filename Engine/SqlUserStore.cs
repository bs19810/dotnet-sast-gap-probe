using Microsoft.Data.SqlClient;

namespace GapProbe.Engine;

// E01: reached only through the IUserStore interface (DI-registered in Program.cs) -> needs virtual dispatch.
public class SqlUserStore : IUserStore
{
    public void Find(string name)
    {
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + name + "'"); // @expect cs/sql-injection TP E01 engine:di-interface-dispatch
    }
}
