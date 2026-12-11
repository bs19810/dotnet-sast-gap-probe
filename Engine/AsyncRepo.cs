using Microsoft.Data.SqlClient;

namespace GapProbe.Engine;

public class AsyncRepo
{
    public async Task FindAsync(string name)
    {
        await Task.Yield();
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + name + "'"); // @expect cs/sql-injection TP E04 engine:async-await-callee
    }
}
