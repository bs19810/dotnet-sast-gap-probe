using Microsoft.Data.SqlClient;

namespace GapProbe.Engine;

// E05: the controller stores into Name; Run() reads this.Name in a different method.
public class QueryHolder
{
    public string Name { get; set; }

    public void Run()
    {
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + Name + "'"); // @expect cs/sql-injection TP E05 engine:field-across-methods
    }
}

// S08: one instance gets tainted data, a DIFFERENT instance (constant) is the only one that reaches the sink.
public class SafeHolder
{
    public string Name { get; set; }

    public void RunSafe()
    {
        using var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + Name + "'"); // @expect cs/sql-injection SAFE S08 engine:object-insensitive-field
    }
}
