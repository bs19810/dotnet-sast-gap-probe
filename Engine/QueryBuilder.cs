namespace GapProbe.Engine;

// E09: the tainted query comes back through an `out` parameter.
public static class QueryBuilder
{
    public static void Build(string name, out string query)
    {
        query = "SELECT * FROM U WHERE n='" + name + "'";
    }

    // S16: the out parameter is always a constant; the tainted argument is only checked.
    public static void BuildFixed(string name, out string query)
    {
        query = name.Length > 0 ? "SELECT 1" : "SELECT 2";
    }
}
