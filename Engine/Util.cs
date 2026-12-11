namespace GapProbe.Engine;

public static class Util
{
    // S07: called once with tainted and once with constant input; only the constant result reaches the sink.
    public static string Id(string s) { return s; }
}

public static class Pass
{
    // E16: generic identity.
    public static T Through<T>(T value) { return value; }
}

public static class SqlExt
{
    // E17: extension method that builds the query.
    public static string AsUserQuery(this string s) { return "SELECT * FROM U WHERE n='" + s + "'"; }
}
