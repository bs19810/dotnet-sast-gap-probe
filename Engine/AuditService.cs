namespace GapProbe.Engine;

// R-LOG-11: the controller hands its logger and the user value to another class, which logs it.
public class AuditService
{
    private readonly ILogger _log;

    public AuditService(ILogger log) { _log = log; }

    public void Record(string user)
    {
        _log.LogInformation("Audit: " + user); // @expect cs/log-forging TP R-LOG-11 engine:logger-passed-cross-file
    }
}
