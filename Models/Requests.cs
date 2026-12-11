namespace GapProbe.Models;

public class NameRequest { public string Name { get; set; } }
public class InnerRequest { public string Name { get; set; } }
public class OuterRequest { public InnerRequest Inner { get; set; } }
public enum Color { Red, Green, Blue }
