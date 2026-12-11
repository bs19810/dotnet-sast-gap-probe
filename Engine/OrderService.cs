namespace GapProbe.Engine;

// E15 hop 2 of 3.
public class OrderService
{
    private readonly OrderRepo _repo = new OrderRepo();

    public void Lookup(string name) { _repo.Query(name); }
}
