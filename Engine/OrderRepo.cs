using Microsoft.Data.SqlClient;

namespace GapProbe.Engine;

// E15 hop 3 of 3: controller -> OrderService -> OrderRepo.
public class OrderRepo
{
    public void Query(string name)
    {
        using var cmd = new SqlCommand("SELECT * FROM O WHERE n='" + name + "'"); // @expect cs/sql-injection TP E15 engine:three-hop-cross-file
    }
}
