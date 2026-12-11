using Microsoft.EntityFrameworkCore;

namespace GapProbe.Data;

public class User { public int Id { get; set; } public string Name { get; set; } }

public class AppDb : DbContext
{
    public AppDb(DbContextOptions<AppDb> options) : base(options) { }
    public DbSet<User> Users => Set<User>();
}
