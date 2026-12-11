using GapProbe.Engine;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddScoped<IUserStore, SqlUserStore>();   // E01: interface resolved through DI
var app = builder.Build();
app.MapControllers();
app.Run();
