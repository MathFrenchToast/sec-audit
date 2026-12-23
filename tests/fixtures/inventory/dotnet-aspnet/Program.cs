var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/api/invoices/{invoiceId:guid}", GetInvoice).RequireAuthorization();
app.MapDelete("/api/health", CheckHealth).AllowAnonymous();
app.Run();
