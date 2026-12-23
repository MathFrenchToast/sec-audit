using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.Data.SqlClient;
using System.Diagnostics;

namespace DemoApi.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class OrdersController : ControllerBase
    {
        [Authorize]
        [HttpGet("/api/orders/{id:int}")]
        public IActionResult GetOrder(int id)
        {
            var cmd = new SqlCommand("SELECT * FROM Orders WHERE Id = " + id);
            return Ok(cmd);
        }

        [AllowAnonymous]
        [HttpPost("/api/orders/public")]
        public IActionResult CreatePublicOrder()
        {
            Process.Start("echo", "ok");
            return Ok();
        }
    }
}
