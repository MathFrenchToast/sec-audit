using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.Threading.Tasks;

namespace DemoApi.Controllers
{
    [Authorize]
    [ApiController]
    [Route("api/[controller]")]
    public class AdminController : ControllerBase
    {
        [HttpGet("{userId:int}")]
        public async Task<IActionResult> GetUserAsync(int userId)
        {
            await Task.Yield();
            return Ok(userId);
        }

        [HttpPost]
        public async Task<IActionResult> CreateTenantAsync()
        {
            await Task.Yield();
            return Ok();
        }

        [AllowAnonymous]
        [HttpGet("status")]
        public async Task<IActionResult> StatusAsync()
        {
            await Task.Yield();
            return Ok("ok");
        }
    }
}
