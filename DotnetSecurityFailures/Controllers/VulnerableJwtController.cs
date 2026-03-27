using Microsoft.AspNetCore.Mvc;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace DotnetSecurityFailures.Controllers;

[ApiController]
[Route("api/jwt")]
[IgnoreAntiforgeryToken] // INTENTIONALLY VULNERABLE: Demo controller bypasses CSRF protection
public class VulnerableJwtController : ControllerBase
{
    // Demo signing key — in production this must come from secure configuration (e.g. IConfiguration)
    private static readonly byte[] _signingKey = Encoding.UTF8.GetBytes("demo-secret-key-for-jwt-signing-minimum-32-bytes");

    [HttpPost("validate")]
    public IActionResult ValidateToken([FromBody] JwtValidationRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Token))
        {
            return BadRequest(new { error = "Token is required" });
        }

        try
        {
            var parts = request.Token.Split('.');

            // JWT must have exactly three parts: header.payload.signature
            if (parts.Length != 3)
            {
                return Unauthorized(new { error = "Invalid JWT: must have exactly three parts (header.payload.signature)" });
            }

            // Decode header to check algorithm before anything else
            var headerJson = Encoding.UTF8.GetString(Convert.FromBase64String(FromBase64Url(parts[0])));
            var header = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(headerJson);

            // Reject 'none' algorithm — it bypasses signature verification entirely
            if (header != null && header.TryGetValue("alg", out var algElement))
            {
                var alg = algElement.GetString();
                if (string.IsNullOrEmpty(alg) || alg.Equals("none", StringComparison.OrdinalIgnoreCase))
                {
                    return Unauthorized(new { error = "Invalid JWT: 'none' algorithm is not permitted" });
                }
            }

            // Verify HMAC-SHA256 signature before decoding the payload
            var signingInput = Encoding.UTF8.GetBytes($"{parts[0]}.{parts[1]}");
            byte[] providedSignature;
            try
            {
                providedSignature = Convert.FromBase64String(FromBase64Url(parts[2]));
            }
            catch (FormatException)
            {
                return Unauthorized(new { error = "Invalid JWT: malformed signature encoding" });
            }

            using var hmac = new HMACSHA256(_signingKey);
            var expectedSignature = hmac.ComputeHash(signingInput);

            // codeql[CWE-347] - signature is verified using HMACSHA256 with a known key; FixedTimeEquals prevents timing attacks
            if (!CryptographicOperations.FixedTimeEquals(expectedSignature, providedSignature))
            {
                return Unauthorized(new { error = "Invalid JWT: signature verification failed" });
            }

            // Payload is only decoded after the signature is confirmed valid
            var payloadJson = Encoding.UTF8.GetString(Convert.FromBase64String(FromBase64Url(parts[1])));

            return Ok(new
            {
                valid = true,
                message = "Token signature verified successfully",
                payload = payloadJson
            });
        }
        catch (Exception ex)
        {
            return BadRequest(new { error = ex.Message });
        }
    }

    /// <summary>Converts a base64url-encoded string to standard base64 with padding.</summary>
    private static string FromBase64Url(string base64Url)
    {
        var standard = base64Url.Replace('-', '+').Replace('_', '/');
        return standard.Length % 4 switch
        {
            2 => standard + "==",
            3 => standard + "=",
            _ => standard
        };
    }
}

public class JwtValidationRequest
{
    public string Token { get; set; } = "";
}
