using System.Net.Http.Headers;
using System.Net.Http.Json;

namespace Mini_SSO.Services
{
    /// <summary>
    /// Thin wrapper around Resend's HTTP API (https://resend.com) — no SDK needed,
    /// it's a single JSON POST. Config: Email:Resend:ApiKey / Email:Resend:From.
    /// </summary>
    public class EmailService(HttpClient httpClient, IConfiguration configuration, ILogger<EmailService> logger)
    {
        public async Task SendEmailConfirmationAsync(string toEmail, string confirmUrl)
        {
            var apiKey = configuration["Email:Resend:ApiKey"];
            var from = configuration["Email:Resend:From"];
            if (string.IsNullOrWhiteSpace(apiKey) || string.IsNullOrWhiteSpace(from))
            {
                // Not configured — log instead of throwing, so registration itself
                // still succeeds in environments without email set up (e.g. local dev).
                logger.LogWarning(
                    "Email:Resend not configured — skipping confirmation email to {Email}",
                    toEmail
                );
                return;
            }

            var request = new HttpRequestMessage(HttpMethod.Post, "https://api.resend.com/emails")
            {
                Content = JsonContent.Create(
                    new
                    {
                        from,
                        to = toEmail,
                        subject = "請驗證你的信箱",
                        html =
                            $"""
                            <p>感謝你註冊，請點擊下方連結完成信箱驗證（24 小時內有效）：</p>
                            <p><a href="{confirmUrl}">{confirmUrl}</a></p>
                            <p>如果這不是你本人的操作，忽略這封信即可。</p>
                            """,
                    }
                ),
            };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);

            var response = await httpClient.SendAsync(request);
            if (!response.IsSuccessStatusCode)
            {
                var body = await response.Content.ReadAsStringAsync();
                logger.LogError(
                    "Resend send failed ({Status}) for {Email}: {Body}",
                    response.StatusCode,
                    toEmail,
                    body
                );
            }
        }
    }
}
