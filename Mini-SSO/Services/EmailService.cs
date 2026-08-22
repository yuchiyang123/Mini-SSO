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
        public Task SendEmailConfirmationAsync(string toEmail, string code) =>
            SendAsync(
                toEmail,
                "請驗證你的信箱",
                $"""
                <p>感謝你註冊，請在網站上輸入下面這組驗證碼完成信箱驗證（30 分鐘內有效）：</p>
                <p style="font-size:28px; font-weight:700; letter-spacing:0.1em;">{code}</p>
                <p>如果這不是你本人的操作，忽略這封信即可。</p>
                """
            );

        public Task SendPasswordResetAsync(string toEmail, string resetUrl) =>
            SendAsync(
                toEmail,
                "重設密碼",
                $"""
                <p>你（或其他人）要求重設這個帳號的密碼，請點擊下面的連結設定新密碼（24 小時內有效，且只能使用一次；
                點開後 5 分鐘內要完成設定，逾時要重新申請）：</p>
                <p><a href="{resetUrl}">{resetUrl}</a></p>
                <p>如果這不是你本人的操作，忽略這封信即可，你的密碼不會被更改。</p>
                """
            );

        private async Task SendAsync(string toEmail, string subject, string html)
        {
            var apiKey = configuration["Email:Resend:ApiKey"];
            var from = configuration["Email:Resend:From"];
            if (string.IsNullOrWhiteSpace(apiKey) || string.IsNullOrWhiteSpace(from))
            {
                // Not configured — log instead of throwing, so registration/reset
                // itself still succeeds in environments without email set up
                // (e.g. local dev).
                logger.LogWarning("Email:Resend not configured — skipping email to {Email}", toEmail);
                return;
            }

            var request = new HttpRequestMessage(HttpMethod.Post, "https://api.resend.com/emails")
            {
                Content = JsonContent.Create(new { from, to = toEmail, subject, html }),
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
