using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Threading.Channels;

namespace Mini_SSO.Services
{
    public sealed record EmailMessage(string To, string Subject, string Html);

    /// <summary>
    /// 待寄信件的佇列。請求執行緒只負責把信丟進來就回應，真正呼叫寄信 API 的是
    /// 背景的 EmailSenderWorker。
    ///
    /// 這樣做的主要原因是安全而不是效能：/forgot-password、/resend-confirmation
    /// 對外一律回 200，不透露帳號存不存在；但如果「帳號存在」那條路要同步等一個
    /// 對外的 HTTP 呼叫、「不存在」那條路立刻回來，光量回應時間就分得出來。
    /// </summary>
    public sealed class EmailQueue
    {
        private readonly Channel<EmailMessage> channel = Channel.CreateBounded<EmailMessage>(
            new BoundedChannelOptions(500)
            {
                // 塞滿就丟掉新的，不要讓請求卡在這裡等——寄信服務掛掉時，
                // 註冊／忘記密碼端點不該跟著一起掛。
                FullMode = BoundedChannelFullMode.DropWrite,
                SingleReader = true,
            }
        );

        public ChannelReader<EmailMessage> Reader => channel.Reader;

        public bool TryEnqueue(EmailMessage message) => channel.Writer.TryWrite(message);
    }

    /// <summary>
    /// 組信件內容並排進佇列。Config: Email:Resend:ApiKey / Email:Resend:From。
    /// </summary>
    public class EmailService(EmailQueue queue, IConfiguration configuration, ILogger<EmailService> logger)
    {
        public Task SendEmailConfirmationAsync(string toEmail, string code) =>
            EnqueueAsync(
                toEmail,
                "請驗證你的信箱",
                $"""
                <p>感謝你註冊，請在網站上輸入下面這組驗證碼完成信箱驗證（30 分鐘內有效）：</p>
                <p style="font-size:28px; font-weight:700; letter-spacing:0.1em;">{code}</p>
                <p>如果這不是你本人的操作，忽略這封信即可。</p>
                """
            );

        public Task SendPasswordResetAsync(string toEmail, string resetUrl) =>
            EnqueueAsync(
                toEmail,
                "重設密碼",
                $"""
                <p>你（或其他人）要求重設這個帳號的密碼，請點擊下面的連結設定新密碼（24 小時內有效，且只能使用一次；
                點開後 5 分鐘內要完成設定，逾時要重新申請）：</p>
                <p><a href="{resetUrl}">{resetUrl}</a></p>
                <p>如果這不是你本人的操作，忽略這封信即可，你的密碼不會被更改。</p>
                """
            );

        private Task EnqueueAsync(string toEmail, string subject, string html)
        {
            if (!EmailSenderWorker.IsConfigured(configuration))
            {
                // Not configured — log instead of throwing, so registration/reset
                // itself still succeeds in environments without email set up
                // (e.g. local dev).
                logger.LogWarning(
                    "Email:Resend not configured — skipping email to {Email}",
                    MaskEmail(toEmail)
                );
                return Task.CompletedTask;
            }

            if (!queue.TryEnqueue(new EmailMessage(toEmail, subject, html)))
            {
                logger.LogError("Email queue is full — dropped email to {Email}", MaskEmail(toEmail));
            }

            return Task.CompletedTask;
        }

        /// <summary>log 裡不留完整信箱：a***@example.com。</summary>
        public static string MaskEmail(string email)
        {
            var at = email.IndexOf('@');
            return at <= 0 ? "***" : $"{email[0]}***{email[at..]}";
        }
    }

    /// <summary>
    /// 背景寄信：從 EmailQueue 一封一封拿出來，呼叫 Resend 的 HTTP API
    /// （https://resend.com，就是一個 JSON POST，不需要 SDK）。
    /// </summary>
    public sealed class EmailSenderWorker(
        EmailQueue queue,
        IHttpClientFactory httpClientFactory,
        IConfiguration configuration,
        ILogger<EmailSenderWorker> logger
    ) : BackgroundService
    {
        public static bool IsConfigured(IConfiguration configuration) =>
            !string.IsNullOrWhiteSpace(configuration["Email:Resend:ApiKey"])
            && !string.IsNullOrWhiteSpace(configuration["Email:Resend:From"]);

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            await foreach (var message in queue.Reader.ReadAllAsync(stoppingToken))
            {
                try
                {
                    await SendAsync(message, stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    // 一封寄失敗不能讓整個背景工作停掉，後面的信還要寄。
                    logger.LogError(
                        ex,
                        "Failed to send email to {Email}",
                        EmailService.MaskEmail(message.To)
                    );
                }
            }
        }

        private async Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
        {
            var apiKey = configuration["Email:Resend:ApiKey"];
            var from = configuration["Email:Resend:From"];

            using var request = new HttpRequestMessage(HttpMethod.Post, "https://api.resend.com/emails")
            {
                Content = JsonContent.Create(
                    new
                    {
                        from,
                        to = message.To,
                        subject = message.Subject,
                        html = message.Html,
                    }
                ),
            };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);

            using var client = httpClientFactory.CreateClient(nameof(EmailSenderWorker));
            client.Timeout = TimeSpan.FromSeconds(15);

            using var response = await client.SendAsync(request, cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                var body = await response.Content.ReadAsStringAsync(cancellationToken);
                logger.LogError(
                    "Resend send failed ({Status}) for {Email}: {Body}",
                    response.StatusCode,
                    EmailService.MaskEmail(message.To),
                    body
                );
            }
        }
    }
}
