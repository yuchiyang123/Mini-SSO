using Microsoft.AspNetCore.Identity;
using Mini_SSO.Model.Entities;
using Mini_SSO.Services;
using Serilog;

namespace Mini_SSO.Seed
{
    public class SeedUser
    {
        /// <summary>
        /// 資料庫是空的時候建立一個初始帳號。預設「不建立」——要明確設定
        /// Seed:CreateDefaultAdmin=true 並提供 Seed:AdminPassword 才會動作，
        /// 沒有任何寫死在程式裡的預設帳密。
        ///
        /// 本機開發用的 admin / admin123 放在 appsettings.Development.json，只有
        /// Development 環境會載入；其他環境給的密碼必須通過密碼政策，否則拒絕
        /// 啟動，而不是悄悄建立一個弱密碼帳號。
        /// </summary>
        public static async Task SeedUserAsync(
            AuthContext context,
            IConfiguration configuration,
            IHostEnvironment environment
        )
        {
            if (!(configuration.GetValue<bool?>("Seed:CreateDefaultAdmin") ?? false))
                return;

            if (context.Users.Any())
                return;

            var userName = configuration["Seed:AdminUserName"];
            var password = configuration["Seed:AdminPassword"];
            var email = configuration["Seed:AdminEmail"];

            if (
                string.IsNullOrWhiteSpace(userName)
                || string.IsNullOrWhiteSpace(password)
                || string.IsNullOrWhiteSpace(email)
            )
            {
                throw new InvalidOperationException(
                    "Seed:CreateDefaultAdmin 已啟用，但 Seed:AdminUserName / Seed:AdminPassword / "
                        + "Seed:AdminEmail 沒有全部設定。"
                );
            }

            if (!environment.IsDevelopment() && PasswordPolicy.Check(password, userName) is { } error)
            {
                throw new InvalidOperationException(
                    $"Seed:AdminPassword 不符合密碼政策，拒絕建立初始帳號：{error}"
                );
            }

            var now = DateTime.UtcNow;
            var hasher = new PasswordHasher<Users>();
            var user = new Users
            {
                UserName = userName,
                PasswordHash = hasher.HashPassword(null!, password),
                Email = email,
                CreateAt = now,
                UpdateAt = now,
            };

            context.Users.Add(user);
            await context.SaveChangesAsync();
            Log.Information("Seeded initial account {UserName}", userName);
        }
    }
}
