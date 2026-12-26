using Mini_SSO.Common.Exceptions;

namespace Mini_SSO.Services
{
    /// <summary>
    /// 密碼政策：8～128 碼、至少一個英文字母、不能是爛大街的常見密碼、不能跟帳號
    /// 一樣。只在「設定新密碼」時檢查（註冊、重設），不影響既有帳號登入。
    /// </summary>
    public static class PasswordPolicy
    {
        public const int MinLength = 8;
        public const int MaxLength = 128;

        // 長度夠、也有英文字母，但在每一份外洩密碼排行榜上都名列前茅的那幾個。
        // 不是完整的黑名單，只是把最常被拿來第一輪猜的擋掉。比對時不分大小寫。
        private static readonly HashSet<string> CommonPasswords = new(StringComparer.OrdinalIgnoreCase)
        {
            "password",
            "password1",
            "password12",
            "password123",
            "password1234",
            "passw0rd",
            "p@ssw0rd",
            "p@ssword",
            "p@ssw0rd1",
            "p@ssw0rd123",
            "qwertyui",
            "qwertyuiop",
            "qwerty123",
            "qwerty1234",
            "1q2w3e4r",
            "1q2w3e4r5t",
            "1qaz2wsx",
            "1qaz2wsx3edc",
            "zaq12wsx",
            "asdfghjk",
            "asdfghjkl",
            "asdf1234",
            "zxcvbnm1",
            "abc12345",
            "abc123456",
            "abcd1234",
            "abcdefgh",
            "a1234567",
            "a12345678",
            "aa123456",
            "admin123",
            "admin1234",
            "admin12345",
            "administrator",
            "root1234",
            "test1234",
            "user1234",
            "guest1234",
            "welcome1",
            "welcome123",
            "letmein1",
            "letmein123",
            "iloveyou",
            "iloveyou1",
            "sunshine",
            "sunshine1",
            "princess",
            "princess1",
            "football",
            "football1",
            "baseball",
            "superman",
            "trustno1",
            "starwars",
            "computer",
            "changeme",
            "changeme123",
            "default123",
            "secret123",
            "master123",
            "dragon123",
            "monkey123",
            "woaini520",
            "woaini1314",
            "5201314a",
            "a5201314",
        };

        /// <summary>回傳不符合政策的原因；符合則回傳 null。</summary>
        public static string? Check(string password, string? userName = null)
        {
            if (password.Length < MinLength || password.Length > MaxLength)
            {
                return $"Password must be {MinLength}-{MaxLength} characters long.";
            }

            if (!password.Any(c => c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z')))
            {
                return "Password must include at least one letter.";
            }

            if (CommonPasswords.Contains(password))
            {
                return "This password is too common. Please choose a different one.";
            }

            if (
                !string.IsNullOrWhiteSpace(userName)
                && string.Equals(password, userName.Trim(), StringComparison.OrdinalIgnoreCase)
            )
            {
                return "Password must not be the same as the username.";
            }

            return null;
        }

        public static void Ensure(string password, string? userName = null)
        {
            if (Check(password, userName) is { } error)
            {
                throw new DomainValidationException(
                    new Dictionary<string, string[]> { ["Password"] = [error] }
                );
            }
        }
    }
}
