using System.ComponentModel.DataAnnotations;

namespace Mini_SSO.Model.Dtos
{
    // 這裡的長度上限只是擋掉明顯不合理的輸入（例如幾 MB 的字串直接打進雜湊運算
    // 或資料庫），真正的規則（密碼政策等）在 Service 層。上限對齊資料庫欄位長度：
    // UserName 100、Email 200。

    public class LoginDto
    {
        [StringLength(100, MinimumLength = 1)]
        public required string UserName { get; set; }

        [StringLength(256, MinimumLength = 1)]
        public required string Password { get; set; }
    }

    public class CreateUserDto
    {
        // 不允許前後空白：SQL Server 比對時會忽略結尾空白，"admin " 跟 "admin"
        // 會被當成同一個帳號，存進去只會製造混淆。
        [StringLength(100, MinimumLength = 1)]
        [RegularExpression(@"^\S(.*\S)?$", ErrorMessage = "UserName must not start or end with whitespace.")]
        public required string UserName { get; set; }

        [StringLength(256, MinimumLength = 1)]
        public required string Password { get; set; }

        [EmailAddress]
        [StringLength(200, MinimumLength = 3)]
        public required string Email { get; set; }
    }

    public class ConfirmEmailDto
    {
        [StringLength(100, MinimumLength = 1)]
        public required string UserName { get; set; }

        [StringLength(16, MinimumLength = 1)]
        public required string Code { get; set; }
    }

    public class ResendConfirmationDto
    {
        [StringLength(100, MinimumLength = 1)]
        public required string UserName { get; set; }
    }

    public class ForgotPasswordDto
    {
        [StringLength(100, MinimumLength = 1)]
        public required string UserName { get; set; }

        // The calling frontend's own origin (e.g. https://j-learning.matthewyu.uk) —
        // the emailed reset link points back here. Validated against
        // Cors:AllowedOrigins server-side; never trusted blindly.
        [StringLength(500, MinimumLength = 1)]
        public required string RedirectBaseUrl { get; set; }
    }

    public class ActivateResetPasswordDto
    {
        [StringLength(256, MinimumLength = 1)]
        public required string Token { get; set; }
    }

    public class ResetPasswordDto
    {
        [StringLength(256, MinimumLength = 1)]
        public required string Token { get; set; }

        [StringLength(256, MinimumLength = 1)]
        public required string NewPassword { get; set; }
    }
}
