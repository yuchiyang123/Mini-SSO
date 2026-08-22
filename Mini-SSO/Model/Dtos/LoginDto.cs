namespace Mini_SSO.Model.Dtos
{
    public class LoginDto
    {
        public required string UserName { get; set; }
        public required string Password { get; set; }
    }

    public class CreateUserDto
    {
        public required string UserName { get; set; }
        public required string Password { get; set; }
        public required string Email { get; set; }
    }

    public class ConfirmEmailDto
    {
        public required string UserName { get; set; }
        public required string Code { get; set; }
    }

    public class ResendConfirmationDto
    {
        public required string UserName { get; set; }
    }

    public class ForgotPasswordDto
    {
        public required string UserName { get; set; }

        // The calling frontend's own origin (e.g. https://j-learning.matthewyu.uk) —
        // the emailed reset link points back here. Validated against
        // Cors:AllowedOrigins server-side; never trusted blindly.
        public required string RedirectBaseUrl { get; set; }
    }

    public class ActivateResetPasswordDto
    {
        public required string Token { get; set; }
    }

    public class ResetPasswordDto
    {
        public required string Token { get; set; }
        public required string NewPassword { get; set; }
    }
}
