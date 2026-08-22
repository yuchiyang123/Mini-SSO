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
    }

    public class ResetPasswordDto
    {
        public required string UserName { get; set; }
        public required string Code { get; set; }
        public required string NewPassword { get; set; }
    }
}
