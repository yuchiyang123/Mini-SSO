namespace Mini_SSO.Model.Entities
{
    public class Users
    {
        public Guid UserId { get; set; }
        public required string UserName { get; set; }
        public string? PasswordHash { get; set; }
        public required string Email { get; set; }

        // Defaults true so external (OAuth) logins and pre-existing rows never need
        // verification — the migration backfills existing rows to true too. Only
        // CreateUserAsync (password registration) explicitly sets this false.
        public bool EmailConfirmed { get; set; } = true;
        public DateTime UpdateAt { get; set; }
        public DateTime CreateAt { get; set; }
        public List<UserLogin> UserLogins { get; set; } = [];
    }
}
