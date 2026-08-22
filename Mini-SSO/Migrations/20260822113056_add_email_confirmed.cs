using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Mini_SSO.Migrations
{
    /// <inheritdoc />
    public partial class add_email_confirmed : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // Backfill existing rows (including Todo's already-registered users) as
            // confirmed — this feature only applies to accounts created from here on.
            migrationBuilder.AddColumn<bool>(
                name: "EmailConfirmed",
                table: "Users",
                type: "bit",
                nullable: false,
                defaultValue: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "EmailConfirmed",
                table: "Users");
        }
    }
}
