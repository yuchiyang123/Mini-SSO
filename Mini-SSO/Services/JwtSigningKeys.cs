using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace Mini_SSO.Services
{
    /// <summary>
    /// JWT 的簽章／驗證金鑰，啟動時從設定建立一次。兩種模式：
    ///
    /// - 對稱（HS256，預設）：Jwt:Key。簽章跟驗證是同一把，所以每個要自己驗證
    ///   token 的服務都得拿到這把金鑰——任何一個服務外洩，就能偽造所有人的 token。
    /// - 非對稱（RS256，選用）：設定 Jwt:PrivateKeyPath 或 Jwt:PrivateKeyPem 後啟用。
    ///   私鑰只留在 Mini-SSO，其他服務從 /.well-known/jwks.json 拿公鑰驗證即可，
    ///   它們被入侵也簽不出 token。
    /// </summary>
    public sealed class JwtSigningKeys
    {
        // 寫在原始碼／範例檔裡、所有人都看得到的佔位值。正式環境用到這些等於沒有金鑰。
        private static readonly string[] KnownPlaceholderKeys =
        [
            "your-super-secret-key-at-least-32-chars",
            "please-change-to-a-random-32+char-secret",
            "dev-only-jwt-signing-key-do-not-use-in-production",
        ];

        private const int MinSymmetricKeyBytes = 32;
        private const int MinRsaKeyBits = 2048;

        public SigningCredentials Credentials { get; }
        public SecurityKey ValidationKey { get; }
        public string Algorithm { get; }

        /// <summary>RS256 模式下的公鑰（JWK 格式）；HS256 模式為 null。</summary>
        public JsonWebKey? PublicJwk { get; }

        private JwtSigningKeys(
            SigningCredentials credentials,
            SecurityKey validationKey,
            string algorithm,
            JsonWebKey? publicJwk
        )
        {
            Credentials = credentials;
            ValidationKey = validationKey;
            Algorithm = algorithm;
            PublicJwk = publicJwk;
        }

        /// <param name="allowInsecureKey">
        /// 只有本機開發才該是 true：允許佔位值／過短的對稱金鑰，不擋啟動。
        /// </param>
        public static JwtSigningKeys FromConfiguration(IConfiguration configuration, bool allowInsecureKey)
        {
            var privateKeyPem = ReadPrivateKeyPem(configuration);
            return privateKeyPem is null
                ? CreateSymmetric(configuration["Jwt:Key"], allowInsecureKey)
                : CreateRsa(privateKeyPem);
        }

        private static string? ReadPrivateKeyPem(IConfiguration configuration)
        {
            var path = configuration["Jwt:PrivateKeyPath"];
            if (!string.IsNullOrWhiteSpace(path))
            {
                return File.ReadAllText(path);
            }

            var pem = configuration["Jwt:PrivateKeyPem"];
            // .env／環境變數不好放多行內容，允許用字面上的 \n 代替換行。
            return string.IsNullOrWhiteSpace(pem) ? null : pem.Replace("\\n", "\n");
        }

        private static JwtSigningKeys CreateSymmetric(string? key, bool allowInsecureKey)
        {
            if (string.IsNullOrWhiteSpace(key))
            {
                throw new InvalidOperationException(
                    "Jwt:Key 未設定。請用環境變數 Jwt__Key（或 user-secrets）提供一組隨機金鑰。"
                );
            }

            var bytes = Encoding.UTF8.GetBytes(key);
            if (!allowInsecureKey)
            {
                if (KnownPlaceholderKeys.Contains(key, StringComparer.Ordinal))
                {
                    throw new InvalidOperationException(
                        "Jwt:Key 還是範例檔裡的佔位值，任何人都能用它偽造登入 token。"
                            + "請換成自己產生的隨機金鑰（例如 `openssl rand -base64 48`）。"
                    );
                }

                if (bytes.Length < MinSymmetricKeyBytes)
                {
                    throw new InvalidOperationException(
                        $"Jwt:Key 太短（{bytes.Length} bytes），HS256 至少需要 {MinSymmetricKeyBytes} bytes。"
                    );
                }
            }

            var securityKey = new SymmetricSecurityKey(bytes);
            return new JwtSigningKeys(
                new SigningCredentials(securityKey, SecurityAlgorithms.HmacSha256),
                securityKey,
                SecurityAlgorithms.HmacSha256,
                publicJwk: null
            );
        }

        private static JwtSigningKeys CreateRsa(string privateKeyPem)
        {
            var rsa = RSA.Create();
            rsa.ImportFromPem(privateKeyPem);
            if (rsa.KeySize < MinRsaKeyBits)
            {
                throw new InvalidOperationException(
                    $"Jwt 的 RSA 私鑰只有 {rsa.KeySize} bits，至少需要 {MinRsaKeyBits} bits。"
                );
            }

            // 驗證用的 key 只帶公鑰參數，確保私鑰不會經由驗證路徑或 JWKS 流出去。
            var publicKey = new RsaSecurityKey(rsa.ExportParameters(includePrivateParameters: false));
            var keyId = Base64UrlEncoder.Encode(publicKey.ComputeJwkThumbprint());
            publicKey.KeyId = keyId;

            var privateKey = new RsaSecurityKey(rsa) { KeyId = keyId };

            var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(publicKey);
            jwk.Use = "sig";
            jwk.Alg = SecurityAlgorithms.RsaSha256;

            return new JwtSigningKeys(
                new SigningCredentials(privateKey, SecurityAlgorithms.RsaSha256),
                publicKey,
                SecurityAlgorithms.RsaSha256,
                jwk
            );
        }
    }
}
