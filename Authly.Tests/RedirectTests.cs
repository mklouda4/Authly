using System.Net;
using Authly.Configuration;
using Authly.Models;
using Authly.Services;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Authly.Tests
{
    public class RedirectTests
    {
        private const string Host = "auth.example.com";

        private static UrlValidator Validator(string? domain = "example.com") =>
            new(Options.Create(new ApplicationOptions { Domain = domain! }));

        [Theory]
        [InlineData("/dashboard")]
        [InlineData("/oauth/authorize?redirect_uri=https%3A%2F%2Fapp.test%2Fcb&path=C:\\x")]
        [InlineData("https://grafana.example.com/d/1?x=1")]
        [InlineData("https://example.com/")]
        [InlineData("https://GRAFANA.Example.Com:8443/")]
        [InlineData("https://auth.example.com/connect/authorize?client_id=x")]
        [InlineData("http://auth.example.com/connect/authorize?client_id=x")] // own URL seen behind a TLS-terminating proxy
        public void TrustedUrl_IsKept(string url) => Assert.Equal(url, Validator().ValidateReturnUrl(url, Host));

        [Theory]
        [InlineData(null)]
        [InlineData(" ")]
        [InlineData("https://evil.test/")]
        [InlineData("//evil.test")]
        [InlineData("/\\evil.test")]
        [InlineData("\\\\evil.test")]
        [InlineData("/\t/evil.test")]
        [InlineData("https://example.com.evil.test/")]
        [InlineData("https://evilexample.com/")]
        [InlineData("https://example.com@evil.test/")]
        [InlineData("https://evil.test\\@example.com/")]
        [InlineData("https://user@grafana.example.com/")]
        [InlineData("http://grafana.example.com/")]
        [InlineData("ftp://grafana.example.com/")]
        public void UntrustedUrl_FallsBackToDashboard(string? url) => Assert.Equal("/dashboard", Validator().ValidateReturnUrl(url, Host));

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        public void WithoutDomain_OnlyCurrentHostIsTrusted(string? domain)
        {
            Assert.Equal("/dashboard", Validator(domain).ValidateReturnUrl("https://grafana.example.com/", Host));
            Assert.Equal("https://auth.example.com/x", Validator(domain).ValidateReturnUrl("https://auth.example.com/x", Host));
        }

        private static HttpClient Client(AuthlyFactory factory) => factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = new Uri($"https://{Host}")
        });

        private static async Task<string> LocationAsync(HttpClient client, HttpRequestMessage request)
        {
            using var response = await client.SendAsync(request);
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            return response.Headers.Location!.OriginalString;
        }

        [Theory]
        [InlineData("https://evil.test/", "/login")]
        [InlineData("https://grafana.example.com/login", "https://grafana.example.com/login?state=s1")]
        [InlineData("https://app.partner.test/signed-out", "https://app.partner.test/signed-out?state=s1")] // origin of a registered client
        [InlineData("https://disabled.partner.test/", "/login")]
        [InlineData("myapp://callback", "myapp://callback?state=s1")]
        [InlineData("myapp://other", "/login")]
        public async Task EndSession_RedirectsOnlyToTrustedOrRegisteredOrigins(string target, string expected)
        {
            using var factory = new AuthlyFactory(("Application:Domain", "example.com"));
            using var client = Client(factory);
            using (var scope = factory.Services.CreateScope())
            {
                var clients = scope.ServiceProvider.GetRequiredService<IOAuthClientService>();
                _ = await clients.CreateClientAsync(NewClient("https://app.partner.test/callback", "myapp://callback"), "tests");
                var disabled = await clients.CreateClientAsync(NewClient("https://disabled.partner.test/callback"), "tests");
                disabled.Enabled = false;
                Assert.True(await clients.UpdateClientAsync(disabled));
            }

            var location = await LocationAsync(client, new HttpRequestMessage(HttpMethod.Get,
                $"/connect/endsession?state=s1&post_logout_redirect_uri={Uri.EscapeDataString(target)}"));

            Assert.Equal(expected, location);
        }

        [Theory]
        [InlineData("X-Forwarded-Uri", "/deep/path?x=1", "https://app.example.com/deep/path?x=1")] // Traefik
        [InlineData("X-Original-URI", "/deep/path?x=1", "https://app.example.com/deep/path?x=1")]  // nginx
        [InlineData("X-Forwarded-Uri", "@evil.test/", "https://app.example.com/@evil.test/")]
        [InlineData("X-Unrelated", "/x", "https://app.example.com/")]
        public async Task ForwardAuth_ReturnsToTheOriginalPage(string header, string value, string expected)
        {
            using var factory = new AuthlyFactory(("Application:Domain", "example.com"), ("Application:BaseUrl", $"https://{Host}"));
            using var client = Client(factory);
            var request = new HttpRequestMessage(HttpMethod.Get, "/api/authz/forward-auth");
            request.Headers.Add("X-Forwarded-Host", "app.example.com");
            Assert.True(request.Headers.TryAddWithoutValidation(header, value));

            Assert.Equal($"https://{Host}/login?returnUrl={Uri.EscapeDataString(expected)}", await LocationAsync(client, request));
        }

        [Fact]
        public async Task ClientSecret_MustMatchExactly()
        {
            using var factory = new AuthlyFactory();
            using var scope = factory.Services.CreateScope();
            var clients = scope.ServiceProvider.GetRequiredService<IOAuthClientService>();
            var client = await clients.CreateClientAsync(NewClient("https://app.partner.test/callback"), "tests");

            Assert.True(await clients.ValidateClientCredentialsAsync(client.ClientId, client.ClientSecret));
            Assert.False(await clients.ValidateClientCredentialsAsync(client.ClientId, client.ClientSecret + "x"));
            Assert.False(await clients.ValidateClientCredentialsAsync(client.ClientId, null));
        }

        [Fact]
        public void TotpQrCode_IsPng()
        {
            var png = Convert.FromBase64String(new QRCodeService().GenerateTotpQRCode("user@example.com", "JBSWY3DPEHPK3PXP", "Authly"));
            Assert.Equal([0x89, 0x50, 0x4E, 0x47], png.Take(4).ToArray());
        }

        private static CreateOAuthClientRequest NewClient(params string[] redirectUris) => new()
        {
            ClientName = "Test",
            RedirectUris = [.. redirectUris],
            AllowedGrantTypes = [OAuthGrantType.AuthorizationCode],
            AllowedScopes = ["openid"],
            RequirePkce = true
        };
    }
}
