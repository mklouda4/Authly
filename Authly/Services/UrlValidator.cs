using Authly.Configuration;
using Microsoft.Extensions.Options;

namespace Authly.Services
{
    /// <summary>
    /// Protects login and logout redirects against open redirect attacks
    /// </summary>
    public interface IUrlValidator
    {
        /// <summary>
        /// Returns the URL when it is safe to redirect to, otherwise the dashboard
        /// </summary>
        /// <param name="returnUrl">URL from the query string or a form; may be controlled by an attacker</param>
        /// <param name="currentHost">Host (and port) of the current request</param>
        string ValidateReturnUrl(string? returnUrl, string currentHost);

        /// <summary>
        /// Checks that an absolute URL points to this server or to HTTPS on the configured domain and its subdomains
        /// </summary>
        bool IsTrustedAbsoluteUrl(string? url, string currentHost);
    }

    /// <summary>
    /// Allows local paths, the current host and the configured domain (AUTHLY_DOMAIN) including its subdomains.
    /// Forward-auth sends users back to a protected service, so absolute URLs within the domain have to work.
    /// </summary>
    public class UrlValidator(IOptions<ApplicationOptions> options) : IUrlValidator
    {
        private const string DefaultReturnUrl = "/dashboard";

        private readonly string? _domain = options.Value.Domain?.Trim().TrimStart('.');

        /// <inheritdoc />
        public string ValidateReturnUrl(string? returnUrl, string currentHost)
        {
            if (string.IsNullOrWhiteSpace(returnUrl) || HasAmbiguousCharacters(returnUrl) || returnUrl.StartsWith("//"))
            {
                return DefaultReturnUrl;
            }

            if (returnUrl.StartsWith('/'))
            {
                return returnUrl;
            }

            // "dashboard" is accepted as "/dashboard"
            if (!returnUrl.Contains("://"))
            {
                return "/" + returnUrl;
            }

            return IsTrustedAbsoluteUrl(returnUrl, currentHost) ? returnUrl : DefaultReturnUrl;
        }

        /// <inheritdoc />
        public bool IsTrustedAbsoluteUrl(string? url, string currentHost)
        {
            if (string.IsNullOrWhiteSpace(url) || HasAmbiguousCharacters(url) ||
                !Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.UserInfo.Length > 0 ||
                (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
            {
                return false;
            }

            // Behind a TLS-terminating proxy the application may see its own URL as http
            if (string.Equals(uri.Authority, currentHost, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            return uri.Scheme == Uri.UriSchemeHttps && !string.IsNullOrEmpty(_domain) &&
                (string.Equals(uri.Host, _domain, StringComparison.OrdinalIgnoreCase) ||
                 uri.Host.EndsWith("." + _domain, StringComparison.OrdinalIgnoreCase));
        }

        // Browsers drop tabs and newlines and treat "\" as "/", so "/\evil.example" would leave the site
        private static bool HasAmbiguousCharacters(string url)
        {
            var pathEnd = url.IndexOfAny(['?', '#']);
            var path = pathEnd < 0 ? url : url[..pathEnd];
            return path.Contains('\\') || url.Any(char.IsControl);
        }
    }
}
