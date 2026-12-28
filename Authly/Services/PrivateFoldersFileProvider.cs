using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Primitives;

namespace Authly.Services
{
    /// <summary>
    /// Web root without the data (database, users.json) and keys (Data Protection) folders.
    /// The check runs on the path that is really opened, so "//data/users.json" and similar spellings are hidden too.
    /// </summary>
    public class PrivateFoldersFileProvider(IFileProvider inner) : IFileProvider
    {
        private static readonly string[] PrivateFolders = ["data", "keys"];

        /// <inheritdoc />
        public IFileInfo GetFileInfo(string subpath) =>
            IsPrivate(subpath) ? new NotFoundFileInfo(subpath) : inner.GetFileInfo(subpath);

        /// <inheritdoc />
        public IDirectoryContents GetDirectoryContents(string subpath) =>
            IsPrivate(subpath) ? NotFoundDirectoryContents.Singleton : inner.GetDirectoryContents(subpath);

        /// <inheritdoc />
        public IChangeToken Watch(string filter) => inner.Watch(filter);

        private static bool IsPrivate(string subpath)
        {
            var segments = subpath.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(s => s != ".")
                .ToArray();

            // ".." never appears in a normal request, so it is refused instead of resolved
            return segments.Contains("..") ||
                (segments.Length > 0 && PrivateFolders.Contains(segments[0].TrimEnd('.', ' '), StringComparer.OrdinalIgnoreCase));
        }
    }
}
