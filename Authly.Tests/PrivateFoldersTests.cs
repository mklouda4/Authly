using Authly.Services;
using Microsoft.Extensions.FileProviders;
using Xunit;

namespace Authly.Tests
{
    public class PrivateFoldersTests : IDisposable
    {
        private readonly string _root = Directory.CreateTempSubdirectory("authly-webroot").FullName;
        private readonly PhysicalFileProvider _physical;
        private readonly PrivateFoldersFileProvider _provider;

        public PrivateFoldersTests()
        {
            foreach (var file in new[] { "data/users.json", "keys/key.xml", "css/data/site.css", "database.txt" })
            {
                var path = Path.Combine(_root, file);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllText(path, "x");
            }

            _physical = new PhysicalFileProvider(_root);
            _provider = new PrivateFoldersFileProvider(_physical);
        }

        [Theory]
        [InlineData("/data/users.json")]
        [InlineData("//data/users.json")]
        [InlineData("///data//users.json")]
        [InlineData("/./data/users.json")]
        [InlineData("/DATA/users.json")]
        [InlineData("\\data\\users.json")]
        [InlineData("/css/../data/users.json")]
        [InlineData("//keys/key.xml")]
        public void PrivateFilesAreHidden(string path) => Assert.False(_provider.GetFileInfo(path).Exists);

        [Theory]
        [InlineData("/data")]
        [InlineData("//keys")]
        public void PrivateFoldersAreNotListed(string path) => Assert.False(_provider.GetDirectoryContents(path).Exists);

        [Theory]
        [InlineData("/css/data/site.css")]
        [InlineData("/database.txt")]
        public void OtherFilesAreServed(string path) => Assert.True(_provider.GetFileInfo(path).Exists);

        public void Dispose()
        {
            _physical.Dispose();
            Directory.Delete(_root, true);
            GC.SuppressFinalize(this);
        }
    }
}
