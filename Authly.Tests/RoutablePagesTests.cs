using System.Reflection;
using Authly.Components;
using Microsoft.AspNetCore.Components;
using Xunit;

namespace Authly.Tests
{
    /// <summary>
    /// The router does not check roles, so every routable component is reachable without signing in.
    /// Administration tabs must only be rendered by the dashboard, which checks the user first.
    /// </summary>
    public class RoutablePagesTests
    {
        [Fact]
        public void OnlyKnownPagesAreRoutable()
        {
            var routes = typeof(App).Assembly.GetTypes()
                .SelectMany(t => t.GetCustomAttributes<RouteAttribute>(false))
                .Select(r => r.Template)
                .Order(StringComparer.Ordinal)
                .ToArray();

            Assert.Equal(["/", "/Error", "/dashboard", "/login", "/logout"], routes);
        }
    }
}
