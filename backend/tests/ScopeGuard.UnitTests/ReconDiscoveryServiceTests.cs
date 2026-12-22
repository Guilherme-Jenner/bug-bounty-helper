using ScopeGuard.Infrastructure.Recon;

namespace ScopeGuard.UnitTests;

public sealed class ReconDiscoveryServiceTests
{
    [Fact]
    public void ParseRobotsTxt_ExtractsAllowDisallowAndSitemapUrls()
    {
        string robots = """
        User-agent: *
        Disallow: /admin/
        Allow: /api/v1/public
        Sitemap: https://example.com/sitemap.xml
        """;

        var urls = ReconDiscoveryService.ParseRobotsTxt("https://example.com", robots);

        Assert.Contains("https://example.com/admin/", urls);
        Assert.Contains("https://example.com/api/v1/public", urls);
        Assert.Contains("https://example.com/sitemap.xml", urls);
    }

    [Fact]
    public void ParseSitemapXml_ExtractsLocUrls()
    {
        string xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <url><loc>https://example.com/blog/post-1</loc></url>
          <url><loc>https://example.com/docs/api</loc></url>
        </urlset>
        """;

        var urls = ReconDiscoveryService.ParseSitemapXml(xml);

        Assert.Equal(2, urls.Count);
        Assert.Contains("https://example.com/blog/post-1", urls);
        Assert.Contains("https://example.com/docs/api", urls);
    }

    [Fact]
    public void ExtractLinksFromHtml_ResolvesRelativeAndApiPaths()
    {
        string html = """
        <html>
          <script src="/assets/app.js"></script>
          <a href="/login">Login</a>
          <script>fetch("/api/v2/users")</script>
        </html>
        """;

        var urls = ReconDiscoveryService.ExtractLinksFromHtml(new Uri("https://example.com/"), html);

        Assert.Contains("https://example.com/assets/app.js", urls);
        Assert.Contains("https://example.com/login", urls);
        Assert.Contains("https://example.com/api/v2/users", urls);
    }
}
