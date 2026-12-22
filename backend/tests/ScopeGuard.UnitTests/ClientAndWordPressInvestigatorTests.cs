using ScopeGuard.Infrastructure.Investigators;

namespace ScopeGuard.UnitTests;

public sealed class ClientAndWordPressInvestigatorTests
{
    [Fact]
    public void AnalyzeWordPressHtml_DetectsCoreVersionPluginsAndThemes()
    {
        string html = """
        <!DOCTYPE html>
        <html>
        <head>
          <meta name="generator" content="WordPress 6.5.2" />
          <link rel="stylesheet" href="https://blog.example.com/wp-content/themes/astra/style.css?ver=4.6.1" />
          <script src="https://blog.example.com/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.9.3"></script>
          <script src="https://blog.example.com/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
        </head>
        <body></body>
        </html>
        """;

        var result = ClientAndWordPressInvestigator.AnalyzeWordPressHtml(html);

        Assert.True(result.IsWordPress);
        Assert.Equal("6.5.2", result.CoreVersion);
        Assert.Contains("contact-form-7@5.9.3", result.Plugins);
        Assert.Contains("astra@4.6.1", result.Themes);
    }

    [Fact]
    public void AnalyzeWordPressHtml_NonWordPressHtml_ReturnsFalse()
    {
        string html = "<html><body><div id='app'>Hello Angular</div></body></html>";

        var result = ClientAndWordPressInvestigator.AnalyzeWordPressHtml(html);

        Assert.False(result.IsWordPress);
        Assert.Null(result.CoreVersion);
        Assert.Empty(result.Plugins);
    }
}
