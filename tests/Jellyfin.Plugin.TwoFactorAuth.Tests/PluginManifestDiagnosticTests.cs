using System.Runtime.Loader;
using MediaBrowser.Common;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Model.Serialization;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

public sealed class PluginManifestDiagnosticTests : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory();
    private readonly ILogger _logger = Substitute.For<ILogger>();

    private string Plugins => Path.Combine(_root.FullName, "plugins");

    [NonRootTheory]
    [InlineData("TwoFactorAuth", false)]
    [InlineData("Jellyfin Security_2.8.1.1", true)]
    public void ReadOnlyManifestReportsTheHostManifestOnce(string folder, bool nested)
    {
        var install = Path.Combine(Plugins, folder);
        var manifest = CreateManifest(install);
        File.SetAttributes(manifest, FileAttributes.ReadOnly);
        try
        {
            var assemblyDirectory = nested ? Path.Combine(install, "TwoFactorAuth") : install;
            if (nested)
            {
                CreateManifest(assemblyDirectory);
            }

            LoadPlugin(assemblyDirectory);
            var entry = Assert.Single(Entries());
            Assert.Equal(LogLevel.Error, entry.Level);
            Assert.Contains(manifest, entry.Message);
            Assert.Contains("10.11", entry.Message);
            Assert.Contains("12.x", entry.Message);
            Assert.Contains("catalog", entry.Message);
        }
        finally
        {
            File.SetAttributes(manifest, FileAttributes.Normal);
        }
    }

    [Fact]
    public void WritableManifestIsUnchangedAndSilent()
    {
        var install = Path.Combine(Plugins, "TwoFactorAuth");
        var manifest = CreateManifest(install);
        File.SetLastWriteTimeUtc(manifest, DateTime.UtcNow.AddDays(-2));
        var timestamp = File.GetLastWriteTimeUtc(manifest);
        var bytes = File.ReadAllBytes(manifest);

        LoadPlugin(install);

        Assert.Empty(Entries());
        Assert.Equal(bytes.LongLength, new FileInfo(manifest).Length);
        Assert.Equal(bytes, File.ReadAllBytes(manifest));
        Assert.Equal(timestamp, File.GetLastWriteTimeUtc(manifest));
        using var exclusive = File.Open(manifest, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
    }

    [Fact]
    public void MissingManifestIsNotCreated()
    {
        var install = Path.Combine(Plugins, "TwoFactorAuth");
        LoadPlugin(install);
        Assert.Empty(Entries());
        Assert.False(File.Exists(Path.Combine(install, "meta.json")));
    }

    [Fact]
    public void SiblingWithTheSamePrefixIsIgnored()
    {
        var sibling = Plugins + "-old";
        var manifest = CreateManifest(sibling);
        using var exclusive = File.Open(manifest, FileMode.Open, FileAccess.Read, FileShare.None);
        LoadPlugin(sibling);
        Assert.Empty(Entries());
    }

    [Fact]
    public void SharingViolationIsReportedWithoutInterruptingConstruction()
    {
        var install = Path.Combine(Plugins, "TwoFactorAuth");
        var manifest = CreateManifest(install);
        using var exclusive = File.Open(manifest, FileMode.Open, FileAccess.Read, FileShare.None);
        LoadPlugin(install);
        var entry = Assert.Single(Entries());
        Assert.Equal(LogLevel.Error, entry.Level);
        Assert.Contains(manifest, entry.Message);
    }

    public void Dispose() => _root.Delete(recursive: true);

    private static string CreateManifest(string directory)
    {
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "meta.json");
        File.WriteAllText(path, """{"version":"2.8.1.1"}""");
        return path;
    }

    private IEnumerable<(LogLevel Level, string Message)> Entries() =>
        _logger.ReceivedCalls()
            .Where(call => call.GetMethodInfo().Name == nameof(ILogger.Log))
            .Select(call => call.GetArguments())
            .Select(args => ((LogLevel)args[0]!, args[2]!.ToString()!));

    private void LoadPlugin(string directory)
    {
        // BasePlugin uses the actual assembly location. Isolate both that path and Plugin.Instance.
        Directory.CreateDirectory(directory);
        var source = typeof(Plugin).Assembly.Location;
        var copy = Path.Combine(directory, Path.GetFileName(source));
        File.Copy(source, copy);
        var context = new AssemblyLoadContext(null, isCollectible: true);
        try
        {
            var plugin = context.LoadFromAssemblyPath(copy).GetType(typeof(Plugin).FullName!, throwOnError: true)!;
            var paths = Substitute.For<IApplicationPaths>();
            paths.PluginsPath.Returns(Plugins);
            var factory = Substitute.For<ILoggerFactory>();
            factory.CreateLogger(Arg.Any<string>()).Returns(_logger);
            var logger = Activator.CreateInstance(typeof(Logger<>).MakeGenericType(plugin), factory);
            Activator.CreateInstance(plugin, paths, Substitute.For<IXmlSerializer>(), Substitute.For<IApplicationHost>(), logger);
        }
        finally
        {
            context.Unload();
        }
    }

    private sealed class NonRootTheoryAttribute : TheoryAttribute
    {
        public NonRootTheoryAttribute()
        {
            if (!OperatingSystem.IsWindows() && Environment.UserName == "root")
            {
                Skip = "Root can bypass read-only file permissions. Run as a non-root user.";
            }
        }
    }
}
