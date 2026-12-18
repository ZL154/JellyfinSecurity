using System;
using System.IO;
using MediaBrowser.Common.Configuration;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.TwoFactorAuth;

internal static class PluginManifestDiagnostic
{
    internal static void Check(IApplicationPaths paths, string assemblyFilePath, ILogger logger)
    {
        try
        {
            // Jellyfin owns the manifest in the top-level plugin directory, even for a nested DLL.
            var root = paths.PluginsPath;
            var relative = Path.GetRelativePath(root, assemblyFilePath);
            var separator = relative.IndexOf(Path.DirectorySeparatorChar);
            if (separator <= 0 || Path.IsPathRooted(relative) || relative[..separator] == "..")
            {
                return;
            }

            var manifest = Path.Combine(root, relative[..separator], "meta.json");
            if (!File.Exists(manifest))
            {
                return;
            }

            try
            {
                using var probe = File.Open(manifest, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                // The startup page shows the formatted message without the exception.
                logger.LogError(
                    "Cannot open {ManifestPath} for writing. Jellyfin writes this file while loading the plugin. " +
                    "Startup stops on Jellyfin 10.11 and 12.x if the write fails. Give the account running Jellyfin " +
                    "write access to the plugin folder or reinstall the plugin from the catalog.",
                    manifest);
            }
        }
        catch (Exception ex)
        {
            try
            {
                logger.LogDebug(ex, "Could not check write access to the plugin manifest.");
            }
            catch (Exception)
            {
                // Even a failing logger must not change whether Jellyfin loads the plugin.
            }
        }
    }
}
