using System.Text;
using LogPriority.Core;
using LogPriority.Core.Baseline;
using LogPriority.Core.Operations;
using LogPriority.Core.Storage;

namespace LogPriority.Cli.Commands;

/// <summary>
/// `logpriority report --tenant &lt;alias&gt; [--out &lt;file&gt;] [--baseline &lt;dir&gt;]`: writes the tenant's
/// assessment as a self-contained HTML report (coverage, ATT&amp;CK overview, sources and tables). The same report
/// as the UI's Report button; reads files only, no sign-in.
/// </summary>
public static class ReportCommand
{
    public static int Run(CliArgs cli) => Run(cli, Console.Out, DateTime.UtcNow);

    public static int Run(CliArgs cli, TextWriter output, DateTime now)
    {
        cli.AllowOnly("tenant", "out", "baseline");
        var alias = cli.Require("tenant");
        // Only to find the ATT&CK extract for technique names: the report itself needs no baseline.
        string? baselineDirectory;
        try
        {
            baselineDirectory = BaselineLocator.Find(cli.Get("baseline") ?? cli.Settings.BaselineDir);
        }
        catch (LogPriorityException)
        {
            baselineDirectory = null;
        }

        var report = ReportOperation.Build(new JsonStore(cli.DataDirectory), alias, baselineDirectory, now);
        var path = Path.GetFullPath(cli.Get("out") ?? report.FileName);
        if (Path.GetDirectoryName(path) is { } folder)
            Directory.CreateDirectory(folder);
        File.WriteAllText(path, report.Html, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        output.WriteLine($"Wrote {path}. Open it in a browser; print it to save it as a PDF.");
        return 0;
    }
}
