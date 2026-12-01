using LogPriority.Core.Baseline;
using LogPriority.Core.Operations;
using LogPriority.Core.Storage;

namespace LogPriority.Cli.Commands;

/// <summary>
/// `logpriority assess --tenant &lt;alias&gt; [--baseline &lt;dir&gt;]`: recomputes assessment.json from
/// inventory.json, applicability.json and the baseline. The same operation as the UI's assess job; no sign-in.
/// </summary>
public static class AssessCommand
{
    public static int Run(CliArgs cli) => Run(cli, Console.Out);

    public static int Run(CliArgs cli, TextWriter output)
    {
        cli.AllowOnly("tenant", "baseline", "profile");
        var alias = cli.Require("tenant");
        var baseline = BaselineLoader.Load(BaselineLocator.Find(cli.Get("baseline") ?? cli.Settings.BaselineDir),
            cli.Verbose ? output.WriteLine : null);
        var profile = cli.Get("profile") is { } p ? ProfileCommand.Resolve(p, cli.DataDirectory) : null;
        var summary = AssessOperation.Run(new JsonStore(cli.DataDirectory), alias, baseline, output.WriteLine, null, profile: profile);
        output.WriteLine(summary + ".");
        output.WriteLine($"Baseline: {baseline.AttributionLine}.");
        return 0;
    }
}
