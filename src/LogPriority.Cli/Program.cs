using LogPriority.Cli;
using LogPriority.Cli.Commands;
using LogPriority.Core;

// Entry point: parse the verb, dispatch to a command, map exceptions to exit codes.
// Expected failures (LogPriorityException) print a message only; anything else prints the stack.
try
{
    var cli = CliArgs.Parse(args, AppSettings.FromEnvironment());
    var verb = cli.Positionals.Count > 0 ? cli.Positionals[0] : null;

    if (cli.Has("version") && verb is null)
    {
        Console.WriteLine(AppInfo.Version);
        return 0;
    }

    if (verb is null || verb is "help" || (cli.Has("help") && cli.Positionals.Count == 0))
    {
        Console.WriteLine(Usage.Text);
        return verb is null ? 1 : 0;
    }

    return verb switch
    {
        "serve" => await ServeCommand.RunAsync(cli),
        "health" => await HealthCommand.RunAsync(cli),
        "assess" => AssessCommand.Run(cli),
        "report" => ReportCommand.Run(cli),
        "baseline" => BaselineCommand.Run(cli),
        "profile" => ProfileCommand.Run(cli),
        // Sign-in is a browser redirect to the running server, so these live in the UI now.
        "tenant" or "collect" => throw new LogPriorityException(
            $"`{verb}` moved to the UI: run `logpriority serve`, open http://localhost:5181 and use Add tenant / Collect."),
        _ => throw new LogPriorityException($"Unknown command '{verb}'. Run `logpriority help`."),
    };
}
catch (LogPriorityException ex)
{
    Console.Error.WriteLine($"error: {ex.Message}");
    return 1;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"unexpected error: {ex}");
    return 1;
}

internal static class Usage
{
    public const string Text = """
        logpriority — Log Source Prioritization: log source coverage and priorities

        Usage:
          logpriority serve [--data ./data] [--ui <dir>] [--samples <dir>] [--open]
          logpriority health
          logpriority --version
          logpriority assess --tenant <alias> [--baseline <dir>] [--profile <id|file>]
          logpriority report --tenant <alias> [--out <file>] [--baseline <dir>]
          logpriority baseline info [--baseline <dir>]
          logpriority profile list | check <id> | import <file>

        Adding a tenant, signing in and collecting happen in the UI (logpriority serve): sign-in is a
        browser redirect. `assess` recomputes assessment.json from the files and needs no sign-in;
        `report` writes it as a self-contained HTML report (print it from the browser for a PDF).

        Global options:
          --data <dir>   tenant data folder (default LOGPRIORITY_DATA, else ./data)
          --verbose      log HTTP calls (never tokens)

        Environment:
          LOGPRIORITY_DATA, LOGPRIORITY_LISTEN (default http://localhost:5181/), LOGPRIORITY_PUBLIC_URL,
          LOGPRIORITY_UPDATE_CHECK (true|false), LOGPRIORITY_SAMPLES, LOGPRIORITY_UI, LOGPRIORITY_BASELINE,
          LOGPRIORITY_LOG_LEVEL (info|debug)
        """;
}
