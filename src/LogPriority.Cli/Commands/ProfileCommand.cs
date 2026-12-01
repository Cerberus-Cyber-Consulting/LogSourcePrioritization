using LogPriority.Core;
using LogPriority.Core.Baseline;
using LogPriority.Core.Model;
using LogPriority.Core.Profiles;
using LogPriority.Core.Storage;

namespace LogPriority.Cli.Commands;

/// <summary>
/// `logpriority profile list | check &lt;id&gt; | import &lt;file&gt;`: baseline profiles in &lt;data&gt;/_profiles/.
/// A profile is the user's own changes on top of the Log Baseline (CC BY 4.0), shared by every tenant
/// that selects it. `import` checks and normalises a file exactly as the UI's save does.
/// </summary>
public static class ProfileCommand
{
    public static int Run(CliArgs cli) => Run(cli, Console.Out);

    public static int Run(CliArgs cli, TextWriter output)
    {
        cli.AllowOnly("baseline");
        var sub = cli.Positionals.Count > 1 ? cli.Positionals[1] : null;
        var arg = cli.Positionals.Count > 2 ? cli.Positionals[2] : null;
        var store = new ProfileStore(cli.DataDirectory);
        BaselineSnapshot Baseline() => BaselineLoader.Load(BaselineLocator.Find(cli.Get("baseline") ?? cli.Settings.BaselineDir));

        switch (sub)
        {
            case "list":
            {
                var baseline = Baseline();
                var profiles = store.List();
                if (profiles.Count == 0)
                    output.WriteLine($"No profiles in {store.Folder}.");
                foreach (var (id, profile, error) in profiles)
                {
                    if (profile is null)
                    {
                        output.WriteLine($"{id}: cannot be read: {error}");
                        continue;
                    }
                    var drift = ProfileDrift.Check(profile, baseline).Count;
                    output.WriteLine($"{id}: {profile.Name}. {ProfileEditor.Changes(profile)}; based on {profile.BasedOn?.DataVersion ?? "?"}" +
                                     (drift > 0 ? $"; {drift} to review after a baseline change" : ""));
                }
                return 0;
            }
            case "check" when arg is not null:
            {
                var baseline = Baseline();
                var profile = store.TryRead(arg) ?? throw new LogPriorityException($"No profile '{arg}' in {store.Folder}.");
                var drift = ProfileDrift.Check(profile, baseline);
                output.WriteLine($"{profile.Name} ({profile.Id}), based on Log Baseline {profile.BasedOn?.DataVersion ?? "?"}; loaded: {baseline.Info.DataVersion}.");
                if (drift.Count == 0)
                    output.WriteLine("Nothing to review: every change still differs from the Log Baseline and none of the changed fields moved upstream.");
                foreach (var item in drift)
                    output.WriteLine($"  {item.Kind}: {item.Message}");
                return 0;
            }
            case "import" when arg is not null:
            {
                var baseline = Baseline();
                var profile = JsonStore.ReadFile<ProfileDocument>(Path.GetFullPath(arg));
                var errors = ProfileValidator.Validate(profile, profile.Id, baseline);
                if (errors.Count > 0)
                    throw new LogPriorityException($"{arg} is not a valid profile: {string.Join(" ", errors.Take(20))}");
                var saved = ProfileEditor.Normalize(profile, baseline, DateTime.UtcNow);
                store.Write(saved);
                output.WriteLine($"Saved profile '{saved.Name}' as {store.PathOf(saved.Id)}: {ProfileEditor.Changes(saved)}.");
                return 0;
            }
            default:
                throw new LogPriorityException("Use `logpriority profile list`, `logpriority profile check <id>` or `logpriority profile import <file>`.");
        }
    }

    /// <summary>--profile for assess: a profile id in the data folder, or a path to a profile file.</summary>
    public static ProfileDocument Resolve(string value, string dataDirectory)
    {
        if (File.Exists(value))
            return JsonStore.ReadFile<ProfileDocument>(Path.GetFullPath(value));
        return new ProfileStore(dataDirectory).TryRead(value)
               ?? throw new LogPriorityException($"--profile '{value}' is neither a file nor a profile id in {new ProfileStore(dataDirectory).Folder}.");
    }
}
