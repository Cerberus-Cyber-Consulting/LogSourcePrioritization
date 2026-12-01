using LogPriority.Core.Auth;
using LogPriority.Core.Baseline;
using LogPriority.Core.Operations;
using LogPriority.Core.Storage;

namespace LogPriority.Core.Jobs;

/// <summary>Body of POST /api/tenants/{alias}/jobs.</summary>
/// <param name="Kind">collect | assess | refresh (collect then assess)</param>
/// <param name="SaveRaw">collect: save every response body under data/&lt;alias&gt;/raw/.</param>
/// <param name="FreshSignIn">Newly issued tokens ("Sign in again"), e.g. right after activating a PIM role.</param>
public sealed record JobRequest(string Kind, bool SaveRaw = false, bool FreshSignIn = false);

/// <summary>Turns a job request into the engine operation it runs. Same operations as the CLI verbs.</summary>
public static class JobRequests
{
    /// <summary>Read the tenant → inventory.json. Needs the sign-in.</summary>
    public const string Collect = "collect";

    /// <summary>Recompute assessment.json from the files. No sign-in; the UI starts it after saving applicability.</summary>
    public const string Assess = "assess";

    /// <summary>collect, then assess.</summary>
    public const string Refresh = "refresh";

    public static readonly IReadOnlyList<string> Kinds = new[] { Collect, Assess, Refresh };

    public static Func<Action<string>, IProgress<JobStage>, CancellationToken, Task<string>> Work(
        JsonStore store, TokenStore tokens, string alias, JobRequest request, BaselineSnapshot? baseline)
    {
        // Collect needs the baseline (which tables to probe, which are Defender XDR-native) and assess compares
        // with it; serve loads it at startup.
        BaselineSnapshot Baseline() =>
            baseline ?? throw new LogPriorityException("The Log Baseline is not loaded, so nothing can be collected or assessed.") { HttpStatus = 503 };
        CollectOptions Options() => new(Baseline(), SaveRaw: request.SaveRaw, FreshSignIn: request.FreshSignIn);

        switch (request.Kind)
        {
            case Collect:
                return (log, stages, token) => CollectOperation.RunAsync(store, tokens, alias, Options(), log, stages, null, token);

            case Assess:
                return (log, stages, _) => Task.FromResult(AssessOperation.Run(store, alias, Baseline(), log, stages));

            case Refresh:
                return async (log, stages, token) =>
                {
                    // Announce the assessment too, so the whole list shows from the start.
                    CollectStages.Announce(stages);
                    stages.Report(new JobStage(AssessStages.Assessment, StageStates.Pending));
                    var collected = await CollectOperation.RunAsync(store, tokens, alias, Options(), log, stages, null, token);
                    token.ThrowIfCancellationRequested();
                    log("");
                    log("assessing the collected inventory...");
                    // The collected file is written already: a failing assessment fails its stage, not the job.
                    try
                    {
                        return $"{collected}. {AssessOperation.Run(store, alias, Baseline(), log, stages)}";
                    }
                    catch (LogPriorityException ex)
                    {
                        log($"{AssessStages.Assessment}: {ex.Message}");
                        // No inventory (nothing collected) is a skip; a broken input file is a failure.
                        var state = ex.HttpStatus == 409 ? StageStates.Skipped : StageStates.Failed;
                        stages.Report(new JobStage(AssessStages.Assessment, state, ex.Message.Split('\n')[0]));
                        return $"{collected}. Not assessed";
                    }
                };

            default:
                throw new LogPriorityException($"Unknown job kind '{request.Kind}'. Use {string.Join(", ", Kinds)}.") { HttpStatus = 400 };
        }
    }
}
