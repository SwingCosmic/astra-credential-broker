using System.Diagnostics;

namespace Astra.Credentials;

internal sealed class ComponentHost(ComponentHostProfile profile) : IComponentHost
{
  public string RuntimeIdentifier => profile.RuntimeIdentifier;
  public string DefaultHome => profile.ResolveDefaultHome(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), Environment.GetEnvironmentVariable("XDG_DATA_HOME"));
  public string ExecutableName => profile.ExecutableName;
  public string[] RequiredFiles => profile.RequiredFiles;
  public StringComparison PathComparison => profile.PathComparison;
  public StringComparer PathComparer => profile.PathComparer;
  public bool IsSafeFileName(string name) => profile.IsSafeFileName(name);

  public void PrepareCopiedFile(string source, string target)
  {
    if (!OperatingSystem.IsWindows())
    {
      // Preserve ordinary permissions, never propagate setuid/setgid/sticky attributes.
      var mode = File.GetUnixFileMode(source) & (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute);
      if (Path.GetFileName(target) == ExecutableName) mode |= UnixFileMode.UserExecute;
      File.SetUnixFileMode(target, mode);
    }
  }
  public ProcessIdentity CurrentProcess
  {
    get
    {
      using var process = Process.GetCurrentProcess();
      return new(process.Id, StartTimeOf(process));
    }
  }

  public void LaunchDetached(string executable, string[] arguments, string workingDirectory)
  {
    var start = DetachedStartInfo(executable, arguments, workingDirectory);
    if (profile.System != ComponentSystem.Windows)
      Protocol.Require(File.Exists(start.FileName) && File.Exists("/bin/sh"), "detached-launcher-unavailable");
    using var process = Process.Start(start) ?? throw new BrokerException("supervisor-start-failed");
  }

  internal ProcessStartInfo DetachedStartInfo(string executable, string[] arguments, string workingDirectory)
  {
    ProcessStartInfo start;
    if (profile.System == ComponentSystem.Windows)
    {
      // Keep the verified Windows Shell launch, without inherited controller handles.
      start = new(executable) { UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden };
    }
    else
    {
      // nohup handles SIGHUP; the fixed shell program closes inherited stdio before exec.
      // All caller values are separate positional arguments, never shell source text.
      start = new("/usr/bin/nohup")
      { UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
      foreach (var argument in new[] { "/bin/sh", "-c", "exec </dev/null >/dev/null 2>&1; exec \"$@\"", "astra-credential-broker", executable })
        start.ArgumentList.Add(argument);
    }
    start.WorkingDirectory = workingDirectory;
    foreach (var argument in arguments) start.ArgumentList.Add(argument);
    return start;
  }

  // Opaque, per-platform process start token compared only with itself.
  // Windows keeps the v1 value (UTC ticks of Process.StartTime). On Linux .NET derives
  // Process.StartTime from boot time computed per call, which differs by microseconds
  // between processes, so the kernel's exact starttime (clock ticks since boot,
  // /proc/<pid>/stat field 22) is used instead.
  private long StartTimeOf(Process process) =>
    profile.System == ComponentSystem.Linux && OperatingSystem.IsLinux() ? LinuxStartTime(process.Id) : process.StartTime.ToUniversalTime().Ticks;

  internal static long LinuxStartTime(int pid) => LinuxStat(pid).StartTime;

  // State is the kernel's single-letter task state; 'Z' (zombie) and 'X' (dead) mean the
  // process has already exited and only awaits being reaped by its parent.
  internal static (char State, long StartTime) LinuxStat(int pid)
  {
    var stat = File.ReadAllText("/proc/" + pid.ToString(System.Globalization.CultureInfo.InvariantCulture) + "/stat");
    // The command name (field 2) is parenthesized and may contain spaces or ')'.
    var fields = stat[(stat.LastIndexOf(')') + 2)..].Split(' ');
    return (fields[0][0], long.Parse(fields[19], System.Globalization.CultureInfo.InvariantCulture));
  }

  private static bool LinuxExited(int pid)
  {
    try { return LinuxStat(pid).State is 'Z' or 'X'; }
    catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { return true; }
  }

  public async Task<int> RunWorker(string executable, string[] arguments)
  {
    // Worker lifetime belongs to the independent supervisor, not a client controller.
    var result = await Run(executable, arguments, null);
    return result.ExitCode;
  }

  public async Task<string> RunTool(string executable, string[] arguments, bool allowFailure = false)
  {
    var result = await Run(executable, arguments, TimeSpan.FromSeconds(60));
    if (!allowFailure && result.ExitCode != 0)
      throw new ComponentCommandException(Path.GetFileName(executable), result.ExitCode, "component-probe-failed");
    return result.Output;
  }

  private async Task<(int ExitCode, string Output)> Run(string executable, string[] arguments, TimeSpan? limit)
  {
    var start = new ProcessStartInfo(executable)
    {
      UseShellExecute = false,
      CreateNoWindow = profile.System == ComponentSystem.Windows,
      RedirectStandardInput = true,
      RedirectStandardOutput = true,
      RedirectStandardError = true
    };
    foreach (var argument in arguments) start.ArgumentList.Add(argument);
    using var process = Process.Start(start) ?? throw new BrokerException("process-start-failed");
    process.StandardInput.Close();
    var output = process.StandardOutput.ReadToEndAsync();
    var error = process.StandardError.ReadToEndAsync();
    using var timeout = new CancellationTokenSource();
    if (limit is not null) timeout.CancelAfter(limit.Value);
    try { await process.WaitForExitAsync(timeout.Token); }
    catch { process.Kill(true); await process.WaitForExitAsync(); throw; }
    _ = await error; // Never expose child diagnostics which could contain secrets.
    return (process.ExitCode, await output);
  }

  public bool IsProcessAlive(RuntimeEndpoint endpoint)
  {
    try
    {
      using var process = Process.GetProcessById(endpoint.Pid);
      return !process.HasExited && StartTimeOf(process) == endpoint.ProcessStartTime && !(UsesProcfs && LinuxExited(endpoint.Pid));
    }
    catch (ArgumentException) { return false; }
    catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or InvalidOperationException) { return false; }
  }

  private bool UsesProcfs => profile.System == ComponentSystem.Linux && OperatingSystem.IsLinux();

  public async Task TerminateVerified(RuntimeEndpoint endpoint, string expectedExecutable)
  {
    if (UsesProcfs) { await TerminateVerifiedLinux(endpoint, expectedExecutable); return; }
    using var process = Process.GetProcessById(endpoint.Pid);
    Protocol.Require(StartTimeOf(process) == endpoint.ProcessStartTime &&
      string.Equals(process.MainModule?.FileName, expectedExecutable, PathComparison), "process-identity-mismatch");
    process.Kill();
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    await process.WaitForExitAsync(timeout.Token);
  }

  // The stop request written just before this call makes a healthy service exit on its own, so
  // the target routinely disappears between the liveness check and here. On Linux a process
  // that has exited but is not yet reaped keeps its /proc/<pid>/stat (state Z) while its
  // /proc/<pid>/exe is already gone, which looks exactly like an executable mismatch. A target
  // that is gone, a zombie or in its final exit steps has stopped and must not be an error.
  // Anything that is still running must still prove pid + start time + executable before it is
  // killed; an unreadable executable of a live process fails closed.
  private async Task TerminateVerifiedLinux(RuntimeEndpoint endpoint, string expectedExecutable)
  {
    Process? process = null;
    try
    {
      process = Process.GetProcessById(endpoint.Pid);
      var deadline = Environment.TickCount64 + 2000;
      while (true)
      {
        (char State, long StartTime) stat;
        try { stat = LinuxStat(endpoint.Pid); }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { return; }
        if (stat.State is 'Z' or 'X') return;
        Protocol.Require(stat.StartTime == endpoint.ProcessStartTime, "process-identity-mismatch");
        var executable = LinuxExecutable(endpoint.Pid);
        if (executable is not null)
        {
          Protocol.Require(string.Equals(executable, expectedExecutable, PathComparison), "process-identity-mismatch");
          break;
        }
        // Executable unreadable although the task is not a zombie: it is tearing down its address
        // space. Give it a moment to become a zombie; otherwise refuse to kill what cannot be identified.
        Protocol.Require(Environment.TickCount64 < deadline, "process-identity-mismatch");
        await Task.Delay(20);
      }
      try { process.Kill(); }
      catch (InvalidOperationException) { return; } // exited between verification and kill
      using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
      await process.WaitForExitAsync(timeout.Token);
    }
    catch (ArgumentException) { }
    finally { process?.Dispose(); }
  }

  // The kernel's view of the running executable. Null when it cannot be read (process exiting).
  private static string? LinuxExecutable(int pid)
  {
    try { return new FileInfo("/proc/" + pid.ToString(System.Globalization.CultureInfo.InvariantCulture) + "/exe").LinkTarget; }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
  }
}
