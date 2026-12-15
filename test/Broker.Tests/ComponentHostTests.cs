using System.Diagnostics;
using Astra.Credentials;
using Xunit;

namespace Broker.Tests;

public sealed class ComponentHostTests
{
  [Theory]
  [InlineData("win-x64", "brokerctl.exe", "hostfxr.dll", "e_sqlite3.dll")]
  [InlineData("win-arm64", "brokerctl.exe", "hostfxr.dll", "e_sqlite3.dll")]
  [InlineData("linux-x64", "brokerctl", "libhostfxr.so", "libe_sqlite3.so")]
  [InlineData("linux-arm64", "brokerctl", "libhostfxr.so", "libe_sqlite3.so")]
  [InlineData("linux-musl-x64", "brokerctl", "libhostfxr.so", "libe_sqlite3.so")]
  [InlineData("osx-x64", "brokerctl", "libhostfxr.dylib", "libe_sqlite3.dylib")]
  [InlineData("osx-arm64", "brokerctl", "libhostfxr.dylib", "libe_sqlite3.dylib")]
  public void PublishLayoutMatchesRuntimeAndRetainsMusl(string rid, string executable, string runtimeLibrary, string sqliteLibrary)
  {
    var host = new ComponentHost(ComponentHostProfile.ForRuntime(rid));
    Assert.Equal(rid, host.RuntimeIdentifier);
    Assert.Equal(executable, host.ExecutableName);
    Assert.Contains(executable, host.RequiredFiles);
    Assert.Contains(runtimeLibrary, host.RequiredFiles);
    Assert.Contains(sqliteLibrary, host.RequiredFiles);
    Assert.Contains("brokerctl.dll", host.RequiredFiles);
    Assert.Equal(9, host.RequiredFiles.Distinct(StringComparer.Ordinal).Count());
  }

  [Theory]
  [InlineData("linux-x64")]
  [InlineData("osx-arm64")]
  public void UnixDetachedLaunchKeepsCallerArgumentsOutOfShellSource(string rid)
  {
    var host = new ComponentHost(ComponentHostProfile.ForRuntime(rid));
    var executable = "/a path/brokerctl;$(touch unexpected)";
    string[] arguments = ["supervise", "--vault", "a'b\"c;$HOME", "", "界"];
    var start = host.DetachedStartInfo(executable, arguments, "/working directory");
    Assert.False(start.UseShellExecute);
    Assert.True(start.RedirectStandardInput && start.RedirectStandardOutput && start.RedirectStandardError);
    Assert.Equal("/usr/bin/nohup", start.FileName);
    Assert.Equal("/working directory", start.WorkingDirectory);
    Assert.Equal(["/bin/sh", "-c", "exec </dev/null >/dev/null 2>&1; exec \"$@\"", "astra-credential-broker", executable, .. arguments], start.ArgumentList);
    Assert.DoesNotContain(executable, start.ArgumentList[2], StringComparison.Ordinal);
  }

  [Fact]
  public void WindowsDetachedLaunchRetainsShellAndHiddenWindow()
  {
    var host = new ComponentHost(ComponentHostProfile.ForRuntime("win-x64"));
    var start = host.DetachedStartInfo("C:\\a path\\brokerctl.exe", ["supervise", "--vault", "C:\\vault path"], "C:\\a path");
    Assert.True(start.UseShellExecute);
    Assert.Equal(System.Diagnostics.ProcessWindowStyle.Hidden, start.WindowStyle);
    Assert.False(start.RedirectStandardInput || start.RedirectStandardOutput || start.RedirectStandardError);
    Assert.Equal(["supervise", "--vault", "C:\\vault path"], start.ArgumentList);
  }

  [Fact]
  public void DefaultDirectoriesUsePlatformPolicyAndIgnoreRelativeXdgPath()
  {
    var user = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "user"));
    var local = Path.Combine(user, "LocalAppData");
    var xdg = Path.Combine(user, "xdg-data");
    Assert.Equal(Path.Combine(local, "AstraCredentialBroker", "v1"),
      ComponentHostProfile.ForRuntime("win-x64").ResolveDefaultHome(user, local, xdg));
    var linux = ComponentHostProfile.ForRuntime("linux-x64");
    Assert.Equal(Path.Combine(xdg, "AstraCredentialBroker", "v1"), linux.ResolveDefaultHome(user, local, xdg));
    Assert.Equal(Path.Combine(xdg, "AstraCredentialBroker", "v1"), linux.ResolveDefaultHome("", "", xdg));
    Assert.Equal(Path.Combine(user, ".local", "share", "AstraCredentialBroker", "v1"), linux.ResolveDefaultHome(user, local, "relative"));
    Assert.Equal(Path.Combine(user, "Library", "Application Support", "AstraCredentialBroker", "v1"),
      ComponentHostProfile.ForRuntime("osx-arm64").ResolveDefaultHome(user, local, xdg));
  }

  [Theory]
  [InlineData("linux-x64")]
  [InlineData("osx-arm64")]
  public void UnixPathAndFilenamePolicyDoesNotInheritWindowsRules(string rid)
  {
    var profile = ComponentHostProfile.ForRuntime(rid);
    Assert.False(profile.PathComparer.Equals("file", "FILE"));
    Assert.True(profile.IsSafeFileName("valid:unix?name"));
    Assert.False(profile.IsSafeFileName("escape/name"));
    Assert.False(profile.IsSafeFileName("escape\\name"));
    Assert.False(profile.IsSafeFileName("\0"));
    var windows = ComponentHostProfile.ForRuntime("win-x64");
    Assert.True(windows.PathComparer.Equals("file", "FILE"));
    Assert.False(windows.IsSafeFileName("valid:unix?name"));
    Assert.False(windows.IsSafeFileName("trailing."));
  }

  [Fact]
  public void SharedHostRecognizesCurrentProcessAndRejectsDifferentStartTime()
  {
    var host = BrokerPlatform.Current.Components;
    var identity = host.CurrentProcess;
    var endpoint = new RuntimeEndpoint(identity.Pid, identity.StartTime, "", "", "");
    Assert.True(host.IsProcessAlive(endpoint));
    Assert.False(host.IsProcessAlive(endpoint with { ProcessStartTime = identity.StartTime + 1 }));
  }

  [UnixFact]
  public void CopiedUnixApphostReceivesOwnerExecutePermission()
  {
    if (OperatingSystem.IsWindows()) return;
    var root = Path.Combine(Path.GetTempPath(), "AstraHostModes-" + Crypto.RandomId());
    Directory.CreateDirectory(root);
    try
    {
      var source = Path.Combine(root, "source");
      var target = Path.Combine(root, "brokerctl");
      File.WriteAllText(source, "test-only");
      File.SetUnixFileMode(source, UnixFileMode.UserRead | UnixFileMode.UserWrite);
      File.Copy(source, target);
      BrokerPlatform.Current.Components.PrepareCopiedFile(source, target);
      Assert.True(File.GetUnixFileMode(target).HasFlag(UnixFileMode.UserExecute));
    }
    finally { Directory.Delete(root, true); }
  }
}

public sealed class LinuxProcessIdentityTests
{
  [LinuxFact]
  public async Task LinuxStartTimeIsStableAcrossProcessesAndRejectsReusedPid()
  {
    var host = new ComponentHost(ComponentHostProfile.ForRuntime("linux-x64"));
    using var child = Process.Start(new ProcessStartInfo("/bin/sleep", "30") { UseShellExecute = false })!;
    try
    {
      var token = ComponentHost.LinuxStartTime(child.Id);
      // Another process (here /bin/cat reading /proc) must derive exactly the same token.
      using var reader = Process.Start(new ProcessStartInfo("/bin/cat", "/proc/" + child.Id + "/stat") { UseShellExecute = false, RedirectStandardOutput = true })!;
      var text = await reader.StandardOutput.ReadToEndAsync();
      Assert.Equal(token.ToString(System.Globalization.CultureInfo.InvariantCulture), text[(text.LastIndexOf(')') + 2)..].Split(' ')[19]);
      var endpoint = new RuntimeEndpoint(child.Id, token, "", "", "");
      Assert.True(host.IsProcessAlive(endpoint));
      Assert.False(host.IsProcessAlive(endpoint with { ProcessStartTime = token + 1 }));
    }
    finally { child.Kill(); await child.WaitForExitAsync(); }
    Assert.False(host.IsProcessAlive(new RuntimeEndpoint(child.Id, 0, "", "", "")));
  }

  private static ComponentHost LinuxHost() => new(ComponentHostProfile.ForRuntime("linux-x64"));

  // A private copy of sleep gives the target a unique, known executable path.
  [System.Runtime.Versioning.SupportedOSPlatform("linux")]
  private static (string Directory, string Executable) CopyOfSleep()
  {
    var dir = Directory.CreateTempSubdirectory("acb-term").FullName;
    var exe = Path.Combine(dir, "target-sleep");
    File.Copy("/bin/sleep", exe);
    File.SetUnixFileMode(exe, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    return (dir, (Directory.ResolveLinkTarget(dir, true)?.FullName ?? dir) + "/target-sleep");
  }

  [LinuxFact]
  [System.Runtime.Versioning.SupportedOSPlatform("linux")]
  public async Task TerminateVerifiedKillsOnlyTheProcessWhoseIdentityIsProven()
  {
    var host = LinuxHost();
    var (dir, expected) = CopyOfSleep();
    using var child = Process.Start(new ProcessStartInfo(Path.Combine(dir, "target-sleep"), "60") { UseShellExecute = false })!;
    try
    {
      var token = ComponentHost.LinuxStartTime(child.Id);
      var endpoint = new RuntimeEndpoint(child.Id, token, "", "", "");
      var wrongExecutable = await Assert.ThrowsAsync<BrokerException>(() => host.TerminateVerified(endpoint, expected + "-other"));
      Assert.Equal("process-identity-mismatch", wrongExecutable.Code);
      var wrongStart = await Assert.ThrowsAsync<BrokerException>(() => host.TerminateVerified(endpoint with { ProcessStartTime = token + 1 }, expected));
      Assert.Equal("process-identity-mismatch", wrongStart.Code);
      Assert.False(child.HasExited); // Neither failed proof may have killed it.
      await host.TerminateVerified(endpoint, expected);
      Assert.True(child.HasExited);
    }
    finally { if (!child.HasExited) child.Kill(); Directory.Delete(dir, true); }
  }

  [LinuxFact]
  public async Task TerminateVerifiedTreatsVanishedTargetAsStopped()
  {
    // A reaped child whose pid no longer exists.
    using var finished = Process.Start(new ProcessStartInfo("/bin/true") { UseShellExecute = false })!;
    await finished.WaitForExitAsync();
    await LinuxHost().TerminateVerified(new RuntimeEndpoint(finished.Id, 1, "", "", ""), "/does/not/matter");
  }

  [LinuxFact]
  public async Task TerminateVerifiedTreatsExitedUnreapedZombieAsStopped()
  {
    var host = LinuxHost();
    // Zombie: the grandchild dies while its parent (the exec'd sleep) never reaps it. This is the
    // state a service is in right after honouring stop.request: /proc/<pid>/stat is still readable
    // and still carries the start time, but /proc/<pid>/exe is already gone.
    var info = new ProcessStartInfo("/bin/sh") { UseShellExecute = false, RedirectStandardOutput = true };
    info.ArgumentList.Add("-c");
    info.ArgumentList.Add("/bin/sleep 60 & echo $!; exec /bin/sleep 60");
    using var parent = Process.Start(info)!;
    try
    {
      var pid = int.Parse((await parent.StandardOutput.ReadLineAsync())!, System.Globalization.CultureInfo.InvariantCulture);
      var endpoint = new RuntimeEndpoint(pid, ComponentHost.LinuxStartTime(pid), "", "", "");
      Assert.True(host.IsProcessAlive(endpoint));
      using (var grandchild = Process.GetProcessById(pid)) grandchild.Kill();
      for (var i = 0; i < 200 && ComponentHost.LinuxStat(pid).State != 'Z'; i++) await Task.Delay(10);
      Assert.Equal('Z', ComponentHost.LinuxStat(pid).State);
      Assert.False(host.IsProcessAlive(endpoint));
      await host.TerminateVerified(endpoint, "/does/not/matter");
    }
    finally { parent.Kill(); await parent.WaitForExitAsync(); }
  }
}

public sealed class UnixFactAttribute : FactAttribute
{
  public UnixFactAttribute()
  {
    if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS()) Skip = "Unix file mode integration test";
  }
}
