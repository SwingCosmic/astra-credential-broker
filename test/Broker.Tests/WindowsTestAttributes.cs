using Astra.Credentials;
using Xunit;

namespace Broker.Tests;

// Only tests that manipulate real Windows DACLs need this platform.
public sealed class WindowsFactAttribute : FactAttribute
{
  public WindowsFactAttribute()
  {
    if (!OperatingSystem.IsWindows()) Skip = "Windows adapter integration test";
  }
}

public sealed class LinuxFactAttribute : FactAttribute
{
  public LinuxFactAttribute()
  {
    if (!OperatingSystem.IsLinux()) Skip = "Linux adapter test";
  }
}

// Integration suites using the shipped production adapters of the current OS
// (Windows: DPAPI/ACL; Linux: Secret Service/POSIX modes). On Linux they need a reachable
// Secret Service; run them with scripts/with-secret-service.sh. Setting
// ASTRA_REQUIRE_SECRET_SERVICE=1 turns a missing Secret Service into failures instead of skips.
public sealed class AdapterFactAttribute : FactAttribute
{
  public AdapterFactAttribute() { if (AdapterAvailability.SkipReason is { } reason) Skip = reason; }
}

public sealed class AdapterTheoryAttribute : TheoryAttribute
{
  public AdapterTheoryAttribute() { if (AdapterAvailability.SkipReason is { } reason) Skip = reason; }
}

internal static class AdapterAvailability
{
  private static readonly Lazy<string?> reason = new(Probe);
  public static string? SkipReason => reason.Value;

  private static string? Probe()
  {
    if (OperatingSystem.IsWindows()) return null;
    if (!OperatingSystem.IsLinux()) return "No production adapters for this OS";
    if (Environment.GetEnvironmentVariable("ASTRA_REQUIRE_SECRET_SERVICE") == "1") return null;
    try
    {
      var secrets = BrokerPlatform.Current.Secrets;
      var sealedValue = secrets.Protect([1, 2, 3], "test-probe");
      return secrets.Unprotect(sealedValue, "test-probe").SequenceEqual(new byte[] { 1, 2, 3 }) ? null : "Secret Service probe failed";
    }
    catch (BrokerException ex)
    {
      return "Secret Service unavailable (" + ex.Code + "); run tests via scripts/with-secret-service.sh";
    }
  }
}
