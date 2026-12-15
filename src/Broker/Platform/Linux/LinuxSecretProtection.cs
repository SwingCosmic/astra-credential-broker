using System.Runtime.Versioning;

namespace Astra.Credentials;

// Provider selection seam for Linux key protection. Only the desktop Secret Service
// backend exists today; a headless backend (for example an encrypted file or
// systemd-creds) can be added here later without touching Vault/ComponentManager.
// The provider is constructed lazily: selecting it never contacts D-Bus, so commands
// that do not need key material (component-info, install-status, ...) work without a
// desktop session, and missing Secret Service is reported only when keys are used.
[SupportedOSPlatform("linux")]
internal static class LinuxSecretProtection
{
  public static ISecretProtector Select() => new SecretServiceProtector();
}
