using System.Globalization;
using System.Runtime.Versioning;

namespace Astra.Credentials;

// The opaque v1 identity string is "uid:<effective uid>". It is stored in the vault
// manifest/registration ownerSid field and is part of the local pipe name hash.
[SupportedOSPlatform("linux")]
internal sealed class LinuxUserIdentity : IUserIdentity
{
  public string CurrentUserId => "uid:" + LinuxNative.EffectiveUserId.ToString(CultureInfo.InvariantCulture);
}
