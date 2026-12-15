using System.Runtime.Versioning;
using System.Text;

namespace Astra.Credentials;

// Chooses where the .NET named-pipe emulation (a Unix domain socket) lives on Linux.
// NamedPipeServerStream/NamedPipeClientStream use an absolute pipe name verbatim as the
// socket path (PipeStream.Unix GetPipePath: "Caller is in full control of file
// location"); a plain name becomes <TMPDIR or /tmp>/CoreFxPipe_<name>.
//
//  * XDG_RUNTIME_DIR set: $XDG_RUNTIME_DIR/astra-credential-broker/<file> in a 0700
//    directory owned by the user. <file> is the pipe name without its redundant
//    "astra-credentials-" prefix (protocol pipes become "v1-<hash>"), which keeps the
//    socket path within the 107-byte sun_path limit for runtime directories up to
//    36 bytes long (/run/user/<uid> is 14-20). XDG_RUNTIME_DIR itself must be owned by the user and
//    0700 as the XDG Base Directory specification requires, otherwise startup fails
//    instead of silently picking a different location than the peer process.
//  * XDG_RUNTIME_DIR unset: unchanged .NET default location. The temp directory must
//    either be private to the user or be a sticky shared directory such as /tmp, so
//    another user cannot replace the socket.
// The pipe name itself (PipeProtocol.Name) and Windows pipe names are unchanged.
[SupportedOSPlatform("linux")]
internal static class LinuxPipeLocation
{
  internal const string DirectoryName = "astra-credential-broker";
  internal const string RedundantPrefix = "astra-credentials-";
  // sockaddr_un.sun_path is 108 bytes including the terminating NUL.
  internal const int MaxSocketPathBytes = 107;
  private const uint GroupOtherAccess = 0x3F;
  private const uint GroupOtherWrite = 0x12;

  internal static string SocketFileName(string name) =>
    name.StartsWith(RedundantPrefix, StringComparison.Ordinal) ? name[RedundantPrefix.Length..] : name;

  public static string Resolve(string name) =>
    Resolve(name, Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR"), Path.GetTempPath());

  internal static string Resolve(string name, string? runtimeDirectory, string temporaryDirectory)
  {
    Protocol.Require(name.Length > 0 && name.IndexOfAny(['/', '\0']) < 0, "invalid-pipe-name");
    if (!string.IsNullOrEmpty(runtimeDirectory))
    {
      Protocol.Require(Path.IsPathFullyQualified(runtimeDirectory), "insecure-runtime-directory");
      var runtime = LinuxNative.Stat(runtimeDirectory, "insecure-runtime-directory", followLinks: true);
      Protocol.Require(runtime.IsDirectory && runtime.Uid == LinuxNative.EffectiveUserId &&
        (runtime.Permissions & GroupOtherAccess) == 0, "insecure-runtime-directory");
      var directory = Path.Combine(runtimeDirectory, DirectoryName);
      var path = Path.Combine(directory, SocketFileName(name));
      Protocol.Require(Encoding.UTF8.GetByteCount(path) <= MaxSocketPathBytes, "pipe-path-too-long");
      if (!Directory.Exists(directory)) Directory.CreateDirectory(directory, LinuxPrivateFileSystem.PrivateDirectoryMode);
      var status = LinuxNative.Stat(directory, "insecure-runtime-directory");
      Protocol.Require(status.IsDirectory && status.Uid == LinuxNative.EffectiveUserId &&
        (status.Permissions & GroupOtherAccess) == 0, "insecure-runtime-directory");
      return path;
    }
    var temp = LinuxNative.Stat(Path.TrimEndingDirectorySeparator(temporaryDirectory), "insecure-pipe-directory", followLinks: true);
    Protocol.Require(temp.IsDirectory && ((temp.Uid == LinuxNative.EffectiveUserId && (temp.Permissions & GroupOtherWrite) == 0) ||
      (temp.Permissions & LinuxNative.StickyBit) != 0), "insecure-pipe-directory");
    return name;
  }
}
