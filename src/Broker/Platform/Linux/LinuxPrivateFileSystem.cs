using System.Globalization;
using System.Runtime.Versioning;

namespace Astra.Credentials;

// POSIX equivalent of WindowsPrivateFileSystem.
//  * Directories the broker creates are 0700 and files it explicitly restricts are 0600.
//  * Every validated entry must be owned by the effective user, must not be a symbolic
//    link, and must be a regular file or directory.
//  * A directory that grants group/other write access is rejected unless it sits below
//    an owner-only (0700) directory of the same tree; such a parent already prevents
//    any other user from reaching it, so umask-dependent child modes stay usable.
// Root can always bypass these checks; the OS user remains the security boundary.
[SupportedOSPlatform("linux")]
internal sealed class LinuxPrivateFileSystem : IPrivateFileSystem
{
  internal const UnixFileMode PrivateDirectoryMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
  internal const UnixFileMode PrivateFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
  private const uint GroupOtherWrite = 0x12;   // 0022
  private const uint GroupOtherAccess = 0x3F;  // 0077

  public string CreateDataDirectory(string path)
  {
    var full = LocalFiles.FullPath(path);
    if (!Directory.Exists(full)) Directory.CreateDirectory(full, PrivateDirectoryMode);
    ValidatePrivateDirectory(full);
    // Same probe as Windows: the broker must be able to create, flush, rename and remove
    // its own data without changing permissions of a user-selected directory.
    var probe = Path.Combine(full, "." + Crypto.RandomId() + ".probe");
    var moved = probe + ".moved";
    try
    {
      using (var file = new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        file.Flush(true);
      File.Move(probe, moved);
    }
    finally { if (File.Exists(probe)) File.Delete(probe); if (File.Exists(moved)) File.Delete(moved); }
    return full;
  }

  public string CreatePrivateDirectory(string path)
  {
    var full = LocalFiles.FullPath(path);
    if (!Directory.Exists(full)) Directory.CreateDirectory(full, PrivateDirectoryMode);
    ValidatePrivateDirectory(full);
    // Key, runtime and service directories must not be readable by anyone else either.
    Protocol.Require((LinuxNative.Stat(full, "directory-not-found").Permissions & GroupOtherAccess) == 0, "insecure-directory-permissions");
    return full;
  }

  public void RestrictCreatedFile(string path)
  {
    var status = LinuxNative.Stat(path, "file-not-found");
    Protocol.Require(status.IsRegularFile, "unsupported-file-type");
    Protocol.Require(status.Uid == LinuxNative.EffectiveUserId, "owner-mismatch");
    File.SetUnixFileMode(path, PrivateFileMode);
  }

  public void ValidatePrivateDirectory(string path)
  {
    LocalFiles.CheckLinks(path);
    var status = LinuxNative.Stat(path, "directory-not-found");
    Protocol.Require(!status.IsSymbolicLink, "reparse-point-rejected");
    Protocol.Require(status.IsDirectory, "directory-not-found");
    Protocol.Require(status.Uid == LinuxNative.EffectiveUserId, "owner-mismatch");
    Protocol.Require((status.Permissions & GroupOtherWrite) == 0, "insecure-directory-permissions");
  }

  public void ValidateTree(string root)
  {
    ValidatePrivateDirectory(root);
    Walk(root, (LinuxNative.Stat(root, "directory-not-found").Permissions & GroupOtherAccess) == 0);
  }

  private static void Walk(string directory, bool enclosedByPrivateDirectory)
  {
    foreach (var path in Directory.EnumerateFileSystemEntries(directory))
    {
      // An entry removed concurrently (for example an atomic-write temp file) is not part of the tree.
      if (LinuxNative.TryStat(path) is not { } status) continue;
      Protocol.Require(!status.IsSymbolicLink, "reparse-point-rejected");
      Protocol.Require(status.IsDirectory || status.IsRegularFile, "unsupported-file-type");
      Protocol.Require(status.Uid == LinuxNative.EffectiveUserId, "owner-mismatch");
      Protocol.Require(enclosedByPrivateDirectory || (status.Permissions & GroupOtherWrite) == 0, "insecure-file-permissions");
      if (status.IsDirectory) Walk(path, enclosedByPrivateDirectory || (status.Permissions & GroupOtherAccess) == 0);
    }
  }

  public string DirectoryIdentity(string path)
  {
    LocalFiles.CheckLinks(path);
    var status = LinuxNative.Stat(path, "directory-identity-unavailable");
    Protocol.Require(status.IsDirectory, "directory-identity-unavailable");
    return string.Create(CultureInfo.InvariantCulture, $"{status.DeviceMajor:x8}:{status.DeviceMinor:x8}:{status.Inode:x16}");
  }
}
