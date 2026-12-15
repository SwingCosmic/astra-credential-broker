using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Astra.Credentials;

// Minimal libc surface for the Linux adapters. statx(2) is used instead of stat(2)
// because struct statx has the same layout on every Linux architecture (x64, arm64,
// musl and glibc), so no per-ABI struct definitions are needed.
[SupportedOSPlatform("linux")]
internal static class LinuxNative
{
  internal const uint FileTypeMask = 0xF000;
  internal const uint DirectoryType = 0x4000;
  internal const uint RegularType = 0x8000;
  internal const uint SymbolicLinkType = 0xA000;
  internal const uint SocketType = 0xC000;
  internal const uint StickyBit = 0x200; // 01000

  private const int AtCurrentDirectory = -100;
  private const int AtSymlinkNoFollow = 0x100;
  private const uint StatxBasicStats = 0x7FF;
  private const int NoSuchFile = 2;

  internal readonly record struct FileStatus(uint Mode, uint Uid, ulong Inode, uint DeviceMajor, uint DeviceMinor)
  {
    public uint Type => Mode & FileTypeMask;
    public uint Permissions => Mode & 0xFFF;
    public bool IsDirectory => Type == DirectoryType;
    public bool IsRegularFile => Type == RegularType;
    public bool IsSymbolicLink => Type == SymbolicLinkType;
  }

  internal static uint EffectiveUserId => geteuid();

  /// <summary>lstat-like query (never follows a final symbolic link). Returns null when the entry is absent.</summary>
  internal static FileStatus? TryStat(string path, bool followLinks = false)
  {
    var buffer = new byte[256];
    if (statx(AtCurrentDirectory, path, followLinks ? 0 : AtSymlinkNoFollow, StatxBasicStats, buffer) != 0)
    {
      var error = Marshal.GetLastPInvokeError();
      if (error == NoSuchFile) return null;
      throw new BrokerException("file-status-unavailable");
    }
    var span = buffer.AsSpan();
    // struct statx: stx_uid @20, stx_mode @28 (u16), stx_ino @32, stx_dev_major @136, stx_dev_minor @140.
    return new(MemoryMarshal.Read<ushort>(span[28..]), MemoryMarshal.Read<uint>(span[20..]), MemoryMarshal.Read<ulong>(span[32..]),
      MemoryMarshal.Read<uint>(span[136..]), MemoryMarshal.Read<uint>(span[140..]));
  }

  internal static FileStatus Stat(string path, string missingCode, bool followLinks = false) =>
    TryStat(path, followLinks) ?? throw new BrokerException(missingCode);

  [DllImport("libc", SetLastError = true)]
  private static extern uint geteuid();

  [DllImport("libc", SetLastError = true)]
  private static extern int statx(int directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags, uint mask, [Out] byte[] buffer);
}
