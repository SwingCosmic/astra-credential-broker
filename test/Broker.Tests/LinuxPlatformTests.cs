using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Astra.Credentials;
using Xunit;

namespace Broker.Tests;

// Linux adapters that do not need a Secret Service: identity, POSIX private storage,
// named-pipe socket location, the Secret Service envelope (against an in-memory store)
// and systemd unit rendering. The Secret Service end-to-end path is covered by the
// [AdapterFact] suites when run via scripts/with-secret-service.sh.
[SupportedOSPlatform("linux")]
public sealed class LinuxPlatformTests : IDisposable
{
  private const UnixFileMode Private = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
  private readonly string root;
  private readonly LinuxPrivateFileSystem files = new();

  public LinuxPlatformTests()
  {
    root = Path.Combine(Path.GetTempPath(), "AstraLinux-" + Crypto.RandomId());
    if (OperatingSystem.IsLinux()) Directory.CreateDirectory(root, Private);
  }
  public void Dispose()
  {
    if (Directory.Exists(root)) Directory.Delete(root, true);
    if (shortRoot is not null && Directory.Exists(shortRoot)) Directory.Delete(shortRoot, true);
  }

  // sockaddr_un limits socket paths to 107 bytes; keep pipe test runtime directories short.
  private string? shortRoot;
  private string ShortRuntime() => shortRoot ??= files.CreatePrivateDirectory("/tmp/acb" + Crypto.RandomId()[..6]);

  [LinuxFact]
  public void IdentityIsEffectiveUid()
  {
    var id = new LinuxUserIdentity().CurrentUserId;
    Assert.Matches("^uid:[0-9]+$", id);
    Assert.Equal(id, BrokerPlatform.Current.Identity.CurrentUserId);
  }

  [LinuxFact]
  public void CurrentLinuxPlatformComposesProductionAdapters()
  {
    var platform = BrokerPlatform.Current;
    Assert.IsType<LinuxPrivateFileSystem>(platform.Files);
    Assert.IsType<SecretServiceProtector>(platform.Secrets);
    Assert.Equal(".sskey", platform.Secrets.FileExtension);
    Assert.Equal("brokerctl", platform.Components.ExecutableName);
  }

  [LinuxFact]
  public void PrivateDirectoriesAre0700AndRestrictedFilesAre0600()
  {
    var dir = files.CreatePrivateDirectory(Path.Combine(root, "a", "b"));
    Assert.Equal(Private, File.GetUnixFileMode(dir));
    var file = Path.Combine(dir, "secret.bin");
    File.WriteAllText(file, "x");
    File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
    files.RestrictCreatedFile(file);
    Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(file));
    files.ValidateTree(dir);
  }

  [LinuxFact]
  public void ExistingDirectoryReadableByOthersIsNotAcceptedAsPrivate()
  {
    var dir = Path.Combine(root, "shared");
    Directory.CreateDirectory(dir);
    File.SetUnixFileMode(dir, Private | UnixFileMode.GroupRead | UnixFileMode.GroupExecute);
    Assert.Equal("insecure-directory-permissions", Assert.Throws<BrokerException>(() => files.CreatePrivateDirectory(dir)).Code);
    // The mode of an existing directory is never rewritten.
    Assert.Equal(Private | UnixFileMode.GroupRead | UnixFileMode.GroupExecute, File.GetUnixFileMode(dir));
  }

  [LinuxFact]
  public void UserSelectedDataDirectoryKeepsModeButRejectsGroupWrite()
  {
    var selected = Path.Combine(root, "selected");
    Directory.CreateDirectory(selected);
    var readable = Private | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
    File.SetUnixFileMode(selected, readable);
    Assert.Equal(selected, files.CreateDataDirectory(selected));
    Assert.Equal(readable, File.GetUnixFileMode(selected));
    Assert.Empty(Directory.EnumerateFileSystemEntries(selected));
    File.SetUnixFileMode(selected, readable | UnixFileMode.GroupWrite);
    Assert.Equal("insecure-directory-permissions", Assert.Throws<BrokerException>(() => files.CreateDataDirectory(selected)).Code);
  }

  [LinuxFact]
  public void TreeRejectsSymlinksSpecialFilesAndWritableEntriesOutsidePrivateParents()
  {
    var open = Path.Combine(root, "open");
    Directory.CreateDirectory(open);
    File.SetUnixFileMode(open, Private | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
    var file = Path.Combine(open, "data");
    File.WriteAllText(file, "x");
    File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupWrite);
    Assert.Equal("insecure-file-permissions", Assert.Throws<BrokerException>(() => files.ValidateTree(open)).Code);
    File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    // Inside an owner-only directory a umask-dependent child mode is harmless.
    var inner = files.CreatePrivateDirectory(Path.Combine(open, "private"));
    var child = Path.Combine(inner, "child");
    File.WriteAllText(child, "x");
    File.SetUnixFileMode(child, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupWrite);
    files.ValidateTree(open);
    var link = Path.Combine(inner, "link");
    File.CreateSymbolicLink(link, child);
    Assert.Equal("reparse-point-rejected", Assert.Throws<BrokerException>(() => files.ValidateTree(open)).Code);
    File.Delete(link);
    var dirLink = Path.Combine(root, "dir-link");
    Directory.CreateSymbolicLink(dirLink, open);
    Assert.Equal("reparse-point-rejected", Assert.Throws<BrokerException>(() => files.ValidatePrivateDirectory(dirLink)).Code);
    Assert.Equal("reparse-point-rejected", Assert.Throws<BrokerException>(() => files.CreatePrivateDirectory(Path.Combine(dirLink, "x"))).Code);
  }

  [LinuxFact]
  public void DirectoryIdentityIsStableAcrossRenameAndRejectsFiles()
  {
    var original = files.CreatePrivateDirectory(Path.Combine(root, "identity"));
    var identity = files.DirectoryIdentity(original);
    Assert.NotEqual(identity, files.DirectoryIdentity(files.CreatePrivateDirectory(Path.Combine(root, "other"))));
    var renamed = Path.Combine(root, "renamed");
    Directory.Move(original, renamed);
    Assert.Equal(identity, files.DirectoryIdentity(renamed));
    Assert.Equal("directory-identity-unavailable", Assert.Throws<BrokerException>(() => files.DirectoryIdentity(original)).Code);
    var file = Path.Combine(root, "file");
    File.WriteAllText(file, "x");
    Assert.Equal("directory-identity-unavailable", Assert.Throws<BrokerException>(() => files.DirectoryIdentity(file)).Code);
  }

  [LinuxFact]
  public void PipeLivesInPrivateXdgRuntimeDirectory()
  {
    var runtime = ShortRuntime();
    var name = PipeProtocol.Name(Crypto.RandomId());
    var path = LinuxPipeLocation.Resolve(name, runtime, "/nonexistent");
    Assert.Equal(Path.Combine(runtime, LinuxPipeLocation.DirectoryName, "v1-" + name["astra-credentials-v1-".Length..]), path);
    Assert.StartsWith("astra-credentials-v1-", name, StringComparison.Ordinal);
    Assert.Equal(Private, File.GetUnixFileMode(Path.GetDirectoryName(path)!));
  }

  [LinuxFact]
  public void InsecureRuntimeDirectoriesAndOverlongSocketPathsAreRejected()
  {
    var name = PipeProtocol.Name(Crypto.RandomId());
    var shared = Path.Combine(root, "shared-run");
    Directory.CreateDirectory(shared);
    File.SetUnixFileMode(shared, Private | UnixFileMode.GroupRead | UnixFileMode.GroupExecute);
    Assert.Equal("insecure-runtime-directory", Assert.Throws<BrokerException>(() => LinuxPipeLocation.Resolve(name, shared, "/tmp")).Code);
    Assert.Equal("insecure-runtime-directory", Assert.Throws<BrokerException>(() => LinuxPipeLocation.Resolve(name, "relative/run", "/tmp")).Code);
    var runtime = ShortRuntime();
    var squatted = Path.Combine(runtime, LinuxPipeLocation.DirectoryName);
    Directory.CreateDirectory(squatted);
    File.SetUnixFileMode(squatted, Private | UnixFileMode.OtherExecute);
    Assert.Equal("insecure-runtime-directory", Assert.Throws<BrokerException>(() => LinuxPipeLocation.Resolve(name, runtime, "/tmp")).Code);
    var deep = files.CreatePrivateDirectory(Path.Combine(root, new string('d', 80)));
    Assert.Equal("pipe-path-too-long", Assert.Throws<BrokerException>(() => LinuxPipeLocation.Resolve(name, deep, "/tmp")).Code);
  }

  [LinuxFact]
  public void WithoutXdgRuntimeDirTheDotNetDefaultIsKeptForSafeTempDirectories()
  {
    var name = PipeProtocol.Name(Crypto.RandomId());
    Assert.Equal(name, LinuxPipeLocation.Resolve(name, null, "/tmp/"));
    Assert.Equal(name, LinuxPipeLocation.Resolve(name, "", files.CreatePrivateDirectory(Path.Combine(root, "tmp"))));
    var unsafeTemp = Path.Combine(root, "world-writable");
    Directory.CreateDirectory(unsafeTemp);
    File.SetUnixFileMode(unsafeTemp, Private | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute);
    Assert.Equal("insecure-pipe-directory", Assert.Throws<BrokerException>(() => LinuxPipeLocation.Resolve(name, null, unsafeTemp)).Code);
  }

  [LinuxFact]
  public async Task NamedPipeTransportUsesTheResolvedSocketPath()
  {
    var runtime = ShortRuntime();
    var transport = new NamedPipeTransport(name => LinuxPipeLocation.Resolve(name, runtime, "/tmp"));
    var name = PipeProtocol.Name(Crypto.RandomId());
    var socket = Path.Combine(runtime, LinuxPipeLocation.DirectoryName, LinuxPipeLocation.SocketFileName(name));
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    var accepted = transport.Accept(name, timeout.Token);
    using (var client = await transport.Connect(name, timeout.Token))
    using (var server = await accepted)
    {
      Assert.True(File.Exists(socket));
      Assert.False(File.Exists(Path.Combine(Path.GetTempPath(), "CoreFxPipe_" + name)));
      var read = PipeProtocol.Read<IdRequest>(server, timeout.Token);
      await PipeProtocol.Write(client, new IdRequest("hello"), timeout.Token);
      Assert.Equal("hello", (await read).CredentialId);
    }
    // A stale socket file left by a crashed broker does not prevent a new listener.
    File.WriteAllText(socket, "stale");
    var again = transport.Accept(name, timeout.Token);
    using var second = await transport.Connect(name, timeout.Token);
    using var secondServer = await again;
  }

  [LinuxFact]
  public void SecretServiceEnvelopeBindsPurposeAndKeyAndReusesOneKeyringItem()
  {
    var store = new MemoryStore();
    var protector = new SecretServiceProtector(store);
    var secret = RandomNumberGenerator.GetBytes(32);
    var sealedValue = protector.Protect(secret, "vault:a");
    Assert.DoesNotContain(Crypto.B64(secret), Encoding.UTF8.GetString(sealedValue), StringComparison.Ordinal);
    Assert.Equal(secret, protector.Unprotect(sealedValue, "vault:a"));
    Assert.ThrowsAny<CryptographicException>(() => protector.Unprotect(sealedValue, "vault:b"));
    _ = protector.Protect([1], "other");
    Assert.Single(store.Items);
    Assert.Equal(SecretServiceProtector.Schema, store.Items[0].Attributes["xdg:schema"]);

    // A new process (empty cache) reuses the existing keyring item and reads old slots.
    var restarted = new SecretServiceProtector(store);
    Assert.Equal(secret, restarted.Unprotect(sealedValue, "vault:a"));
    _ = restarted.Protect([2], "again");
    Assert.Single(store.Items);

    var tampered = Encoding.UTF8.GetString(sealedValue).Replace("\"keyId\":\"", "\"keyId\":\"0", StringComparison.Ordinal);
    Assert.ThrowsAny<Exception>(() => restarted.Unprotect(Encoding.UTF8.GetBytes(tampered), "vault:a"));
    store.Items.Clear();
    Assert.Equal("secret-service-key-missing", Assert.Throws<BrokerException>(() => new SecretServiceProtector(store).Unprotect(sealedValue, "vault:a")).Code);
  }

  [LinuxFact]
  public void UnavailableSecretServiceFailsClosedWithoutWritingKeySlots()
  {
    var protector = new SecretServiceProtector(new DBusSecretServiceStore(new SecretServiceClient("unix:path=" + Path.Combine(root, "no-bus"))));
    Assert.Equal("secret-service-unavailable", Assert.Throws<BrokerException>(() => protector.Protect([1], "x")).Code);
    var platform = BrokerPlatform.Current with { Secrets = protector };
    using var vault = Vault.Open(Path.Combine(root, "data"), Path.Combine(root, "keys"), true, platform);
    Assert.Equal("secret-service-unavailable", Assert.Throws<BrokerException>(() => vault.Initialize(Fixture.A, new("export", "source", []))).Code);
    Assert.Null(vault.Setting("currentVersion"));
    Assert.Empty(Directory.EnumerateFiles(vault.KeysRoot));
  }

  [LinuxFact]
  public void SystemdUnitQuotesPathsAndAppliesHardening()
  {
    var vault = new VaultRegistration(Crypto.RandomId(), "/home/u/vault 100%$x", "", "uid:1000");
    var unit = SystemdUserUnit.Render("/home/u/.local/share/AstraCredentialBroker/v1/components/0.3.1-x/brokerctl", "/home/u/.local/share/AstraCredentialBroker/v1", vault);
    Assert.Contains("ExecStart=\"/home/u/.local/share/AstraCredentialBroker/v1/components/0.3.1-x/brokerctl\" \"serve\" \"--home\"", unit, StringComparison.Ordinal);
    Assert.Contains("\"--vault\" \"/home/u/vault 100%%$$x\"", unit, StringComparison.Ordinal);
    foreach (var line in new[] { "NoNewPrivileges=yes", "UMask=0077", "Restart=on-failure", "WantedBy=default.target" })
      Assert.Contains(line, unit, StringComparison.Ordinal);
    Assert.Equal("astra-credential-broker-" + vault.VaultId + ".service", SystemdUserUnit.Name(vault.VaultId));
    Assert.Equal("invalid-path", Assert.Throws<BrokerException>(() => SystemdUserUnit.Render("relative/brokerctl", "/h", vault)).Code);
    Assert.Equal("invalid-path", Assert.Throws<BrokerException>(() => SystemdUserUnit.Render("/b", "/h", vault with { Root = "/v\nExecStartPre=/bin/evil" })).Code);
  }

  private sealed class MemoryStore : ISecretServiceStore
  {
    public List<(Dictionary<string, string> Attributes, byte[] Secret)> Items { get; } = [];
    public List<byte[]> Find(IReadOnlyDictionary<string, string> attributes) => Items
      .Where(item => attributes.All(pair => item.Attributes.TryGetValue(pair.Key, out var value) && value == pair.Value))
      .Select(item => item.Secret.ToArray()).ToList();
    public void Create(string label, IReadOnlyDictionary<string, string> attributes, byte[] secret) =>
      Items.Add((new Dictionary<string, string>(attributes), secret.ToArray()));
  }
}
