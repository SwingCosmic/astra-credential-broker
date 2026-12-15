using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Astra.Credentials;

return await Cli.Run(args);

internal sealed record ClientAccess(string ClientId, string AccessToken);
internal sealed record CliRpc(string Method, JsonElement Params);

internal static class Cli
{
  public static async Task<int> Run(string[] args)
  {
    try
    {
      Console.InputEncoding = Encoding.UTF8;
      Console.OutputEncoding = new UTF8Encoding(false);
      if (args.Length == 0 || args[0] is "help" or "--help")
      {
        Console.WriteLine($"""
          Astra Credential Broker {ComponentContract.Version} (protocol/storage v1; API revision {ComponentContract.ApiRevision}; bundled adapters: Windows, Linux)
          brokerctl component-info
          brokerctl schema --out <schema.json>
          brokerctl make-manifest --source <complete-publish-directory>
          brokerctl install-local --source <complete-publish-directory> [--home <private-service-home>]
          brokerctl install-status [--home ...]
          brokerctl locate-vault --vault-id <id> [--home ...]
          brokerctl prepare-export --vault <directory> --client-id <id> --operation <id> [--observed-id <id>] [--home ...]
          brokerctl clear-export --vault <directory> --client-id <id> --operation <id> --observed-id <id> [--home ...]
          brokerctl register-vault --vault <private-data-directory> [--no-relocate | --previous-root <path>] [--vault-id <id>] [--storage-version <id>] [--home ...]
          brokerctl ensure-running|status|stop|restart --vault <directory> [--home ...]
          brokerctl recover --force --vault <directory> [--home ...] (explicitly terminate verified broker processes)
          brokerctl serve --vault <directory> [--home ...]   (foreground debugger entry)
          brokerctl grant --vault <directory> --out <private-client-file> [--home ...] < grant.json
          brokerctl rpc --vault <directory> --client-file <file> --instance <stable-id> [--response-file <private-file>] [--home ...] < request.json
          brokerctl rpc --vault <directory> --admin [--response-file <private-file>] [--home ...] < request.json
          brokerctl uninstall [--home ...] (invoke an external publish copy)
          brokerctl systemd-unit --vault <directory> [--home ...]   (Linux: print an optional systemd user unit)
          Secrets enter via stdin or OS-protected files (Windows DPAPI, Linux Secret Service), never command arguments.
          See docs/protocol.md and docs/linux.md.
          """);
        return 0;
      }
      var command = args[0];
      var options = ParseOptions(args[1..]);
      string Required(string name) => options.GetValueOrDefault(name) ?? throw new BrokerException("missing-option-" + name);
      if (command == "schema")
      {
        var path = Required("out");
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        File.WriteAllText(path, ProtocolSchema.Build().ToJsonString(new JsonSerializerOptions { WriteIndented = true }).Replace("\r\n", "\n", StringComparison.Ordinal) + "\n", new UTF8Encoding(false));
        return 0;
      }
      if (command == "component-info")
      {
        using var connection = new Microsoft.Data.Sqlite.SqliteConnection("Data Source=:memory:");
        connection.Open();
        using var query = connection.CreateCommand();
        query.CommandText = "SELECT sqlite_version()";
        Output(new ComponentProbe(ComponentContract.Name, ComponentContract.Version, Protocol.Version, ComponentContract.StorageVersion, query.ExecuteScalar() is string,
          Path.GetDirectoryName(typeof(object).Assembly.Location), ComponentContract.ApiRevision));
        return 0;
      }
      if (command == "make-manifest") { Output(ComponentManager.MakeManifest(Required("source"))); return 0; }
      var manager = new ComponentManager(options.GetValueOrDefault("home"));
      if (command == "install-local") { Output(await manager.InstallLocal(Required("source"))); return 0; }
      if (command == "install-status") { Output(manager.CheckInstallation()); return 0; }
      if (command == "uninstall") { await manager.Uninstall(); Output(new { uninstalled = true, dataAndKeysRetained = true }); return 0; }
      if (command == "locate-vault") { Output(manager.LocateVault(Required("vault-id"))); return 0; }
      if (command == "clear-export")
      {
        await manager.ClearExport(Required("vault"), Required("client-id"), Required("operation"), Required("observed-id"));
        Output(new { cleared = true });
        return 0;
      }
      if (command == "prepare-export")
      {
        Output(await manager.PrepareExport(Required("vault"), Required("client-id"), Required("operation"), options.GetValueOrDefault("observed-id")));
        return 0;
      }
      if (command == "register-vault")
      {
        Output(await manager.RegisterVault(Required("vault"), !options.ContainsKey("no-relocate"),
          options.GetValueOrDefault("previous-root"), options.GetValueOrDefault("vault-id"), options.GetValueOrDefault("storage-version")));
        return 0;
      }
      var vault = manager.Registration(Required("vault"));
      switch (command)
      {
        case "ensure-running": Output(await manager.EnsureRunning(vault.Root)); return 0;
        case "recover":
          Protocol.Require(options.ContainsKey("force"), "force-confirmation-required");
          await manager.ForceRecover(vault.Root);
          Output(await manager.TryStatus(vault));
          return 0;
        case "status":
          Output(new
          {
            installation = manager.CheckInstallation(),
            runtime = await manager.TryStatus(vault),
            offlineState = File.Exists(Path.Combine(vault.Root, "runtime", "endpoint.json")) ?
              ComponentManager.Read<RuntimeEndpoint>(Path.Combine(vault.Root, "runtime", "endpoint.json")).State : "STOPPED"
          });
          return 0;
        case "stop":
        case "restart":
          using (await ComponentManager.WaitLock(Path.Combine(manager.Home, "component.lock"))) await manager.Stop(vault);
          Output<object>(command == "restart" ? await manager.EnsureRunning(vault.Root) : new { stopped = true });
          return 0;
        case "supervise": return await Supervise(manager, vault);
        case "systemd-unit":
          Protocol.Require(OperatingSystem.IsLinux(), "unsupported-platform");
          {
            var installed = manager.ValidateInstallation();
            Console.Write(SystemdUserUnit.Render(Path.Combine(installed.Directory, manager.Platform.Components.ExecutableName), manager.Home, vault));
            Console.Error.WriteLine(JsonSerializer.Serialize(new { unit = SystemdUserUnit.Name(vault.VaultId) }, Protocol.Json));
          }
          return 0;
        case "serve": return await Serve(manager, vault, options.ContainsKey("supervised"));
        case "grant":
          await using (var client = await manager.Management(vault))
          {
            var request = Protocol.Decode<RegisterClient>(await Input());
            var result = Protocol.Decode<RegisteredClient>(await client.Call("registerClient", request));
            SaveSecret(manager, Required("out"), vault.VaultId, new ClientAccess(result.ClientId, result.AccessToken));
            await client.Call("disconnect", new { });
            Output(new { result.ClientId, saved = LocalFiles.FullPath(Required("out")) });
          }
          return 0;
        case "rpc":
          var rpc = Protocol.Decode<CliRpc>(await Input());
          var sensitive = new[] { "initialize", "publish", "recoverDelivery", "getCredential", "beginUpdate", "createCredential", "registerClient" }.Contains(rpc.Method, StringComparer.Ordinal);
          Protocol.Require(!sensitive || options.ContainsKey("response-file"), "secret-response-file-required");
          await using (var client = await RpcClient(manager, vault, options))
          {
            var result = await client.Call(rpc.Method, rpc.Params);
            if (options.TryGetValue("response-file", out var responseFile))
            { SaveSecret(manager, responseFile!, vault.VaultId, result); Output(new { saved = LocalFiles.FullPath(responseFile!) }); }
            else Output(result);
            if (rpc.Method != "disconnect") await client.Call("disconnect", new { });
          }
          return 0;
        default: throw new BrokerException("unknown-command");
      }
    }
    catch (Exception ex)
    {
      // Never print exception messages, requests, stack traces, tokens or filesystem content.
      if (ex is PlatformFeatureUnavailableException unavailable)
        Console.Error.WriteLine(JsonSerializer.Serialize(new
        {
          error = PlatformFeatureUnavailableException.ErrorCode,
          feature = unavailable.Feature,
          platform = unavailable.Platform,
          message = unavailable.Message
        }, Protocol.Json));
      else
      {
        var code = PipeServer.ErrorCode(ex);
        Console.Error.WriteLine(Hint(code) is { } hint
          ? JsonSerializer.Serialize(new { error = code, message = hint }, Protocol.Json)
          : JsonSerializer.Serialize(new { error = code }, Protocol.Json));
      }
      return 1;
    }
  }

  // Fixed operator guidance only; never derived from exception text or user input.
  private static string? Hint(string code) => code switch
  {
    "secret-service-unavailable" or "secret-service-no-default-keyring" =>
      "Linux key protection needs a Secret Service provider (GNOME Keyring, KWallet or KeePassXC) on the D-Bus session bus of a desktop login. Headless/server operation is not supported yet. See docs/linux.md.",
    "secret-service-locked" or "secret-service-prompt-timeout" =>
      "The Secret Service keyring is locked and the unlock prompt was dismissed or not answered. Unlock the login keyring and retry.",
    "secret-service-key-missing" =>
      "The keyring item that protects this vault's keys is missing (keyring reset or different user). Unlock the vault with its master key via the management 'unlock' RPC.",
    "insecure-runtime-directory" => "XDG_RUNTIME_DIR must be an absolute directory owned by the current user with mode 0700.",
    "insecure-directory-permissions" or "insecure-file-permissions" or "owner-mismatch" =>
      "Broker directories must be owned by the current user and not writable by group/other (private directories: mode 0700).",
    _ => null,
  };

  private static async Task<int> Serve(ComponentManager manager, VaultRegistration registration, bool supervised)
  {
    Protocol.Require(!manager.InMaintenance, "service-maintenance");
    var stopPath = Path.Combine(registration.Root, "runtime", "stop.request");
    if (File.Exists(stopPath))
    {
      if (supervised) return 0;
      File.Delete(stopPath);
    }
    using var vault = Vault.Open(registration.Root, manager.KeysRoot, platform: manager.Platform);
    Protocol.Require(vault.Manifest.VaultId == registration.VaultId, "vault-identity-mismatch");
    using var service = new BrokerService(vault);
    var adminToken = manager.AdminToken(registration.VaultId);
    var verifier = SHA256.HashData(adminToken);
    CryptographicOperations.ZeroMemory(adminToken);
    var endpointPath = Path.Combine(vault.Root, "runtime", "endpoint.json");
    var process = manager.Platform.Components.CurrentProcess;
    var endpoint = new RuntimeEndpoint(process.Pid, process.StartTime, service.Generation,
      PipeProtocol.Name(registration.VaultId, manager.Platform), service.Status().ServiceStatusValue);
    LocalFiles.WriteAtomic(endpointPath, Protocol.Encode(endpoint));
    using var cancel = new CancellationTokenSource();
    ConsoleCancelEventHandler handler = (_, e) =>
    {
      e.Cancel = true;
      var admin = new Actor("management", "foreground", [], [], true, true);
      service.Connect(admin);
      service.Dispatch(admin, "stop", JsonSerializer.SerializeToElement(new { }));
    };
    Console.CancelKeyPress += handler;
    try
    {
      await new PipeServer(service, registration.VaultId, verifier).Run(cancel.Token);
      LocalFiles.WriteAtomic(endpointPath, Protocol.Encode(endpoint with { State = "STOPPED" }));
      return 0;
    }
    finally
    {
      Console.CancelKeyPress -= handler;
      CryptographicOperations.ZeroMemory(verifier);
    }
  }
  private static async Task<int> Supervise(ComponentManager manager, VaultRegistration vault)
  {
    // Independent hidden process, not tied to a client and without inherited console handles.
    if (manager.InMaintenance) return 0;
    var installed = manager.ValidateInstallation();
    Protocol.Require(Path.GetFullPath(Environment.ProcessPath!).Equals(Path.Combine(installed.Directory, manager.Platform.Components.ExecutableName), manager.Platform.Components.PathComparison), "unregistered-executable");
    using var held = LocalFiles.AcquireLock(Path.Combine(vault.Root, "runtime", "supervisor.lock"));
    var self = manager.Platform.Components.CurrentProcess;
    var supervisorPath = Path.Combine(vault.Root, "runtime", "supervisor.json");
    LocalFiles.WriteAtomic(supervisorPath, Protocol.Encode(new RuntimeEndpoint(self.Pid, self.StartTime, "", "", "STARTING")));
    var stopPath = Path.Combine(vault.Root, "runtime", "stop.request");
    for (var attempt = 0; attempt < 4 && !manager.InMaintenance && !File.Exists(stopPath); attempt++)
    {
      var exitCode = await manager.Platform.Components.RunWorker(Path.Combine(installed.Directory, manager.Platform.Components.ExecutableName),
        ["serve", "--supervised", "--home", manager.Home, "--vault", vault.Root]);
      if (exitCode == 0 || manager.InMaintenance || File.Exists(stopPath)) return 0;
      await Task.Delay(TimeSpan.FromSeconds(1 << attempt));
    }
    LocalFiles.WriteAtomic(Path.Combine(vault.Root, "runtime", "endpoint.json"), Protocol.Encode(
      new RuntimeEndpoint(self.Pid, self.StartTime, "", "", "FAILED")));
    return 0; // Finite budget. A user action can retry ensure-running after diagnosing FAILED.
  }
  private static async Task<BrokerClient> RpcClient(ComponentManager manager, VaultRegistration vault, Dictionary<string, string?> options)
  {
    if (options.ContainsKey("admin")) return await manager.Management(vault);
    Protocol.Require(options.TryGetValue("client-file", out var file) && file is not null && options.ContainsKey("instance"), "client-options-required");
    var bytes = manager.Platform.Secrets.Unprotect(File.ReadAllBytes(LocalFiles.FullPath(file!)), "cli-secret:" + vault.VaultId);
    try
    {
      var access = Protocol.Decode<ClientAccess>(Protocol.Parse(bytes));
      var token = Crypto.Unb64(access.AccessToken, 32);
      try { return await BrokerClient.Connect(vault.VaultId, access.ClientId, options["instance"]!, token, platform: manager.Platform); }
      finally { CryptographicOperations.ZeroMemory(token); }
    }
    finally { CryptographicOperations.ZeroMemory(bytes); }
  }
  private static void SaveSecret<T>(ComponentManager manager, string path, string vaultId, T value)
  {
    var full = LocalFiles.FullPath(path);
    manager.Platform.Files.CreatePrivateDirectory(Path.GetDirectoryName(full)!);
    var plain = Protocol.Encode(value);
    try { LocalFiles.WriteAtomic(full, manager.Platform.Secrets.Protect(plain, "cli-secret:" + vaultId)); }
    finally { CryptographicOperations.ZeroMemory(plain); }
  }
  private static Dictionary<string, string?> ParseOptions(string[] args)
  {
    var result = new Dictionary<string, string?>(StringComparer.Ordinal);
    for (var i = 0; i < args.Length; i++)
    {
      Protocol.Require(args[i].StartsWith("--", StringComparison.Ordinal), "invalid-option");
      var name = args[i][2..];
      var value = i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal) ? args[++i] : null;
      Protocol.Require(result.TryAdd(name, value), "duplicate-option");
    }
    return result;
  }
  private static async Task<JsonElement> Input()
  {
    var buffer = new char[4096];
    var text = new StringBuilder();
    int count;
    while ((count = await Console.In.ReadAsync(buffer)) > 0)
    {
      Protocol.Require(text.Length + count <= Protocol.MaxMessageBytes, "message-too-large");
      text.Append(buffer, 0, count);
    }
    return Protocol.Parse(Encoding.UTF8.GetBytes(text.ToString()));
  }
  private static void Output<T>(T value) => Console.WriteLine(JsonSerializer.Serialize(value, Protocol.Json));
}
