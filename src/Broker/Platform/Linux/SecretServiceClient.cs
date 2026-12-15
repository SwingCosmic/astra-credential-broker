using System.Runtime.Versioning;
using Tmds.DBus.Protocol;

namespace Astra.Credentials;

// Minimal org.freedesktop.Secret.Service client (GNOME Keyring, KWallet >= 5.97,
// KeePassXC) over the user's D-Bus session bus. Only the calls the broker needs are
// implemented: OpenSession("plain"), SearchItems, Unlock (+ Prompt), GetSecret and
// Collection.CreateItem on the "default" alias.
//
// The "plain" transfer algorithm is used. The session bus only accepts connections from
// the same OS user, which is also the boundary of the keyring itself; see docs/linux.md.
[SupportedOSPlatform("linux")]
internal sealed class SecretServiceClient(string? address = null)
{
  private const string Service = "org.freedesktop.secrets";
  private const string ServicePath = "/org/freedesktop/secrets";
  private const string ServiceInterface = "org.freedesktop.Secret.Service";
  private const string ItemInterface = "org.freedesktop.Secret.Item";
  private const string CollectionInterface = "org.freedesktop.Secret.Collection";
  private const string PromptInterface = "org.freedesktop.Secret.Prompt";
  private const string NoPrompt = "/";
  internal static readonly TimeSpan CallTimeout = TimeSpan.FromSeconds(15);
  internal static readonly TimeSpan PromptTimeout = TimeSpan.FromMinutes(2);

  /// <summary>Returns the secret of every unlocked or unlockable item matching all attributes, ordered by object path.</summary>
  public List<byte[]> Find(IReadOnlyDictionary<string, string> attributes) => Run(async connection =>
  {
    var session = await OpenSession(connection);
    var (unlocked, locked) = await SearchItems(connection, attributes);
    if (locked.Length > 0)
    {
      await Unlock(connection, locked);
      (unlocked, locked) = await SearchItems(connection, attributes);
      if (locked.Length > 0) throw new BrokerException("secret-service-locked");
    }
    var result = new List<byte[]>();
    foreach (var item in unlocked.Order(StringComparer.Ordinal)) result.Add(await GetSecret(connection, item, session));
    return result;
  });

  /// <summary>Adds a new item to the default collection; never replaces an existing item.</summary>
  public void Create(string label, IReadOnlyDictionary<string, string> attributes, byte[] secret, string contentType) => Run(async connection =>
  {
    var session = await OpenSession(connection);
    var collection = await Call(connection, ServicePath, ServiceInterface, "ReadAlias", "s",
      (ref MessageWriter writer) => writer.WriteString("default"), (Message m, object? _) => m.GetBodyReader().ReadObjectPathAsString());
    if (collection == NoPrompt) throw new BrokerException("secret-service-no-default-keyring");
    await Unlock(connection, [collection]);
    var (_, prompt) = await Call(connection, collection, CollectionInterface, "CreateItem", "a{sv}(oayays)b", (ref MessageWriter writer) =>
    {
      var properties = writer.WriteDictionaryStart();
      writer.WriteDictionaryEntryStart();
      writer.WriteString("org.freedesktop.Secret.Item.Label");
      writer.WriteVariantString(label);
      writer.WriteDictionaryEntryStart();
      writer.WriteString("org.freedesktop.Secret.Item.Attributes");
      writer.WriteSignature("a{ss}");
      WriteAttributes(ref writer, attributes);
      writer.WriteDictionaryEnd(properties);
      writer.WriteStructureStart();
      writer.WriteObjectPath(session);
      writer.WriteArray(Array.Empty<byte>());
      writer.WriteArray(secret);
      writer.WriteString(contentType);
      writer.WriteBool(false);
    }, (Message m, object? _) =>
    {
      var reader = m.GetBodyReader();
      return (reader.ReadObjectPathAsString(), reader.ReadObjectPathAsString());
    });
    if (prompt != NoPrompt) await Prompt(connection, prompt);
    return true;
  });

  private T Run<T>(Func<DBusConnection, Task<T>> action)
  {
    try
    {
      // Run outside any caller SynchronizationContext; the broker APIs using this are synchronous.
      return Task.Run(async () =>
      {
        var bus = address ?? DBusAddress.Session;
        if (string.IsNullOrEmpty(bus)) throw new BrokerException("secret-service-unavailable");
        using var connection = new DBusConnection(bus);
        await connection.ConnectAsync().AsTask().WaitAsync(CallTimeout);
        return await action(connection);
      }).GetAwaiter().GetResult();
    }
    catch (BrokerException) { throw; }
    catch (DBusErrorReplyException ex) when (ex.ErrorName is "org.freedesktop.Secret.Error.IsLocked") { throw new BrokerException("secret-service-locked"); }
    catch (DBusErrorReplyException ex) when (ex.ErrorName is "org.freedesktop.DBus.Error.ServiceUnknown" or "org.freedesktop.DBus.Error.NameHasNoOwner"
      or "org.freedesktop.DBus.Error.Spawn.ChildExited" or "org.freedesktop.DBus.Error.Spawn.Failed" or "org.freedesktop.DBus.Error.UnknownObject")
    { throw new BrokerException("secret-service-unavailable"); }
    catch (DBusErrorReplyException) { throw new BrokerException("secret-service-failed"); }
    catch (TimeoutException) { throw new BrokerException("secret-service-timeout"); }
    catch (Exception ex) when (ex is DBusExceptionBase or IOException or System.Net.Sockets.SocketException or InvalidOperationException or NotSupportedException)
    { throw new BrokerException("secret-service-unavailable"); }
  }

  private static Task<string> OpenSession(DBusConnection connection) => Call(connection, ServicePath, ServiceInterface, "OpenSession", "sv",
    (ref MessageWriter writer) => { writer.WriteString("plain"); writer.WriteVariantString(""); },
    (Message m, object? _) =>
    {
      var reader = m.GetBodyReader();
      _ = reader.ReadVariantValue();
      return reader.ReadObjectPathAsString();
    });

  private static Task<(string[] Unlocked, string[] Locked)> SearchItems(DBusConnection connection, IReadOnlyDictionary<string, string> attributes) =>
    Call(connection, ServicePath, ServiceInterface, "SearchItems", "a{ss}", (ref MessageWriter writer) => WriteAttributes(ref writer, attributes),
      (Message m, object? _) =>
      {
        var reader = m.GetBodyReader();
        var unlocked = reader.ReadArrayOfObjectPath().Select(path => path.ToString()).ToArray();
        var locked = reader.ReadArrayOfObjectPath().Select(path => path.ToString()).ToArray();
        return (unlocked, locked);
      });

  private static async Task Unlock(DBusConnection connection, string[] objects)
  {
    var (_, prompt) = await Call(connection, ServicePath, ServiceInterface, "Unlock", "ao",
      (ref MessageWriter writer) => writer.WriteArray(objects.Select(path => new ObjectPath(path)).ToArray()),
      (Message m, object? _) =>
      {
        var reader = m.GetBodyReader();
        return (reader.ReadArrayOfObjectPath(), reader.ReadObjectPathAsString());
      });
    if (prompt != NoPrompt) await Prompt(connection, prompt);
  }

  private static Task<byte[]> GetSecret(DBusConnection connection, string item, string session) =>
    Call(connection, item, ItemInterface, "GetSecret", "o", (ref MessageWriter writer) => writer.WriteObjectPath(session),
      (Message m, object? _) =>
      {
        var reader = m.GetBodyReader();
        reader.AlignStruct();
        _ = reader.ReadObjectPathAsString();
        _ = reader.ReadArrayOfByte();
        var value = reader.ReadArrayOfByte();
        _ = reader.ReadString();
        return value;
      });

  // A prompt is shown by the desktop (for example to unlock the login keyring). Without a
  // desktop prompter the service dismisses it or never completes; both fail closed.
  private static async Task Prompt(DBusConnection connection, string prompt)
  {
    var completed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
    using var watch = await connection.WatchSignalAsync(null!, prompt, PromptInterface, "Completed",
      (Message m, object? _) => m.GetBodyReader().ReadBool(),
      (Notification<bool> notification) =>
      {
        if (notification.HasValue) completed.TrySetResult(notification.Value);
        else if (notification.IsCompletion) completed.TrySetException(new BrokerException("secret-service-unavailable"));
      },
      ObserverFlags.None, false, null);
    await Call(connection, prompt, PromptInterface, "Prompt", "s", (ref MessageWriter writer) => writer.WriteString(""),
      (Message m, object? _) => true);
    bool dismissed;
    try { dismissed = await completed.Task.WaitAsync(PromptTimeout); }
    catch (TimeoutException) { throw new BrokerException("secret-service-prompt-timeout"); }
    if (dismissed) throw new BrokerException("secret-service-locked");
  }

  private static void WriteAttributes(ref MessageWriter writer, IReadOnlyDictionary<string, string> attributes)
  {
    var start = writer.WriteDictionaryStart();
    foreach (var (key, value) in attributes.OrderBy(pair => pair.Key, StringComparer.Ordinal))
    {
      writer.WriteDictionaryEntryStart();
      writer.WriteString(key);
      writer.WriteString(value);
    }
    writer.WriteDictionaryEnd(start);
  }

  private delegate void BodyWriter(ref MessageWriter writer);

  private static Task<T> Call<T>(DBusConnection connection, string path, string @interface, string member, string signature,
    BodyWriter body, MessageValueReader<T> reader)
  {
    MessageBuffer Create()
    {
      var writer = connection.GetMessageWriter();
      try
      {
        writer.WriteMethodCallHeader(destination: Service, path: path, @interface: @interface, member: member, signature: signature);
        body(ref writer);
        return writer.CreateMessage();
      }
      finally { writer.Dispose(); }
    }
    return connection.CallMethodAsync(Create(), reader).WaitAsync(CallTimeout);
  }
}
