using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Astra.Credentials;

internal sealed record SecretServiceEnvelope(string Format, string KeyId, SealedBytes Box);
internal sealed record SecretServiceKeyMaterial(string KeyId, string Key);

// Linux desktop replacement for DPAPI CurrentUser. A random 256-bit wrapping key is kept
// as one item in the user's Secret Service keyring (unlocked with the desktop login);
// key slot files contain only AES-256-GCM ciphertext bound to the key id and purpose.
// No plaintext key ever reaches the broker's files. When no Secret Service is reachable
// the operation fails with "secret-service-*" instead of falling back to weaker storage.
[SupportedOSPlatform("linux")]
internal sealed class SecretServiceProtector : ISecretProtector
{
  internal const string EnvelopeFormat = "astra-credential-broker.secret-service.v1";
  internal const string Schema = "io.github.swingcosmic.AstraCredentialBroker.StorageKey";
  internal const string ItemLabel = "Astra Credential Broker storage key";
  private readonly ISecretServiceStore store;
  private readonly Lock gate = new();
  private readonly Dictionary<string, byte[]> keys = new(StringComparer.Ordinal);
  private string? currentKeyId;

  public SecretServiceProtector(ISecretServiceStore? store = null) => this.store = store ?? new DBusSecretServiceStore(new SecretServiceClient());

  public string FileExtension => ".sskey";

  public byte[] Protect(byte[] value, string purpose)
  {
    var (keyId, key) = Current();
    return Protocol.Encode(new SecretServiceEnvelope(EnvelopeFormat, keyId, Crypto.Encrypt(key, value, Aad(keyId, purpose))));
  }

  public byte[] Unprotect(byte[] value, string purpose)
  {
    var envelope = Protocol.Decode<SecretServiceEnvelope>(Protocol.Parse(value));
    Protocol.Require(envelope.Format == EnvelopeFormat && envelope.Box is not null, "secret-format-unsupported");
    Protocol.Id(envelope.KeyId);
    return Crypto.Decrypt(Key(envelope.KeyId), envelope.Box!, Aad(envelope.KeyId, purpose));
  }

  private static byte[] Aad(string keyId, string purpose) =>
    CanonicalJson.Of(new[] { "astra-credential-broker.v1", "secret-service", keyId, purpose });

  internal static Dictionary<string, string> Attributes(string? keyId)
  {
    var attributes = new Dictionary<string, string>(StringComparer.Ordinal)
    {
      ["xdg:schema"] = Schema,
      ["application"] = "astra-credential-broker",
      ["astra-key-format"] = "v1",
    };
    if (keyId is not null) attributes["astra-key-id"] = keyId;
    return attributes;
  }

  private (string KeyId, byte[] Key) Current()
  {
    lock (gate)
    {
      if (currentKeyId is not null) return (currentKeyId, keys[currentKeyId]);
      // Reuse the user's existing storage key (lowest object path wins, so concurrent
      // first-time creators converge); create one only when none exists yet.
      var existing = Load(Attributes(null));
      if (existing.Count == 0)
      {
        var created = new SecretServiceKeyMaterial(Crypto.RandomId(), Crypto.B64(RandomNumberGenerator.GetBytes(32)));
        var bytes = Protocol.Encode(created);
        try { store.Create(ItemLabel, Attributes(created.KeyId), bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
        existing = Load(Attributes(created.KeyId));
        Protocol.Require(existing.Count == 1 && existing[0].KeyId == created.KeyId, "secret-service-readback-failed");
      }
      currentKeyId = existing[0].KeyId;
      return (currentKeyId, keys[currentKeyId]);
    }
  }

  private byte[] Key(string keyId)
  {
    lock (gate)
    {
      if (keys.TryGetValue(keyId, out var cached)) return cached;
      _ = Load(Attributes(keyId));
      return keys.TryGetValue(keyId, out var key) ? key : throw new BrokerException("secret-service-key-missing");
    }
  }

  // Parses matching items into the in-process cache. Malformed items are ignored.
  private List<(string KeyId, byte[] Key)> Load(Dictionary<string, string> attributes)
  {
    var result = new List<(string, byte[])>();
    foreach (var secret in store.Find(attributes))
    {
      try
      {
        var material = Protocol.Decode<SecretServiceKeyMaterial>(Protocol.Parse(secret));
        Protocol.Id(material.KeyId);
        if (attributes.TryGetValue("astra-key-id", out var expected) && expected != material.KeyId) continue;
        var key = Crypto.Unb64(material.Key, 32);
        if (key.Length != 32) continue;
        if (!keys.ContainsKey(material.KeyId)) keys[material.KeyId] = key;
        result.Add((material.KeyId, keys[material.KeyId]));
      }
      catch (Exception ex) when (ex is BrokerException or System.Text.Json.JsonException or FormatException) { }
      finally { CryptographicOperations.ZeroMemory(secret); }
    }
    return result;
  }
}

// Storage seam so the envelope logic is unit-testable without a session bus.
internal interface ISecretServiceStore
{
  List<byte[]> Find(IReadOnlyDictionary<string, string> attributes);
  void Create(string label, IReadOnlyDictionary<string, string> attributes, byte[] secret);
}

[SupportedOSPlatform("linux")]
internal sealed class DBusSecretServiceStore(SecretServiceClient client) : ISecretServiceStore
{
  public List<byte[]> Find(IReadOnlyDictionary<string, string> attributes) => client.Find(attributes);
  public void Create(string label, IReadOnlyDictionary<string, string> attributes, byte[] secret) =>
    client.Create(label, attributes, secret, "application/json");
}
