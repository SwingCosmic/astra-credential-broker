using System.IO.Pipes;

namespace Astra.Credentials;

// The byte-stream and CurrentUserOnly APIs used here are implemented by .NET on
// Windows and Unix. Do not add Windows ACL/access-rights overloads to this adapter.
// On Unix .NET emulates the pipe with a Unix domain socket and treats an absolute pipe
// name as the socket path. An optional location policy maps the protocol pipe name to
// that path (Linux: LinuxPipeLocation); without one the name is used unchanged.
internal sealed class NamedPipeTransport(Func<string, string>? location = null) : ILocalTransport
{
  internal string Resolve(string address) => location is null ? address : location(address);

  public async Task<Stream> Accept(string address, CancellationToken cancellationToken)
  {
    var pipe = new NamedPipeServerStream(Resolve(address), PipeDirection.InOut, 254,
      PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
    try { await pipe.WaitForConnectionAsync(cancellationToken); return pipe; }
    catch { pipe.Dispose(); throw; }
  }

  public async Task<Stream> Connect(string address, CancellationToken cancellationToken)
  {
    var pipe = new NamedPipeClientStream(".", Resolve(address), PipeDirection.InOut,
      PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
    try { await pipe.ConnectAsync(cancellationToken); return pipe; }
    catch { pipe.Dispose(); throw; }
  }
}
