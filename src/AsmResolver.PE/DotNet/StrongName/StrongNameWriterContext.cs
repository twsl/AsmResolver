using System.IO;
using AsmResolver.PE.DotNet.Metadata.Tables;

namespace AsmResolver.PE.DotNet.StrongName;

/// <summary>Provides access to a serialized image during strong-name signing.</summary>
/// <param name="imageStream">The stream containing the image.</param>
/// <param name="hashAlgorithm">The hash algorithm used for signing.</param>
public readonly struct StrongNameWriterContext(Stream imageStream, AssemblyHashAlgorithm hashAlgorithm)
{
    /// <summary>Gets the stream containing the image.</summary>
    public Stream ImageStream { get; } = imageStream;

    /// <summary>Gets the hash algorithm used for signing.</summary>
    public AssemblyHashAlgorithm HashAlgorithm { get; } = hashAlgorithm;
}
