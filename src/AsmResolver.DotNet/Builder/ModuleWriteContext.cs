using System.IO;
using AsmResolver.PE;
using AsmResolver.PE.File;

namespace AsmResolver.DotNet.Builder;

/// <summary>Provides the working state of a single module write across its pipeline stages.</summary>
public sealed class ModuleWriteContext
{
    internal ModuleWriteContext(ModuleDefinition module, Stream destination, ModuleWriteOptions options)
    {
        Module = module;
        Destination = destination;
        Options = options;
    }

    /// <summary>Gets the input module.</summary>
    public ModuleDefinition Module { get; }

    /// <summary>Gets the destination stream. The image is available after serialization.</summary>
    public Stream Destination { get; }

    /// <summary>Gets the options used for the write.</summary>
    public ModuleWriteOptions Options { get; }

    /// <summary>Gets the intermediate image after image construction.</summary>
    public PEImage? Image { get; internal set; }

    /// <summary>Gets the output token mapping after image construction.</summary>
    public ITokenMapping? TokenMapping { get; internal set; }

    /// <summary>Gets the PE file after file construction.</summary>
    public PEFile? File { get; internal set; }
}
