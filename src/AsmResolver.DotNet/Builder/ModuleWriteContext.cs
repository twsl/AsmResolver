using System;
using System.IO;
using AsmResolver.IO;
using AsmResolver.PE.Debug;
using AsmResolver.PE.DotNet.Metadata;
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

    /// <summary>
    /// Writes caller-provided portable PDB metadata and links the sidecar to the intermediate PE image.
    /// The caller must ensure that symbol tokens match the output token mapping.
    /// </summary>
    /// <param name="metadata">The portable PDB metadata, including its #Pdb stream and content ID.</param>
    /// <param name="destination">The stream receiving the PDB data.</param>
    /// <param name="path">The PDB path to record in the CodeView entry.</param>
    public void WritePortablePdb(MetadataDirectory metadata, Stream destination, string path)
    {
        if (Image is not { } image || File is not null)
            throw new InvalidOperationException("Portable PDB data must be written before building the PE file.");
        if (metadata is null)
            throw new ArgumentNullException(nameof(metadata));
        if (destination is null)
            throw new ArgumentNullException(nameof(destination));
        if (ReferenceEquals(destination, Destination))
            throw new ArgumentException("PDB output requires a separate stream.", nameof(destination));
        if (string.IsNullOrEmpty(path))
            throw new ArgumentException("A PDB path is required.", nameof(path));

        var pdb = metadata.GetStream<PdbStream>();
        var id = new BinaryStreamReader(pdb.Id);
        var guid = new Guid(id.ReadBytes(16));
        uint stamp = id.ReadUInt32();

        metadata.Write(new BinaryStreamWriter(destination));
        for (int i = image.DebugData.Count - 1; i >= 0; i--)
        {
            if (image.DebugData[i].Contents?.Type == DebugDataType.CodeView)
                image.DebugData.RemoveAt(i);
        }

        image.DebugData.Add(new DebugDataEntry(new RsdsDataSegment { Guid = guid, Age = 1, Path = path })
        {
            TimeDateStamp = stamp,
            MajorVersion = 0x0100,
            MinorVersion = 0x504D
        });
    }
}
