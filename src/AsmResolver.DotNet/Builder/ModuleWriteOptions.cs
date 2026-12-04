using System;
using AsmResolver.PE.Builder;
using AsmResolver.PE.DotNet.StrongName;
using AsmResolver.PE.File;

namespace AsmResolver.DotNet.Builder;

/// <summary>Configures a complete module write, including its optional finalization steps.</summary>
public sealed class ModuleWriteOptions
{
    /// <summary>Gets or sets the builder for the intermediate PE image.</summary>
    public IPEImageBuilder ImageBuilder { get; set; } = new ManagedPEImageBuilder();

    /// <summary>Gets or sets the builder for the PE file.</summary>
    public IPEFileBuilder FileBuilder { get; set; } = new ManagedPEFileBuilder();

    /// <summary>Gets the module-wide callbacks.</summary>
    public WriterOptions<ModuleWriteContext> Operations { get; } = new();

    /// <summary>Gets or sets callbacks for PE serialization, overriding those provided by the PE file builder.</summary>
    public WriterOptions<PEFileWriterContext>? FileWriteOptions { get; set; }

    /// <summary>
    /// Gets or sets a symbol writer that runs with the final token mapping before PE layout.
    /// The writer can add a debug directory entry to the intermediate image.
    /// </summary>
    public Action<ModuleWriteContext>? WriteSymbols { get; set; }

    /// <summary>
    /// Gets or sets the signer. Configure the module and directory factory to reserve the signature before building.
    /// Signing requires a readable, writable and seekable PE output stream.
    /// </summary>
    public StrongNameSigner? StrongNameSigner { get; set; }

    /// <summary>Gets or sets whether to calculate and patch the checksum after signing.</summary>
    public bool AddCheckSum { get; set; }

    /// <summary>Occurs at completed pipeline stages with a fraction between zero and one.</summary>
    public event Action<double>? ProgressUpdated;

    internal void ReportProgress(double value) => ProgressUpdated?.Invoke(value);
}
