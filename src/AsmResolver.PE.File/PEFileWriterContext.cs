using AsmResolver.IO;

namespace AsmResolver.PE.File;

/// <summary>
/// Provides the working state for a writer callback.
/// </summary>
/// <param name="file">The current file, if available at this stage.</param>
/// <param name="writer">The current writer, if available at this stage.</param>
/// <param name="sectionIndex">The current sectionindex, if available at this stage.</param>
public readonly struct PEFileWriterContext(PEFile file, BinaryStreamWriter writer, int? sectionIndex)
{
    /// <summary>Gets the current file, if available at this stage.</summary>
    public PEFile File { get; } = file;

    /// <summary>Gets the current writer, if available at this stage.</summary>
    public BinaryStreamWriter Writer { get; } = writer;

    /// <summary>Gets the current sectionindex, if available at this stage.</summary>
    public int? SectionIndex { get; } = sectionIndex;
}
