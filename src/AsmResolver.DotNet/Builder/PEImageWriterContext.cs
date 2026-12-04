using AsmResolver.PE;

namespace AsmResolver.DotNet.Builder;

/// <summary>
/// Provides the working state for a writer callback.
/// </summary>
/// <param name="module">The current module, if available at this stage.</param>
/// <param name="image">The current image, if available at this stage.</param>
/// <param name="tokenMapping">The current tokenmapping, if available at this stage.</param>
public readonly struct PEImageWriterContext(ModuleDefinition module, PEImage? image, ITokenMapping? tokenMapping)
{
    /// <summary>Gets the current module, if available at this stage.</summary>
    public ModuleDefinition Module { get; } = module;

    /// <summary>Gets the current image, if available at this stage.</summary>
    public PEImage? Image { get; } = image;

    /// <summary>Gets the current tokenmapping, if available at this stage.</summary>
    public ITokenMapping? TokenMapping { get; } = tokenMapping;
}
