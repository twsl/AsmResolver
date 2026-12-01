using AsmResolver.PE.File;

namespace AsmResolver.PE.Builder;

/// <summary>
/// Provides the working state for a writer callback.
/// </summary>
/// <typeparam name="TContext">The working state of the file builder.</typeparam>
/// <param name="context">The current context, if available at this stage.</param>
/// <param name="file">The current file, if available at this stage.</param>
public readonly struct PEFileBuildWriterContext<TContext>(TContext context, PEFile file)
    where TContext : PEFileBuilderContext
{
    /// <summary>Gets the current context, if available at this stage.</summary>
    public TContext Context { get; } = context;

    /// <summary>Gets the current file, if available at this stage.</summary>
    public PEFile File { get; } = file;
}
