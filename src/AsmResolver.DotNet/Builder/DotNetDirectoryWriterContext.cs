using AsmResolver.DotNet.Builder.Discovery;

namespace AsmResolver.DotNet.Builder;

/// <summary>
/// Provides the working state for a writer callback.
/// </summary>
/// <param name="module">The current module, if available at this stage.</param>
/// <param name="buffer">The current buffer, if available at this stage.</param>
/// <param name="result">The current result, if available at this stage.</param>
/// <param name="discoveredMembers">The member lists used to assign output tokens.</param>
public readonly struct DotNetDirectoryWriterContext(
    ModuleDefinition module,
    DotNetDirectoryBuffer? buffer,
    DotNetDirectoryBuildResult? result,
    MemberDiscoveryResult? discoveredMembers = null)
{
    /// <summary>Gets the current module, if available at this stage.</summary>
    public ModuleDefinition Module { get; } = module;

    /// <summary>Gets the current buffer, if available at this stage.</summary>
    public DotNetDirectoryBuffer? Buffer { get; } = buffer;

    /// <summary>Gets the current result, if available at this stage.</summary>
    public DotNetDirectoryBuildResult? Result { get; } = result;

    /// <summary>Gets the discovered members once discovery has completed.</summary>
    public MemberDiscoveryResult? DiscoveredMembers { get; } = discoveredMembers;
}
