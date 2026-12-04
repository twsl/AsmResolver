using AsmResolver.PE.DotNet.Metadata.Tables;

namespace AsmResolver.DotNet.Builder;

/// <summary>Provides access to a method and its emitted metadata row during body serialization.</summary>
/// <param name="buffer">The working .NET directory buffer.</param>
/// <param name="method">The method being serialized.</param>
/// <param name="token">The method's assigned output token.</param>
public readonly struct MethodBodyWriterContext(DotNetDirectoryBuffer buffer, MethodDefinition method, MetadataToken token)
{
    /// <summary>Gets the working .NET directory buffer.</summary>
    public DotNetDirectoryBuffer Buffer { get; } = buffer;

    /// <summary>Gets the method being serialized.</summary>
    public MethodDefinition Method { get; } = method;

    /// <summary>Gets the method's assigned output token.</summary>
    public MetadataToken Token { get; } = token;

    /// <summary>Gets a reference to the emitted row, allowing replacement of its body segment.</summary>
    public ref MethodDefinitionRow Row =>
        ref Buffer.Metadata.TablesStream.GetTable<MethodDefinitionRow>(TableIndex.Method).GetRowRef(Token.Rid);
}
