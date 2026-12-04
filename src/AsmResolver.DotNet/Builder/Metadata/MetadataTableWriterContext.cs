using AsmResolver.PE.DotNet.Metadata.Tables;

namespace AsmResolver.DotNet.Builder.Metadata;

/// <summary>Provides access to a table buffer and its physical metadata table.</summary>
/// <param name="index">The table index.</param>
/// <param name="buffer">The table buffer used for materialization.</param>
/// <param name="table">The physical metadata table.</param>
public readonly struct MetadataTableWriterContext(TableIndex index, IMetadataTableBuffer buffer, IMetadataTable table)
{
    /// <summary>Gets the table index.</summary>
    public TableIndex Index { get; } = index;

    /// <summary>Gets the table buffer used for materialization.</summary>
    public IMetadataTableBuffer Buffer { get; } = buffer;

    /// <summary>Gets the physical metadata table, including its sorted rows after materialization.</summary>
    public IMetadataTable Table { get; } = table;
}
