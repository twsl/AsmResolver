namespace AsmResolver.PE.Builder;

/// <summary>Provides access to the segment collections used to assemble a managed text section.</summary>
/// <param name="builderContext">The working state of the PE builder.</param>
/// <param name="sectionContents">The contents of the resulting text section.</param>
/// <param name="managedSegments">The managed segments once composed.</param>
public readonly struct ManagedTextSectionWriterContext(
    PEFileBuilderContext builderContext,
    SegmentBuilder sectionContents,
    SegmentBuilder? managedSegments)
{
    /// <summary>Gets the working state of the PE builder.</summary>
    public PEFileBuilderContext BuilderContext { get; } = builderContext;

    /// <summary>Gets the contents of the resulting text section.</summary>
    public SegmentBuilder SectionContents { get; } = sectionContents;

    /// <summary>Gets the managed segments once composed, before attachment to the section.</summary>
    public SegmentBuilder? ManagedSegments { get; } = managedSegments;
}
