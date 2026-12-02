namespace AsmResolver;

/// <summary>
/// Identifies a step in the assembly writing pipeline.
/// </summary>
public enum WriterOperation
{
    /// <summary>The DiscoverMembers operation.</summary>
    DiscoverMembers,

    /// <summary>The CreateDirectoryBuffer operation.</summary>
    CreateDirectoryBuffer,

    /// <summary>The MaterializeDirectory operation.</summary>
    MaterializeDirectory,

    /// <summary>The DefineModule operation.</summary>
    DefineModule,

    /// <summary>The ImportBasicTables operation.</summary>
    ImportBasicTables,

    /// <summary>The DefineTypes operation.</summary>
    DefineTypes,

    /// <summary>The ImportTypeSpecs operation.</summary>
    ImportTypeSpecs,

    /// <summary>The DefineMethods operation.</summary>
    DefineMethods,

    /// <summary>The ImportMemberRefs operation.</summary>
    ImportMemberRefs,

    /// <summary>The DefineFields operation.</summary>
    DefineFields,

    /// <summary>The DefineProperties operation.</summary>
    DefineProperties,

    /// <summary>The DefineEvents operation.</summary>
    DefineEvents,

    /// <summary>The DefineParameters operation.</summary>
    DefineParameters,

    /// <summary>The ImportRemainingTables operation.</summary>
    ImportRemainingTables,

    /// <summary>The FinalizeTypes operation.</summary>
    FinalizeTypes,

    /// <summary>The DefineAssembly operation.</summary>
    DefineAssembly,

    /// <summary>The DefineResources operation.</summary>
    DefineResources,

    /// <summary>The FinalizeModule operation.</summary>
    FinalizeModule,

    /// <summary>The CreateDotNetDirectory operation.</summary>
    CreateDotNetDirectory,

    /// <summary>The CreateImage operation.</summary>
    CreateImage,

    /// <summary>The CreateImageSkeleton operation.</summary>
    CreateImageSkeleton,

    /// <summary>The BuildManagedDirectory operation.</summary>
    BuildManagedDirectory,

    /// <summary>The CopyImports operation.</summary>
    CopyImports,

    /// <summary>The CopyExports operation.</summary>
    CopyExports,

    /// <summary>The CopyRelocations operation.</summary>
    CopyRelocations,

    /// <summary>The CopyDebugData operation.</summary>
    CopyDebugData,

    /// <summary>The BuildDataDirectories operation.</summary>
    BuildDataDirectories,

    /// <summary>The CreateSections operation.</summary>
    CreateSections,

    /// <summary>The ComputeHeaders operation.</summary>
    ComputeHeaders,

    /// <summary>The CreateFile operation.</summary>
    CreateFile,

    /// <summary>The Layout operation.</summary>
    Layout,

    /// <summary>The WriteDosHeader operation.</summary>
    WriteDosHeader,

    /// <summary>The WriteNtHeaders operation.</summary>
    WriteNtHeaders,

    /// <summary>The WriteSectionHeaders operation.</summary>
    WriteSectionHeaders,

    /// <summary>The WriteExtraSectionData operation.</summary>
    WriteExtraSectionData,

    /// <summary>The WriteSection operation.</summary>
    WriteSection,

    /// <summary>The WriteEofData operation.</summary>
    WriteEofData,

    /// <summary>The WriteFile operation.</summary>
    WriteFile,

    /// <summary>Reserves space for the strong-name signature.</summary>
    ReserveStrongName,

    /// <summary>Serializes an individual method body.</summary>
    SerializeMethodBody,

    /// <summary>Signs a serialized image.</summary>
    SignStrongName,

    /// <summary>Applies final metadata stream ordering and encoding settings.</summary>
    FinalizeMetadataStreams,

    /// <summary>Writes the COFF file header.</summary>
    WriteCoffHeader,

    /// <summary>Writes the optional PE header.</summary>
    WriteOptionalHeader,

    /// <summary>Writes an individual section header.</summary>
    WriteSectionHeader,

    /// <summary>Serializes method bodies and finalizes method and parameter rows.</summary>
    FinalizeMethods,

    /// <summary>Sorts interface implementations, assigns their tokens, and emits their custom attributes.</summary>
    FinalizeInterfaceImplementations,

    /// <summary>Sorts generic parameters, assigns their tokens, and emits their constraints and custom attributes.</summary>
    FinalizeGenericParameters,

    /// <summary>Calculates and patches the PE checksum.</summary>
    WritePECheckSum,

    /// <summary>Runs the complete module writer pipeline.</summary>
    WriteModule,

    /// <summary>Writes symbols using the built image and output token mapping.</summary>
    WriteSymbols,

    /// <summary>Composes the CLR directory, metadata, method, and resource segments.</summary>
    ComposeManagedSegments,

    /// <summary>Attaches managed and native content to the text section.</summary>
    AttachTextSectionSegments,

    /// <summary>Allocates output tokens for managed type and member definitions.</summary>
    AllocateDefinitionTokens,

    /// <summary>Flushes a table buffer into a physical metadata table, sorting rows when required.</summary>
    FlushMetadataTable,
}
