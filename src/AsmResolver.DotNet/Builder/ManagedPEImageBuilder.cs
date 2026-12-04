using System;
using System.Linq;
using AsmResolver.DotNet.Code.Native;
using AsmResolver.DotNet.Serialized;
using AsmResolver.PE;
using AsmResolver.PE.DotNet;
using AsmResolver.PE.DotNet.VTableFixups;
using AsmResolver.PE.Exports;
using AsmResolver.PE.File;

namespace AsmResolver.DotNet.Builder
{
    /// <summary>
    /// Provides a default implementation of <see cref="IPEImageBuilder"/>.
    /// </summary>
    public class ManagedPEImageBuilder : IPEImageBuilder
    {
        /// <summary>
        /// Creates a new instance of the <see cref="ManagedPEImageBuilder"/> class, using the default  implementation
        /// of the <see cref="IDotNetDirectoryFactory"/>.
        /// </summary>
        public ManagedPEImageBuilder()
            : this(new DotNetDirectoryFactory())
        {
        }

        /// <summary>
        /// Creates a new instance of the <see cref="ManagedPEImageBuilder"/> class, and initializes a new
        /// .NET data directory factory using the provided metadata builder flags.
        /// </summary>
        public ManagedPEImageBuilder(MetadataBuilderFlags metadataBuilderFlags)
            : this(new DotNetDirectoryFactory(metadataBuilderFlags))
        {
        }

        /// <summary>
        /// Creates a new instance of the <see cref="ManagedPEImageBuilder"/> class, using the provided
        /// .NET data directory factory.
        /// </summary>
        public ManagedPEImageBuilder(IDotNetDirectoryFactory factory)
            : this(factory, new DiagnosticBag())
        {
        }

        /// <summary>
        /// Creates a new instance of the <see cref="ManagedPEImageBuilder"/> class, using the provided
        /// .NET data directory factory.
        /// </summary>
        public ManagedPEImageBuilder(IErrorListener errorListener)
            : this(new DotNetDirectoryFactory(), errorListener)
        {
        }

        /// <summary>
        /// Creates a new instance of the <see cref="ManagedPEImageBuilder"/> class, using the provided
        /// .NET data directory factory and error listener.
        /// </summary>
        public ManagedPEImageBuilder(IDotNetDirectoryFactory factory, IErrorListener errorListener)
        {
            DotNetDirectoryFactory = factory;
            ErrorListener = errorListener;
        }

        /// <summary>
        /// Gets or sets the factory responsible for constructing the .NET data directory.
        /// </summary>
        public IDotNetDirectoryFactory DotNetDirectoryFactory
        {
            get;
            set;
        }

        /// <summary>
        /// Gets or sets the object responsible for keeping track of diagnostics during the building process.
        /// </summary>
        public IErrorListener ErrorListener
        {
            get;
            set;
        }

        /// <summary>
        /// Gets or sets the callbacks used by this builder.
        /// </summary>
        public WriterOptions<PEImageWriterContext> Options { get; set; } = new();

        /// <inheritdoc />
        public PEImageBuildResult CreateImage(ModuleDefinition module)
        {
            var options = Options;
            options.Notify(WriterOperation.CreateImage, true, new PEImageWriterContext(module, null, null));
            var context = new PEImageBuildContext(ErrorListener);

            PEImage? image = null;
            ITokenMapping? tokenMapping = null;

            bool completed = false;
            try
            {
                // Create basic PE image skeleton.
                var source = (module as SerializedModuleDefinition)?.MixedModeSource;
                options.Notify(WriterOperation.CreateImageSkeleton, true, new PEImageWriterContext(module, image, tokenMapping));
                image = new ModulePEImage(source?.PEFile)
                {
                    MachineType = module.MachineType,
                    PEKind = module.PEKind,
                    Characteristics = module.FileCharacteristics,
                    SubSystem = module.SubSystem,
                    DllCharacteristics = module.DllCharacteristics,
                    Resources = module.NativeResourceDirectory,
                    TimeDateStamp = module.TimeDateStamp
                };

                options.Notify(WriterOperation.CreateImageSkeleton, false, new PEImageWriterContext(module, image, tokenMapping));

                // Construct new .NET directory.
                var symbolProvider = new NativeSymbolsProvider();
                options.Notify(WriterOperation.BuildManagedDirectory, true, new PEImageWriterContext(module, image, tokenMapping));
                var result = DotNetDirectoryFactory.CreateDotNetDirectory(
                    module,
                    symbolProvider,
                    context.ErrorListener);
                image.DotNetDirectory = result.Directory;
                tokenMapping = result.TokenMapping;

                if (source is not null)
                    PreserveNativeImage(module, source, image, tokenMapping);

                options.Notify(WriterOperation.BuildManagedDirectory, false, new PEImageWriterContext(module, image, tokenMapping));

                // Copy any collected imported native symbol over to the image.
                options.Notify(WriterOperation.CopyImports, true, new PEImageWriterContext(module, image, tokenMapping));
                foreach (var import in symbolProvider.GetImportedModules())
                    image.Imports.Add(import);

                options.Notify(WriterOperation.CopyImports, false, new PEImageWriterContext(module, image, tokenMapping));

                // Copy any collected exported native symbols over to the image.
                options.Notify(WriterOperation.CopyExports, true, new PEImageWriterContext(module, image, tokenMapping));
                var exportedSymbols = symbolProvider.GetExportedSymbols(out uint baseOrdinal).ToArray();
                if (exportedSymbols.Length > 0)
                {
                    image.Exports = new ExportDirectory(!Utf8String.IsNullOrEmpty(module.Name)
                        ? module.Name
                        : string.Empty)
                    {
                        BaseOrdinal = baseOrdinal
                    };

                    foreach (var export in exportedSymbols)
                        image.Exports.Entries.Add(export);
                }

                options.Notify(WriterOperation.CopyExports, false, new PEImageWriterContext(module, image, tokenMapping));

                // Copy any collected base relocations over to the image.
                options.Notify(WriterOperation.CopyRelocations, true, new PEImageWriterContext(module, image, tokenMapping));
                foreach (var relocation in symbolProvider.GetBaseRelocations())
                    image.Relocations.Add(relocation);

                options.Notify(WriterOperation.CopyRelocations, false, new PEImageWriterContext(module, image, tokenMapping));

                // Copy over debug data.
                options.Notify(WriterOperation.CopyDebugData, true, new PEImageWriterContext(module, image, tokenMapping));
                for (int i = 0; i < module.DebugData.Count; i++)
                    image.DebugData.Add(module.DebugData[i]);
                options.Notify(WriterOperation.CopyDebugData, false, new PEImageWriterContext(module, image, tokenMapping));
                completed = true;
            }
            catch (Exception ex)
            {
                context.ErrorListener.RegisterException(ex);
                context.ErrorListener.MarkAsFatal();
            }

            tokenMapping ??= new TokenMapping();
            if (image is not null && completed)
                options.Notify(WriterOperation.CreateImage, false, new PEImageWriterContext(module, image, tokenMapping));
            return new PEImageBuildResult(image, context.ErrorListener, tokenMapping);
        }

        private static void PreserveNativeImage(
            ModuleDefinition module, PEImage source, PEImage image, ITokenMapping tokenMapping)
        {
            if (image.MachineType != source.MachineType || image.PEKind != source.PEKind)
                throw new NotSupportedException("The machine type and PE format of an existing mixed-mode module must match its native code.");

            image.ImageBase = source.ImageBase;
            image.TlsDirectory = source.TlsDirectory;
            image.LoadConfiguration = source.LoadConfiguration;
            image.Exports = source.Exports;

            foreach (var import in source.Imports)
                image.Imports.Add(import);
            foreach (var relocation in source.Relocations)
                image.Relocations.Add(relocation);

            var original = source.DotNetDirectory!;
            var directory = image.DotNetDirectory!;
            if (directory.VTableFixups is { Count: > 0 })
                throw new NotSupportedException("Adding managed exports to an existing mixed-mode module is not supported.");

            directory.MajorRuntimeVersion = original.MajorRuntimeVersion;
            directory.MinorRuntimeVersion = original.MinorRuntimeVersion;
            if ((directory.Flags & DotNetDirectoryFlags.NativeEntryPoint) != 0)
                directory.EntryPoint = original.EntryPoint;

            directory.CodeManagerTable = original.CodeManagerTable;
            directory.ExportAddressTable = original.ExportAddressTable;
            directory.ManagedNativeHeader = original.ManagedNativeHeader;

            if (original.VTableFixups is not { Count: > 0 } fixups)
                return;

            var rebuiltFixups = new VTableFixupsDirectory();
            rebuiltFixups.UpdateOffsets(new RelocationParameters(fixups.Offset, fixups.Rva));
            foreach (var fixup in fixups)
            {
                var rebuilt = new VTableFixup(fixup.Tokens.Type);
                rebuilt.Tokens.UpdateOffsets(new RelocationParameters(fixup.Tokens.Offset, fixup.Tokens.Rva));
                foreach (var token in fixup.Tokens)
                {
                    if (!module.TryLookupMember(token, out var member)
                        || !tokenMapping.TryGetNewToken(member, out var newToken))
                    {
                        throw new InvalidOperationException($"VTable fixup references a missing member ({token}).");
                    }

                    rebuilt.Tokens.Add(newToken);
                }

                rebuiltFixups.Add(rebuilt);
            }

            directory.VTableFixups = rebuiltFixups;
        }

        private sealed class ModulePEImage : PEImage
        {
            public ModulePEImage(PEFile? file) => PEFile = file;

            public override PEFile? PEFile { get; }
        }
    }
}
