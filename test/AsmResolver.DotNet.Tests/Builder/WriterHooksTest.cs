using System;
using System.Security.Cryptography;
using AsmResolver.PE;
using AsmResolver.PE.Debug;
using AsmResolver.PE.DotNet.StrongName;
using System.Collections.Generic;
using System.IO;
using AsmResolver.DotNet.Builder;
using AsmResolver.PE.Builder;
using AsmResolver.PE.File;
using AsmResolver.PE.DotNet.Metadata;
using AsmResolver.PE.DotNet.Metadata.Tables;
using AsmResolver.PE.Win32Resources;
using Xunit;

namespace AsmResolver.DotNet.Tests.Builder;

public class WriterHooksTest
{
    [Fact]
    public void MutationsSurviveModuleWrite()
    {
        var module = ModuleDefinition.FromBytes(Properties.Resources.HelloWorld, TestReaderParameters);
        var directoryFactory = new DotNetDirectoryFactory();
        var imageBuilder = new ManagedPEImageBuilder(directoryFactory);
        var fileBuilder = new ManagedPEFileBuilder();
        var writeOptions = new WriterOptions<PEFileWriterContext>();
        var milestones = new List<string>();

        imageBuilder.Options.BeforeOperation += (operation, context) =>
        {
            if (operation == WriterOperation.CreateImage)
                context.Module.Name = "Hooked.exe";
        };
        directoryFactory.Options.BeforeOperation += (operation, _) =>
        {
            if (operation == WriterOperation.FinalizeMethods)
                milestones.Add("before bodies");
        };
        directoryFactory.Options.AfterOperation += (operation, _) =>
        {
            if (operation == WriterOperation.FinalizeMethods)
                milestones.Add("after bodies");
        };
        directoryFactory.MethodBodyOptions.AfterOperation += (operation, context) =>
        {
            if (operation == WriterOperation.SerializeMethodBody && context.Row.Body is { IsBounded: true })
                milestones.Add("body");
        };
        fileBuilder.Options.AfterOperation += (operation, context) =>
        {
            if (operation == WriterOperation.CreateSections)
            {
                context.File.Sections[0].Name = ".hooked";
                milestones.Add("sections");
            }
        };
        writeOptions.AfterOperation += (operation, context) =>
        {
            if (operation == WriterOperation.Layout)
            {
                Assert.True(context.File.Sections[0].Rva > 0);
                milestones.Add("layout");
            }
            if (operation == WriterOperation.WriteFile)
            {
                Assert.True(context.Writer.Length > 0);
                milestones.Add("written");
            }
        };

        using var output = new MemoryStream();
        module.Write(output, imageBuilder, fileBuilder, writeOptions);

        byte[] image = output.ToArray();
        Assert.Equal("Hooked.exe", ModuleDefinition.FromBytes(image).Name?.ToString());
        Assert.Equal(".hooked", PEFile.FromBytes(image).Sections[0].Name.ToString());
        Assert.Equal("before bodies", milestones[0]);
        Assert.Equal("after bodies", milestones[^4]);
        Assert.All(milestones.GetRange(1, milestones.Count - 5), milestone => Assert.Equal("body", milestone));
        Assert.Contains("body", milestones);
        Assert.Equal(new[] { "sections", "layout", "written" }, milestones.GetRange(milestones.Count - 3, 3));
    }

    [Fact]
    public void CheckSumCoversAnImageWithAnOddLengthAndIgnoresTheExistingField()
    {
        var module = ModuleDefinition.FromBytes(Properties.Resources.HelloWorld, TestReaderParameters);
        var file = new ManagedPEFileBuilder().CreateFile(module.ToPEImage());
        file.AddCheckSum = true;
        file.EofData = new DataSegment(new byte[] { 0xAB });
        file.OptionalHeader.CheckSum = 0xFFFFFFFF;
        var events = new List<string>();
        file.WriteOptions.BeforeOperation += (operation, _) =>
        {
            if (operation == WriterOperation.WritePECheckSum)
                events.Add("before");
        };
        file.WriteOptions.AfterOperation += (operation, _) =>
        {
            if (operation == WriterOperation.WritePECheckSum)
                events.Add("after");
        };

        using var output = new MemoryStream();
        file.Write(output);

        byte[] image = output.ToArray();
        int checksumOffset = (int) file.OptionalHeader.Offset + 64;
        uint sum = 0;
        for (int i = 0; i < image.Length; i += 2)
        {
            if (i == checksumOffset || i == checksumOffset + 2)
                continue;

            sum += i + 1 == image.Length ? image[i] : (uint) (image[i] | image[i + 1] << 8);
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        Assert.Equal(1, image.Length % 2);
        Assert.Equal(sum + (uint) image.Length, PEFile.FromBytes(image).OptionalHeader.CheckSum);
        Assert.Equal(image.LongLength, output.Position);
        Assert.Equal(new[] { "before", "after" }, events);
    }

    [Fact]
    public void ModulePipelineRunsSymbolsBeforeLayoutAndChecksumAfterSigning()
    {
        var module = ModuleDefinition.FromBytes(Properties.Resources.HelloWorld, TestReaderParameters);
        using var rsa = RSA.Create(1024);
        var key = new StrongNamePrivateKey(rsa.ExportParameters(true));
        var options = new ModuleWriteOptions
        {
            ImageBuilder = new ManagedPEImageBuilder(new DotNetDirectoryFactory { StrongNamePrivateKey = key }),
            StrongNameSigner = new StrongNameSigner(key),
            AddCheckSum = true,
            WriteSymbols = context =>
            {
                Assert.NotNull(context.TokenMapping);
                Assert.Null(context.File);
                context.Image!.DebugData.Add(new DebugDataEntry(new RsdsDataSegment
                {
                    Guid = Guid.NewGuid(),
                    Age = 1,
                    Path = "hooked.pdb"
                }));
            }
        };
        var stages = new List<WriterOperation>();
        var progress = new List<double>();
        options.Operations.AfterOperation += (operation, _) => stages.Add(operation);
        options.ProgressUpdated += progress.Add;

        using var output = new MemoryStream();
        module.WriteWithOptions(output, options);

        byte[] image = output.ToArray();
        Assert.Contains(PEImage.FromBytes(image).DebugData, entry => entry.Contents is RsdsDataSegment { Path: "hooked.pdb" });
        Assert.NotEqual(0u, PEFile.FromBytes(image).OptionalHeader.CheckSum);
        Assert.Equal(new[]
        {
            WriterOperation.CreateImage, WriterOperation.WriteSymbols, WriterOperation.CreateFile,
            WriterOperation.WriteFile, WriterOperation.SignStrongName, WriterOperation.WritePECheckSum,
            WriterOperation.WriteModule
        }, stages);
        Assert.Equal(new[] { 0d, 0.25, 0.5, 0.75, 1d }, progress);
    }

    [Fact]
    public void CanAddSegmentsBeforeTheManagedTextSectionIsAttached()
    {
        var module = ModuleDefinition.FromBytes(Properties.Resources.HelloWorld, TestReaderParameters);
        var fileBuilder = new ManagedPEFileBuilder();
        byte[] marker = { 0x54, 0x45, 0x53, 0x54 };
        var segment = new DataSegment(marker);
        fileBuilder.TextSectionOptions.AfterOperation += (operation, context) =>
        {
            if (operation == WriterOperation.ComposeManagedSegments)
                context.ManagedSegments!.Add(segment, 4);
        };

        using var output = new MemoryStream();
        module.Write(output, new ManagedPEImageBuilder(), fileBuilder);

        byte[] image = output.ToArray();
        Assert.True(segment.Offset > 0);
        Assert.Equal(marker, image.AsSpan((int) segment.Offset, marker.Length).ToArray());
    }

    [Fact]
    public void TemplatedWriterCanPreserveOriginalResourcesAndTrailingData()
    {
        var module = ModuleDefinition.FromBytes(Properties.Resources.HelloWorld, TestReaderParameters);
        var original = module.ToPEImage();
        byte[] resource = { 1, 2, 3 };
        byte[] overlay = { 4, 5, 6 };
        original.Resources = new ResourceDirectory(0u);
        original.Resources.Entries.Add(new ResourceData(1u, new DataSegment(resource)));

        var template = new ManagedPEFileBuilder().CreateFile(original);
        template.EofData = new DataSegment(overlay);
        using var templateStream = new MemoryStream();
        template.Write(templateStream);
        var serializedTemplate = PEFile.FromBytes(templateStream.ToArray());

        var replacement = module.ToPEImage();
        replacement.Resources = null;
        var builder = new TemplatedPEFileBuilder(ThrowErrorListener.Instance, serializedTemplate)
        {
            KeepExtraPEData = true,
            KeepWin32Resources = true
        };
        var file = builder.CreateFile(replacement);
        using var output = new MemoryStream();
        file.Write(output);

        byte[] image = output.ToArray();
        Assert.Equal(overlay, image.AsSpan(image.Length - overlay.Length).ToArray());
        var outputResources = PEImage.FromBytes(image).Resources;
        Assert.NotNull(outputResources);
        var outputResource = Assert.IsAssignableFrom<ResourceData>(Assert.Single(outputResources.Entries));
        var contents = Assert.IsAssignableFrom<IReadableSegment>(outputResource.Contents);
        Assert.Equal(resource, contents.CreateReader().ReadToEnd());
    }

    [Fact]
    public void MetadataCallbacksExposeAllocatedTokensAndMaterializedTables()
    {
        var module = ModuleDefinition.FromBytes(Properties.Resources.HelloWorld, TestReaderParameters);
        var factory = new DotNetDirectoryFactory();
        int methods = 0;
        var stages = new List<string>();
        factory.Options.AfterOperation += (operation, context) =>
        {
            if (operation != WriterOperation.AllocateDefinitionTokens)
                return;
            foreach (var method in context.DiscoveredMembers!.Methods)
            {
                Assert.NotEqual(0u, context.Buffer!.GetMethodDefinitionToken(method).Rid);
                methods++;
            }
            stages.Add("allocated");
        };
        factory.MetadataTableOptions.AfterOperation += (operation, context) =>
        {
            if (operation == WriterOperation.FlushMetadataTable && context.Index == TableIndex.Method)
            {
                Assert.Equal(methods, context.Table.Count);
                stages.Add("materialized");
            }
        };

        using var output = new MemoryStream();
        module.Write(output, new ManagedPEImageBuilder(factory));

        Assert.True(methods > 0);
        Assert.Equal(new[] { "allocated", "materialized" }, stages);
    }

    [Fact]
    public void PortablePdbOutputMatchesTheCodeViewEntry()
    {
        var module = ModuleDefinition.FromBytes(Properties.Resources.HelloWorld, TestReaderParameters);
        using var pdbOutput = new MemoryStream();
        Guid guid = Guid.NewGuid();
        var pdbStream = new PdbStream();
        guid.ToByteArray().CopyTo(pdbStream.Id, 0);
        pdbStream.Id[16] = 123;
        var options = new ModuleWriteOptions
        {
            WriteSymbols = context =>
            {
                var metadata = new MetadataDirectory { VersionString = "PDB v1.0" };
                pdbStream.UpdateRowCounts(context.Image!.DotNetDirectory!.Metadata!.GetStream<TablesStream>());
                metadata.Streams.Add(pdbStream);
                metadata.Streams.Add(new TablesStream { ExternalRowCounts = pdbStream.TypeSystemRowCounts });
                context.WritePortablePdb(metadata, pdbOutput, "rewritten.pdb");
            }
        };

        using var output = new MemoryStream();
        module.WriteWithOptions(output, options);

        byte[] pdbBytes = pdbOutput.ToArray();
        using var pdbReader = System.Reflection.Metadata.MetadataReaderProvider.FromPortablePdbImage(
            System.Collections.Immutable.ImmutableArray.Create(pdbBytes));
        var pdbHeader = pdbReader.GetMetadataReader().DebugMetadataHeader;
        Assert.NotNull(pdbHeader);
        Assert.Equal(pdbStream.Id, pdbHeader.Id.AsSpan().ToArray());
        var entry = Assert.Single(PEImage.FromBytes(output.ToArray()).DebugData,
            item => item.Contents is RsdsDataSegment);
        var codeView = Assert.IsType<RsdsDataSegment>(entry.Contents);
        Assert.Equal(guid, codeView.Guid);
        Assert.Equal("rewritten.pdb", codeView.Path);
        Assert.Equal(123u, entry.TimeDateStamp);
    }

    [Fact]
    public void TemplatedWriterCanPlaceRebuiltClrDirectoryOutsideOriginalSections()
    {
        var module = ModuleDefinition.FromBytes(Properties.Resources.HelloWorld, TestReaderParameters);
        var original = new ManagedPEFileBuilder().CreateFile(module.ToPEImage());
        using var templateStream = new MemoryStream();
        original.Write(templateStream);
        var template = PEFile.FromBytes(templateStream.ToArray());
        var builder = new TemplatedPEFileBuilder(ThrowErrorListener.Instance, template)
        {
            ReuseTemplateSpace = false
        };

        using var output = new MemoryStream();
        module.Write(output, new ManagedPEImageBuilder(), builder);

        var file = PEFile.FromBytes(output.ToArray());
        uint clrDirectory = file.OptionalHeader.GetDataDirectory(DataDirectoryIndex.ClrDirectory).VirtualAddress;
        Assert.Equal(".auxtext", file.GetSectionContainingRva(clrDirectory).Name.ToString());
        Assert.Equal(module.Name, ModuleDefinition.FromBytes(output.ToArray()).Name);
    }
}
