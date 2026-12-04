using System;
using System.Buffers.Binary;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using AsmResolver.DotNet.Builder;
using AsmResolver.DotNet.Code.Cil;
using AsmResolver.DotNet.Signatures;
using AsmResolver.PE;
using AsmResolver.PE.Builder;
using AsmResolver.PE.DotNet;
using AsmResolver.PE.DotNet.Metadata;
using AsmResolver.PE.DotNet.Metadata.Tables;
using AsmResolver.PE.DotNet.Cil;
using AsmResolver.PE.DotNet.StrongName;
using AsmResolver.PE.File;
using AsmResolver.PE.Win32Resources;
using AsmResolver.Tests;
using AsmResolver.Tests.Runners;
using Xunit;

namespace AsmResolver.DotNet.Tests.Builder;

public class MixedModeWritingTest(TemporaryDirectoryFixture fixture) : IClassFixture<TemporaryDirectoryFixture>
{
    private static string SamplePath => Path.Combine(AppContext.BaseDirectory, "Resources", "MixedModeCallIntoNative.exe");

    [SkippableFact]
    public void RebuiltMixedModeModuleRunsOnWindows()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "Test requires Windows.");
        XunitHelpers.SkipIfNotX86OrX64();
        var module = ModuleDefinition.FromFile(SamplePath);

        using var output = new MemoryStream();
        module.Write(output);

        Assert.Equal("Hello, World!\nResult: 3\n",
            fixture.GetRunner<NativePERunner>().RunAndCaptureOutput("MixedModeRebuilt.exe", output.ToArray()));
    }

    [Theory]
    [InlineData("x64", MachineType.Amd64)]
    [InlineData("Arm64", MachineType.Arm64)]
    public void RebuildMixedModeModuleForOtherArchitectures(string suffix, MachineType machine)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Resources", $"MixedModeHelloWorld.{suffix}.exe");
        var source = PEImage.FromFile(path);
        Assert.Equal(machine, source.MachineType);
        var module = ModuleDefinition.FromImage(source);
        Assert.False(module.IsILOnly);

        using var output = new MemoryStream();
        module.Write(output);

        var rebuilt = PEImage.FromBytes(output.ToArray());
        Assert.Equal(machine, rebuilt.MachineType);
        Assert.Equal(source.PEFile!.OptionalHeader.AddressOfEntryPoint, rebuilt.PEFile!.OptionalHeader.AddressOfEntryPoint);
        Assert.Equal(source.PEFile.Sections.Select(section => section.Rva),
            rebuilt.PEFile.Sections.Take(source.PEFile.Sections.Count).Select(section => section.Rva));
        Assert.Equal(GetNativeMethodRvas(source), GetNativeMethodRvas(rebuilt));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RebuildMixedModeModule(bool explicitBuilders)
    {
        var source = PEImage.FromFile(SamplePath);
        var module = ModuleDefinition.FromImage(source);
        Assert.False(module.IsILOnly);

        // Force a metadata edit while leaving the original native code in place.
        module.Name = "MixedModeRebuilt.exe";

        var method = new MethodDefinition("AddedMethod", MethodAttributes.Static,
            MethodSignature.CreateStatic(module.CorLibTypeFactory.Void));
        method.CilMethodBody = new CilMethodBody();
        method.CilMethodBody.Instructions.Add(CilOpCodes.Ret);
        module.GetOrCreateModuleType().Methods.Insert(0, method);

        using var output = new MemoryStream();
        if (explicitBuilders)
        {
            module.Write(output,
                new ManagedPEImageBuilder(MetadataBuilderFlags.None),
                new TemplatedPEFileBuilder(ThrowErrorListener.Instance, source.PEFile));
        }
        else
        {
            module.Write(output);
        }

        var rebuilt = PEImage.FromBytes(output.ToArray());
        var rebuiltModule = ModuleDefinition.FromImage(rebuilt);
        Assert.Equal("MixedModeRebuilt.exe", rebuiltModule.Name?.ToString());
        Assert.Equal(source.ImageBase, rebuilt.ImageBase);
        Assert.Equal(source.PEFile!.OptionalHeader.AddressOfEntryPoint, rebuilt.PEFile!.OptionalHeader.AddressOfEntryPoint);
        Assert.Equal(source.Imports.Select(m => m.Name), rebuilt.Imports.Select(m => m.Name));

        var nativeRvas = GetNativeMethodRvas(source);
        Assert.NotEmpty(nativeRvas);
        Assert.Equal(nativeRvas, GetNativeMethodRvas(rebuilt));

        var originalFixups = source.DotNetDirectory!.VTableFixups!;
        var rebuiltFixups = rebuilt.DotNetDirectory!.VTableFixups!;
        Assert.NotEmpty(originalFixups);
        Assert.Equal(originalFixups.Count, rebuiltFixups.Count);
        bool remappedToken = false;
        for (int i = 0; i < originalFixups.Count; i++)
        {
            var original = originalFixups[i].Tokens;
            var updated = rebuiltFixups[i].Tokens;
            Assert.Equal(original.Rva, updated.Rva);
            Assert.Equal(original.Count, updated.Count);
            for (int j = 0; j < original.Count; j++)
            {
                remappedToken |= original[j] != updated[j];
                Assert.True(module.TryLookupMember<MethodDefinition>(original[j], out var originalMethod));
                Assert.True(rebuiltModule.TryLookupMember<MethodDefinition>(updated[j], out var rebuiltMethod));
                Assert.Equal(originalMethod!.FullName, rebuiltMethod!.FullName);
            }
        }

        Assert.Equal(explicitBuilders, remappedToken);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OptionallyPreserveOverlayAndOriginalWin32Resources(bool keepOriginal)
    {
        byte[] overlay = [0x12, 0x34, 0x56, 0x78];
        var sample = PEImage.FromFile(SamplePath);
        sample.Resources = new ResourceDirectory(0u)
        {
            Entries = { new ResourceDirectory(1234u) }
        };
        using var sampleWithResources = new MemoryStream();
        sample.ToPEFile(new TemplatedPEFileBuilder()).Write(sampleWithResources);
        var source = PEImage.FromBytes(sampleWithResources.ToArray().Concat(overlay).ToArray());
        var module = ModuleDefinition.FromImage(source);
        var originalResourceDirectory = source.PEFile!.OptionalHeader.GetDataDirectory(DataDirectoryIndex.ResourceDirectory);
        Assert.NotEqual(0u, originalResourceDirectory.VirtualAddress);
        module.NativeResourceDirectory = null;

        using var output = new MemoryStream();
        module.Write(output, new ManagedPEImageBuilder(MetadataBuilderFlags.PreserveMethodDefinitionIndices),
            new TemplatedPEFileBuilder { KeepExtraPEData = keepOriginal, KeepWin32Resources = keepOriginal });

        var rebuilt = PEFile.FromBytes(output.ToArray());
        var resourceDirectory = rebuilt.OptionalHeader.GetDataDirectory(DataDirectoryIndex.ResourceDirectory);
        if (keepOriginal)
        {
            Assert.Equal(originalResourceDirectory.VirtualAddress, resourceDirectory.VirtualAddress);
            Assert.Equal(originalResourceDirectory.Size, resourceDirectory.Size);
            var originalReader = source.PEFile.CreateDataDirectoryReader(originalResourceDirectory);
            var rebuiltReader = rebuilt.CreateDataDirectoryReader(resourceDirectory);
            Assert.Equal(originalReader.ReadToEnd(), rebuiltReader.ReadToEnd());
            Assert.Equal(overlay, ((IReadableSegment) rebuilt.EofData!).ToArray());
        }
        else
        {
            Assert.Equal(0u, resourceDirectory.VirtualAddress);
            Assert.Null(rebuilt.EofData);
        }
    }

    [Fact]
    public void CanRemoveOriginalVTableFixups()
    {
        var source = PEImage.FromFile(SamplePath);
        var module = ModuleDefinition.FromImage(source);
        var fixups = module.DotNetDirectory!.VTableFixups!;
        Assert.NotEmpty(fixups);
        fixups.Clear();

        using var output = new MemoryStream();
        module.Write(output);
        Assert.Null(PEImage.FromBytes(output.ToArray()).DotNetDirectory!.VTableFixups);
    }

    [Fact]
    public void PreserveModifiedFieldDataAtOriginalRva()
    {
        var module = ModuleDefinition.FromFile(SamplePath);
        const string fieldName = "TestNativeFieldRva";
        module.GetOrCreateModuleType().Fields.Add(new FieldDefinition(fieldName, FieldAttributes.Static,
            new FieldSignature(module.CorLibTypeFactory.Int32))
        {
            FieldRva = new DataSegment([1, 0, 0, 0])
        });

        using var first = new MemoryStream();
        module.Write(first);
        var reopened = ModuleDefinition.FromBytes(first.ToArray());
        var field = Assert.Single(reopened.GetOrCreateModuleType().Fields, f => f.Name == fieldName);
        var data = Assert.IsType<DataSegment>(field.FieldRva);
        uint originalRva = data.Rva;
        data.Data[0] = 2;

        using var second = new MemoryStream();
        reopened.Write(second);
        var rebuilt = ModuleDefinition.FromBytes(second.ToArray());
        var rebuiltField = Assert.Single(rebuilt.GetOrCreateModuleType().Fields, f => f.Name == fieldName);
        var rebuiltData = Assert.IsType<DataSegment>(rebuiltField.FieldRva);
        Assert.Equal(originalRva, rebuiltData.Rva);
        Assert.Equal(new byte[] { 2, 0, 0, 0 }, rebuiltData.Data);
    }

    [Fact]
    public void ReuseOriginalCilBodySpaceWhenRequested()
    {
        var source = PEImage.FromFile(SamplePath);
        var module = ModuleDefinition.FromImage(source);
        var originalMethods = source.DotNetDirectory!.Metadata!.GetStream<TablesStream>().GetTable<MethodDefinitionRow>();
        var candidate = originalMethods.Select((row, index) => (Row: row, Rid: (uint) index + 1)).First(entry =>
            (entry.Row.ImplAttributes & MethodImplAttributes.CodeTypeMask) == MethodImplAttributes.IL
            && entry.Row.Body.CanRead);
        var original = candidate.Row;
        uint rid = candidate.Rid;
        var method = (MethodDefinition) module.LookupMember(new MetadataToken(TableIndex.Method, rid));
        method.CilMethodBody = new CilMethodBody();
        method.CilMethodBody.Instructions.Add(CilOpCodes.Ldnull);
        method.CilMethodBody.Instructions.Add(CilOpCodes.Throw);

        using var output = new MemoryStream();
        module.Write(output, new ManagedPEImageBuilder(MetadataBuilderFlags.PreserveMethodDefinitionIndices),
            new TemplatedPEFileBuilder { ReuseCilMethodBodies = true });

        var rebuilt = PEImage.FromBytes(output.ToArray());
        var rebuiltMethods = rebuilt.DotNetDirectory!.Metadata!.GetStream<TablesStream>().GetTable<MethodDefinitionRow>();
        Assert.Equal(original.Body.Rva, rebuiltMethods.GetByRid(rid).Body.Rva);
        var rebuiltModule = ModuleDefinition.FromImage(rebuilt);
        var rebuiltMethod = (MethodDefinition) rebuiltModule.LookupMember(method.MetadataToken);
        Assert.Equal(new[] { CilOpCodes.Ldnull, CilOpCodes.Throw },
            rebuiltMethod.CilMethodBody!.Instructions.Select(instruction => instruction.OpCode));
    }

    [Fact]
    public void PreserveSectionRvaAfterVirtualGap()
    {
        var file = PEFile.FromFile(SamplePath);
        file.Sections.Add(new PESection(".extra", SectionFlags.ContentInitializedData | SectionFlags.MemoryRead,
            new DataSegment([0x42])));
        using var input = new MemoryStream();
        file.Write(input);

        const uint rva = 0x100000;
        byte[] bytes = input.ToArray();
        int sectionHeader = (int) file.OptionalHeader.Offset + file.FileHeader.SizeOfOptionalHeader
            + (file.Sections.Count - 1) * (int) SectionHeader.SectionHeaderSize;
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(sectionHeader + 12), rva);

        using var output = new MemoryStream();
        ModuleDefinition.FromBytes(bytes).Write(output);
        var rebuilt = PEFile.FromBytes(output.ToArray());

        Assert.Equal(rva, Assert.Single(rebuilt.Sections, section => section.Name == ".extra").Rva);
        var reader = rebuilt.CreateReaderAtRva(rva);
        Assert.Equal(0x42, reader.ReadByte());
        Assert.True(rebuilt.OptionalHeader.SizeOfImage > rva);
    }

    [Fact]
    public void PreserveNativeClrEntryPoint()
    {
        var source = PEImage.FromFile(SamplePath);
        uint entryPoint = source.PEFile!.OptionalHeader.AddressOfEntryPoint;
        source.DotNetDirectory!.Flags |= DotNetDirectoryFlags.NativeEntryPoint;
        source.DotNetDirectory.EntryPoint = new DotNetEntryPoint(source.PEFile.GetReferenceToRva(entryPoint));

        using var output = new MemoryStream();
        ModuleDefinition.FromImage(source).Write(output);
        var rebuilt = PEImage.FromBytes(output.ToArray());

        Assert.True(rebuilt.DotNetDirectory!.EntryPoint.IsNative);
        Assert.Equal(entryPoint, rebuilt.DotNetDirectory.EntryPoint.GetRawValue());
    }

    [Fact]
    public void CanStrongNameSignRebuiltMixedModeModule()
    {
        using var rsa = RSA.Create(1024);
        var key = new StrongNamePrivateKey(rsa.ExportParameters(true));
        var module = ModuleDefinition.FromFile(SamplePath);
        var assembly = module.Assembly!;
        assembly.HashAlgorithm = AssemblyHashAlgorithm.Sha1;
        assembly.PublicKey = key.CreatePublicKeyBlob(assembly.HashAlgorithm);
        module.IsStrongNameSigned = true;
        var factory = new DotNetDirectoryFactory(MetadataBuilderFlags.PreserveMethodDefinitionIndices)
        {
            StrongNamePrivateKey = key
        };

        using var output = new MemoryStream();
        module.Write(output,
            new ManagedPEImageBuilder(factory),
            new TemplatedPEFileBuilder { CalculateChecksum = true });
        var unsigned = PEImage.FromBytes(output.ToArray()).DotNetDirectory!.StrongName!;
        Assert.All(unsigned.ToArray(), value => Assert.Equal(0, value));

        new StrongNameSigner(key).SignImage(output, assembly.HashAlgorithm);
        byte[] signedBytes = output.ToArray();
        var signed = PEImage.FromBytes(signedBytes);
        Assert.NotEqual(unsigned.ToArray(), signed.DotNetDirectory!.StrongName!.ToArray());
        Assert.Equal(assembly.PublicKey, ModuleDefinition.FromImage(signed).Assembly!.PublicKey);

        // Signing changes the file bytes, so the checksum must be updated after the signature is applied.
        Assert.Equal(
            PEChecksumTestUtils.Calculate(signedBytes, (long) signed.PEFile!.OptionalHeader.Offset
                + OptionalHeader.OptionalHeaderCheckSumFieldOffset),
            signed.PEFile.OptionalHeader.CheckSum);
    }

    [Fact]
    public void CalculateChecksumWhenRebuildingMixedModeModule()
    {
        var source = PEImage.FromFile(SamplePath);
        var module = ModuleDefinition.FromImage(source);

        using var output = new MemoryStream();
        module.Write(output,
            new ManagedPEImageBuilder(MetadataBuilderFlags.PreserveMethodDefinitionIndices),
            new TemplatedPEFileBuilder { CalculateChecksum = true });

        byte[] bytes = output.ToArray();
        var rebuilt = PEImage.FromBytes(bytes);
        long checksumOffset = (long) rebuilt.PEFile!.OptionalHeader.Offset
            + OptionalHeader.OptionalHeaderCheckSumFieldOffset;
        Assert.NotEqual(0u, rebuilt.PEFile.OptionalHeader.CheckSum);
        Assert.Equal(PEChecksumTestUtils.Calculate(bytes, checksumOffset), rebuilt.PEFile.OptionalHeader.CheckSum);
    }

    [Fact]
    public void RejectFileBuilderThatDiscardsNativeSections()
    {
        var module = ModuleDefinition.FromFile(SamplePath);
        using var output = new MemoryStream();

        Assert.Throws<NotSupportedException>(() =>
            module.Write(output, new ManagedPEImageBuilder(), new ManagedPEFileBuilder()));
        Assert.Equal(0, output.Length);
    }

    private static uint[] GetNativeMethodRvas(PEImage image) => image.DotNetDirectory!.Metadata!
        .GetStream<TablesStream>()
        .GetTable<MethodDefinitionRow>()
        .Where(row => (row.ImplAttributes & MethodImplAttributes.CodeTypeMask) == MethodImplAttributes.Native)
        .Select(row => row.Body.Rva)
        .Where(rva => rva != 0)
        .OrderBy(rva => rva)
        .ToArray();
}
