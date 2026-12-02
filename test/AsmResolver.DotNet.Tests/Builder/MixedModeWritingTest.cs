using System.IO;
using System.Linq;
using AsmResolver.DotNet.Builder;
using AsmResolver.DotNet.Code.Cil;
using AsmResolver.DotNet.Signatures;
using AsmResolver.PE;
using AsmResolver.PE.Builder;
using AsmResolver.PE.DotNet.Metadata;
using AsmResolver.PE.DotNet.Metadata.Tables;
using AsmResolver.PE.DotNet.Cil;
using Xunit;

namespace AsmResolver.DotNet.Tests.Builder;

public class MixedModeWritingTest
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RebuildMixedModeModule(bool explicitBuilders)
    {
        var source = PEImage.FromFile(Path.Combine("Resources", "MixedModeCallIntoNative.exe"));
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
                new ManagedPEImageBuilder(MetadataBuilderFlags.PreserveMethodDefinitionIndices),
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

        Assert.Equal(!explicitBuilders, remappedToken);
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
