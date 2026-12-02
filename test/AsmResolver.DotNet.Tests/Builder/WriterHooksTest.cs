using System.Collections.Generic;
using System.IO;
using AsmResolver.DotNet.Builder;
using AsmResolver.PE.Builder;
using AsmResolver.PE.File;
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
}
