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
}
