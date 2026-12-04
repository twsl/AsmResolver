using System;
using System.IO;
using System.Linq;
using System.Text;
using AsmResolver.IO;
using AsmResolver.Tests;
using AsmResolver.Tests.Runners;
using Xunit;

namespace AsmResolver.PE.File.Tests
{
    public class PEFileTest : IClassFixture<TemporaryDirectoryFixture>
    {
        private readonly TemporaryDirectoryFixture _fixture;

        public PEFileTest(TemporaryDirectoryFixture fixture)
        {
            _fixture = fixture;
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(2)]
        [InlineData(3)]
        [InlineData(5)]
        [InlineData(17)]
        [InlineData(8191)]
        [InlineData(8192)]
        [InlineData(8193)]
        public void CalculateChecksumMatchesDnlibReference(int overlayLength)
        {
            byte[] original = Properties.Resources.HelloWorld;
            byte[] overlay = Enumerable.Range(1, overlayLength).Select(x => (byte) x).ToArray();
            byte[] bytes = original.Concat(overlay).ToArray();
            var file = PEFile.FromBytes(original);
            long checksumOffset = (long) file.OptionalHeader.Offset
                + OptionalHeader.OptionalHeaderCheckSumFieldOffset;

            // The old checksum value should be ignored.
            BitConverter.GetBytes(0x12345678u).CopyTo(bytes, (int) checksumOffset);

            using var stream = new MemoryStream(bytes);
            stream.Position = 7;

            uint actual = file.CalculateChecksum(stream);
            byte[] result = stream.ToArray();

            Assert.Equal(7, stream.Position);
            Assert.Equal(bytes.Length, result.Length);
            Assert.Equal(actual, BitConverter.ToUInt32(result, (int) checksumOffset));
            Assert.Equal(PEChecksumTestUtils.Calculate(result, checksumOffset), actual);
        }

        [Fact]
        public void CalculateChecksumHandlesShortReads()
        {
            byte[] original = Properties.Resources.HelloWorld;
            byte[] bytes = original.Concat(new byte[] { 1, 2, 3, 4, 5 }).ToArray();
            var file = PEFile.FromBytes(original);
            long checksumOffset = (long) file.OptionalHeader.Offset
                + OptionalHeader.OptionalHeaderCheckSumFieldOffset;

            using var stream = new ShortReadMemoryStream(bytes, 3);
            uint actual = file.CalculateChecksum(stream);

            Assert.Equal(PEChecksumTestUtils.Calculate(stream.ToArray(), checksumOffset), actual);
        }

        [Fact]
        public void CalculateChecksumRequiresReadableWritableSeekableStream()
        {
            var file = PEFile.FromBytes(Properties.Resources.HelloWorld);
            using var stream = new MemoryStream(Properties.Resources.HelloWorld, writable: false);
            Assert.Throws<ArgumentException>(() => file.CalculateChecksum(stream));
        }

        [Fact]
        public void CalculateChecksumRejectsStreamWithoutChecksumField()
        {
            var file = PEFile.FromBytes(Properties.Resources.HelloWorld);
            using var stream = new MemoryStream();
            Assert.Throws<ArgumentException>(() => file.CalculateChecksum(stream));
        }

        private sealed class ShortReadMemoryStream(byte[] buffer, int maxReadSize) : MemoryStream(buffer)
        {
            public override int Read(byte[] destination, int offset, int count) =>
                base.Read(destination, offset, Math.Min(count, maxReadSize));
        }

        [Fact]
        public void ValidRvaToFileOffset()
        {
            var peFile = PEFile.FromBytes(Properties.Resources.HelloWorld);
            Assert.Equal(0x0000088Eu, peFile.RvaToFileOffset(0x0000268Eu));
        }

        [Fact]
        public void InvalidRvaToFileOffset()
        {
            var peFile = PEFile.FromBytes(Properties.Resources.HelloWorld);
            Assert.Throws<ArgumentOutOfRangeException>(() => peFile.RvaToFileOffset(0x3000));
        }

        [Fact]
        public void ValidFileOffsetToRva()
        {
            var peFile = PEFile.FromBytes(Properties.Resources.HelloWorld);
            Assert.Equal(0x0000268Eu, peFile.FileOffsetToRva(0x0000088Eu));
        }

        [Fact]
        public void InvalidFileOffsetToRva()
        {
            var peFile = PEFile.FromBytes(Properties.Resources.HelloWorld);
            Assert.Throws<ArgumentOutOfRangeException>(() => peFile.FileOffsetToRva(0x2000));
        }

        [Fact]
        public void RebuildNetPENoChange()
        {
            var peFile = PEFile.FromBytes(Properties.Resources.HelloWorld);
            _fixture
                .GetRunner<FrameworkPERunner>()
                .RebuildAndRun(peFile, "HelloWorld", "Hello World!\n");
        }

        [Fact]
        public void RebuildNetPEAddSection()
        {
            const string fileName = "HelloWorld";
            const string sectionName = ".test";
            var sectionData = new byte[] {1, 3, 3, 7};

            var peFile = PEFile.FromBytes(Properties.Resources.HelloWorld);

            // Add a new section.
            peFile.Sections.Add(new PESection(sectionName, SectionFlags.MemoryRead | SectionFlags.ContentInitializedData)
            {
                Contents = new DataSegment(sectionData)
            });

            // Rebuild and check if file is still runnable.
            _fixture
                .GetRunner<FrameworkPERunner>()
                .RebuildAndRun(peFile, fileName, "Hello World!\n");

            // Read the new file.
            var newPEFile = PEFile.FromFile(_fixture
                .GetRunner<FrameworkPERunner>()
                .GetTestExecutablePath(fileName));

            // Verify the section and its data is present:
            var newSection = newPEFile.Sections.First(s => s.Name == sectionName);
            var newData = new byte[sectionData.Length];

            Assert.Equal(sectionData.Length, newSection
                .CreateReader()
                .ReadBytes(newData, 0, newData.Length));
            Assert.Equal(sectionData, newData);
        }

        [Fact]
        public void RoundTripPE()
        {
            // This test validates that a PE can be loaded, copied, and written, without altering the data

            var originalBytes = Properties.Resources.NativeMemoryDemos;
            var peFile = PEFile.FromBytes(originalBytes);

            var msOutput = new MemoryStream();
            var output = new PEFile(peFile.DosHeader, peFile.FileHeader, peFile.OptionalHeader);
            foreach (var section in peFile.Sections)
            {
                var newSection = new PESection(section);
                output.Sections.Add(newSection);
            }
            output.Write(new BinaryStreamWriter(msOutput));

            Assert.Equal(originalBytes, msOutput.ToArray());
        }

        [Fact]
        public void InsertSectionShouldPersistOtherSectionContents()
        {
            var peFile = PEFile.FromBytes(Properties.Resources.HelloWorld);

            var section = peFile.Sections[0];
            byte[] contents = Assert.IsType<IReadableSegment>(section.Contents, false).ToArray();

            peFile.Sections.Insert(0, new PESection(".test",
                SectionFlags.MemoryRead | SectionFlags.MemoryWrite | SectionFlags.ContentInitializedData,
                new DataSegment([1, 2, 3, 4])
            ));

            peFile.UpdateHeaders();

            byte[] contents2 = Assert.IsType<IReadableSegment>(section.Contents, false).ToArray();
            Assert.Equal(contents, contents2);
        }

        [Fact]
        public void RemoveSectionShouldPersistOtherSectionContents()
        {
            var peFile = PEFile.FromBytes(Properties.Resources.HelloWorld);

            var section = peFile.Sections[1];
            byte[] contents = Assert.IsType<IReadableSegment>(section.Contents, false).ToArray();

            peFile.Sections.RemoveAt(0);

            peFile.UpdateHeaders();

            byte[] contents2 = Assert.IsType<IReadableSegment>(section.Contents, false).ToArray();
            Assert.Equal(contents, contents2);
        }

        [Fact]
        public void SectionsInMappedBinaryShouldUseVirtualAddressesAsOffset()
        {
            var physicalFile = PEFile.FromBytes(Properties.Resources.HelloWorld);
            var memoryFile = PEFile.FromDataSource(
                new ByteArrayDataSource(Properties.Resources.HelloWorldDump),
                PEMappingMode.Mapped);

            Assert.Equal(physicalFile.Sections.Count, memoryFile.Sections.Count);
            for (int i = 0; i < physicalFile.Sections.Count; i++)
            {
                var physicalSection = physicalFile.Sections[i];
                var memorySection = memoryFile.Sections[i];

                Assert.NotEqual(physicalSection.Offset, memorySection.Offset);
                Assert.Equal(physicalSection.Rva, memorySection.Rva);

                byte[] expected = new byte[20];
                physicalSection.CreateReader().ReadBytes(expected, 0, expected.Length);
                byte[] actual = new byte[20];
                memorySection.CreateReader().ReadBytes(actual, 0, actual.Length);
                Assert.Equal(expected, actual);
            }
        }

        [Fact]
        public void PEWithNoEofData()
        {
            var file = PEFile.FromBytes(Properties.Resources.HelloWorld);
            Assert.Null(file.EofData);
        }

        [Fact]
        public void ReadEofData()
        {
            var file = PEFile.FromBytes(Properties.Resources.HelloWorld_EOF);
            byte[] data = Assert.IsAssignableFrom<IReadableSegment>(file.EofData).ToArray();
            Assert.Equal("abcdefghijklmnopqrstuvwxyz"u8.ToArray(), data);
        }

        [Fact]
        public void ReadEofDataFromFileOffset()
        {
            var file = PEFile.FromBytes(Properties.Resources.HelloWorld_EOF);
            Assert.NotNull(file.EofData);
            Assert.True(file.TryCreateReaderAtFileOffset((uint) file.EofData.Offset, out var reader));
            byte[] data = reader.ReadToEnd();
            Assert.Equal("abcdefghijklmnopqrstuvwxyz"u8.ToArray(), data);
        }

        [Fact]
        public void AddNewEofData()
        {
            byte[] expected = { 1, 2, 3, 4 };

            var file = PEFile.FromBytes(Properties.Resources.HelloWorld);
            Assert.Null(file.EofData);
            file.EofData = new DataSegment(expected);

            using var stream = new MemoryStream();
            file.Write(stream);
            byte[] newFileBytes = stream.ToArray();

            Assert.Equal(expected, newFileBytes[^expected.Length..]);

            var newFile = PEFile.FromBytes(newFileBytes);
            var readable = Assert.IsAssignableFrom<IReadableSegment>(newFile.EofData);
            Assert.Equal(expected, readable.ToArray());
        }

        [Fact]
        public void ModifyExistingEofData()
        {
            var file = PEFile.FromBytes(Properties.Resources.HelloWorld_EOF);
            byte[] data = Assert.IsAssignableFrom<IReadableSegment>(file.EofData).ToArray();
            Array.Reverse(data);
            file.EofData = new DataSegment(data);

            using var stream = new MemoryStream();
            file.Write(stream);
            byte[] newFileBytes = stream.ToArray();

            Assert.Equal(data, newFileBytes[^data.Length..]);

            var newFile = PEFile.FromBytes(newFileBytes);
            byte[] newData = Assert.IsAssignableFrom<IReadableSegment>(newFile.EofData).ToArray();
            Assert.Equal(data, newData);
        }

        [Fact]
        public void RemoveExistingEofData()
        {
            var file = PEFile.FromBytes(Properties.Resources.HelloWorld_EOF);
            byte[] originalData = Assert.IsAssignableFrom<IReadableSegment>(file.EofData).ToArray();
            file.EofData = null;

            using var stream = new MemoryStream();
            file.Write(stream);
            byte[] newFileBytes = stream.ToArray();

            Assert.NotEqual(originalData, newFileBytes[^originalData.Length..]);

            var newFile = PEFile.FromBytes(newFileBytes);
            Assert.Null(newFile.EofData);
        }

        [Fact]
        public void ReadSections()
        {
            var file = PEFile.FromBytes(Properties.Resources.HelloWorld);
            Assert.Equal(new[] {".text", ".rsrc", ".reloc"}, file.Sections.Select(x => x.Name.Value));
        }

        [Fact]
        public void ReadInvalidSectionName()
        {
            var file = PEFile.FromBytes(Properties.Resources.HelloWorld_InvalidSectionName);
            Assert.Equal(new[] {".text", ".rsrc", ".reloc"}, file.Sections.Select(x => x.Name.Value));
        }

        [Fact]
        public void ReadExtraSectionData()
        {
            var file = PEFile.FromBytes(Properties.Resources.HelloWorld_ExtraSectionData);
            var reader = Assert.IsAssignableFrom<IReadableSegment>(file.ExtraSectionData).CreateReader();
            Assert.Equal("Hello, world", reader.ReadAsciiString());
        }

        [Fact]
        public void PersistExtraSectionData()
        {
            var file = PEFile.FromBytes(Properties.Resources.HelloWorld);
            file.ExtraSectionData = new DataSegment(Encoding.ASCII.GetBytes("Hello, mars"));

            using var stream = new MemoryStream();
            file.Write(stream);

            var newFile = PEFile.FromBytes(stream.ToArray());
            var reader = Assert.IsAssignableFrom<IReadableSegment>(newFile.ExtraSectionData).CreateReader();
            Assert.Equal("Hello, mars", reader.ReadAsciiString());
        }

        [Fact]
        public void PersistLargeExtraSectionData()
        {
            byte[] data = Enumerable.Range(0, 255).Select(x => (byte) x).ToArray();

            var file = PEFile.FromBytes(Properties.Resources.HelloWorld);
            file.ExtraSectionData = new DataSegment(data);

            using var stream = new MemoryStream();
            file.Write(stream);

            var newFile = PEFile.FromBytes(stream.ToArray());
            var reader = Assert.IsAssignableFrom<IReadableSegment>(newFile.ExtraSectionData).CreateReader();

            byte[] actualBytes = new byte[data.Length];
            Assert.Equal(data.Length, reader.ReadBytes(actualBytes, 0, actualBytes.Length));
            Assert.Equal(data, actualBytes);
        }
    }
}
