using System;
using System.IO;
using AsmResolver.IO;

namespace AsmResolver.PE.File;

public partial class PEFile
{
    /// <summary>
    /// Calculates and patches the checksum of an image already serialized at the start of the stream.
    /// </summary>
    /// <param name="writer">A writer over the readable and seekable PE output stream.</param>
    /// <param name="imageLength">The length of the serialized image in bytes.</param>
    /// <param name="options">Callbacks surrounding checksum calculation and writing.</param>
    public void WriteCheckSum(BinaryStreamWriter writer, ulong imageLength, WriterOptions<PEFileWriterContext>? options = null)
    {
        options ??= WriteOptions;
        var stream = writer.BaseStream;
        if (!stream.CanRead || !stream.CanWrite || !stream.CanSeek)
            throw new ArgumentException("Checksum calculation requires a readable, writable and seekable stream.", nameof(writer));

        var context = new PEFileWriterContext(this, writer, null);
        options.Notify(WriterOperation.WritePECheckSum, true, context);

        ulong checksumOffset = OptionalHeader.Offset + 64;
        if (imageLength > uint.MaxValue || imageLength > (ulong) stream.Length || checksumOffset + sizeof(uint) > imageLength)
            throw new ArgumentOutOfRangeException(nameof(imageLength));

        long originalPosition = stream.Position;
        try
        {
            stream.Position = 0;
            uint sum = 0;
            ulong offset = 0;
            var buffer = new byte[4096];
            while (offset < imageLength)
            {
                int count = stream.Read(buffer, 0, (int) Math.Min((uint) buffer.Length, imageLength - offset));
                if (count == 0)
                    throw new EndOfStreamException();

                for (int i = 0; i < count; i++, offset++)
                {
                    if (offset >= checksumOffset && offset < checksumOffset + sizeof(uint))
                        continue;

                    sum += (uint) buffer[i] << ((int) (offset & 1) * 8);
                    sum = (sum & 0xFFFF) + (sum >> 16);
                }
            }

            uint checksum = sum + (uint) imageLength;
            writer.Offset = checksumOffset;
            writer.WriteUInt32(checksum);
            OptionalHeader.CheckSum = checksum;
        }
        finally
        {
            stream.Position = originalPosition;
        }

        options.Notify(WriterOperation.WritePECheckSum, false, context);
    }
}
