using System;
using System.IO;
using AsmResolver.IO;

namespace AsmResolver.PE.File;

public partial class PEFile
{
    /// <summary>
    /// Calculates the checksum of an image already serialized at the start of the stream, writes it into the optional
    /// header of the stream, and updates the <see cref="OptionalHeader.CheckSum"/> property.
    /// </summary>
    /// <param name="stream">The stream containing the serialized PE file.</param>
    /// <returns>The calculated checksum.</returns>
    /// <remarks>
    /// <para>
    /// The checksum is calculated over the entire stream, including any data appended after the last section, using
    /// the same algorithm as Windows' <c>CheckSumMappedFile</c> function. The checksum field itself is treated as
    /// zero.
    /// </para>
    /// <para>
    /// The offsets in this PE file must reflect the contents of the stream. When the image is strong-name signed,
    /// call this method after applying the signature, as signing changes the file bytes. <c>StrongNameSigner</c>
    /// does this automatically.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentNullException">Occurs when <paramref name="stream"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">
    /// Occurs when the stream does not support reading, writing and seeking, or when the stream does not contain a
    /// valid checksum field.
    /// </exception>
    public uint CalculateChecksum(Stream stream)
    {
        if (stream is null)
            throw new ArgumentNullException(nameof(stream));
        if (!stream.CanRead || !stream.CanWrite || !stream.CanSeek)
            throw new ArgumentException("The stream must support reading, writing and seeking.", nameof(stream));

        ulong imageLength = (ulong) stream.Length;
        ulong checksumOffset = OptionalHeader.Offset + OptionalHeader.OptionalHeaderCheckSumFieldOffset;
        if (checksumOffset + sizeof(uint) > imageLength)
            throw new ArgumentException("The stream does not contain a valid PE checksum field.", nameof(stream));

        WriteCheckSum(new BinaryStreamWriter(stream), imageLength);
        return OptionalHeader.CheckSum;
    }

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

        ulong checksumOffset = OptionalHeader.Offset + OptionalHeader.OptionalHeaderCheckSumFieldOffset;
        if (imageLength > (ulong) stream.Length || checksumOffset + sizeof(uint) > imageLength)
            throw new ArgumentOutOfRangeException(nameof(imageLength));

        long originalPosition = stream.Position;
        try
        {
            stream.Flush();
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

            ulong checksum = (ulong) sum + imageLength;
            uint result = (uint) checksum + (uint) (checksum >> 32);
            writer.Offset = checksumOffset;
            writer.WriteUInt32(result);
            OptionalHeader.CheckSum = result;
        }
        finally
        {
            stream.Position = originalPosition;
        }

        options.Notify(WriterOperation.WritePECheckSum, false, context);
    }
}
