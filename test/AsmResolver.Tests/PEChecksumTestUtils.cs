using System;

namespace AsmResolver.Tests;

/// <summary>
/// Provides an independent implementation of the PE checksum algorithm, matching dnlib's
/// <c>CalculatePECheckSum</c> and Windows' <c>CheckSumMappedFile</c>.
/// </summary>
public static class PEChecksumTestUtils
{
    /// <summary>
    /// Calculates the PE checksum of the provided image.
    /// </summary>
    /// <param name="image">The bytes of the PE image.</param>
    /// <param name="checksumOffset">The offset of the checksum field in the optional header.</param>
    /// <returns>The calculated checksum.</returns>
    public static uint Calculate(byte[] image, long checksumOffset)
    {
        var buffer = (byte[]) image.Clone();

        // The checksum field is hashed as zeroes.
        long end = Math.Min(checksumOffset + sizeof(uint), buffer.Length);
        for (long i = Math.Max(checksumOffset, 0); i < end; i++)
            buffer[i] = 0;

        uint checksum = 0;
        for (int i = 0; i < buffer.Length; i += 2)
        {
            uint word = buffer[i];
            if (i + 1 < buffer.Length)
                word |= (uint) buffer[i + 1] << 8;

            checksum += word;
            checksum = (ushort) (checksum + (checksum >> 16));
        }

        ulong result = (ulong) checksum + (ulong) buffer.Length;
        return (uint) result + (uint) (result >> 32);
    }
}
