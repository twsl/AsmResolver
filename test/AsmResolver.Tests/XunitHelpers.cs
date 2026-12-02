using System.Runtime.InteropServices;
using System.IO;
using System.Linq;
using AsmResolver.PE.File;
using Xunit;

namespace AsmResolver.Tests;

public static class XunitHelpers
{
    public static bool IsRunningOnCompatible(MachineType machine) => machine switch
    {
        MachineType.I386 => RuntimeInformation.ProcessArchitecture is Architecture.X86 or Architecture.X64,
        MachineType.Amd64 => RuntimeInformation.ProcessArchitecture is Architecture.X64,
        MachineType.Arm64 => RuntimeInformation.ProcessArchitecture is Architecture.Arm64,
        _ => false
    };

    public static void SkipIfNotMachine(MachineType machine)
    {
        bool compatible = IsRunningOnCompatible(machine);

        Skip.IfNot(compatible, $"Test requires a {machine}-compatible architecture to run.");
        SkipIfNativeExecutionUnavailable();
    }

    public static void SkipIfNotX86OrX64() => SkipIfNotMachine(MachineType.I386);

    public static void SkipIfNotX64() => SkipIfNotMachine(MachineType.Amd64);

    public static void SkipIfNotArm64() => SkipIfNotMachine(MachineType.Arm64);

    public static void SkipIfNativeExecutionUnavailable()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            return;

        string? path = Environment.GetEnvironmentVariable("PATH");
        bool wineAvailable = path?.Split(Path.PathSeparator).Any(directory =>
            File.Exists(Path.Combine(directory, "wine")) || File.Exists(Path.Combine(directory, "wine64"))) == true;

        Skip.IfNot(wineAvailable, "Running native PE tests requires Windows or Wine.");
    }
}
