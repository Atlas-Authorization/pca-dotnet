using System.Runtime.CompilerServices;

namespace AtlasPca.Corpus.Tests;

/// <summary>No test host is ever a crash child, so a crash hook here must never kill it: a halter reached through a wrong hook condition throws,
/// and the test that drove it fails on an assertion instead of ending the whole test run. Tests that expect a halt install their own recorder.
/// <c>KillSelfEndsTheProcessAtOnce</c> calls KillSelf directly in a child host, so the real halter stays tested.</summary>
internal static class CrashHalterInit
{
    [ModuleInitializer]
    internal static void Init() => DsNative.CrashHalter = () => throw new InvalidOperationException("crash halter reached in the test host");
}
