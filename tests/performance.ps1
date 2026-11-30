param(
    [ValidateRange(1, 32)][int]$Workers = 4,
    [ValidateRange(100, 100000)][int]$FileCount = 5000
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
. (Join-Path $repo 'bin\unlock-core.ps1') -Library
$benchmarkSource = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Collections.Concurrent;
using System.Threading.Tasks;
public static class UnlockPerfBench {
    static byte Step(byte state, byte value) {
        int next = state ^ value;
        for (int i = 0; i < 8; i++) next = (next >> 1) ^ ((next & 1) != 0 ? 0xe0 : 0);
        return (byte)next;
    }
    static readonly byte[] Table = MakeTable();
    static byte[] MakeTable() {
        byte[] table = new byte[256];
        for (int n = 0; n < 256; n++) table[n] = Step(0, (byte)n);
        return table;
    }
    static byte Bitwise(byte[] h) {
        byte state = 255;
        for (int i = 8; i < 12; i++) state = Step(state, h[i]);
        for (int i = 28; i < 512; i++) if (i != 46) state = Step(state, h[i]);
        return (byte)(255 - state);
    }
    static byte Lookup(byte[] h) {
        byte state = 255;
        for (int i = 8; i < 12; i++) state = Table[state ^ h[i]];
        for (int i = 28; i < 512; i++) if (i != 46) state = Table[state ^ h[i]];
        return (byte)(255 - state);
    }
    public static object[] Run(byte[] h, int count) {
        if (Bitwise(h) != Lookup(h)) throw new InvalidOperationException("CRC implementations disagree.");
        var a = Stopwatch.StartNew(); byte value = 0;
        for (int i = 0; i < count; i++) value ^= Bitwise(h);
        a.Stop(); GC.KeepAlive(value);
        var b = Stopwatch.StartNew(); value = 0;
        for (int i = 0; i < count; i++) value ^= Lookup(h);
        b.Stop(); GC.KeepAlive(value);
        return new object[] { a.Elapsed.TotalSeconds, b.Elapsed.TotalSeconds };
    }
    public static object[] OldScan(string root, int workers) {
        var timer = Stopwatch.StartNew();
        var pending = new Stack<string>();
        var candidates = new List<string>();
        pending.Push(root);
        while (pending.Count > 0) {
            string dir = pending.Pop();
            foreach (string entry in Directory.GetFileSystemEntries(dir)) {
                FileAttributes attrs = File.GetAttributes(entry);
                if ((attrs & FileAttributes.ReparsePoint) != 0) continue;
                if ((attrs & FileAttributes.Directory) != 0) pending.Push(entry);
                else candidates.Add(entry);
            }
        }
        int plain = 0;
        Parallel.For(0, candidates.Count, new ParallelOptions { MaxDegreeOfParallelism = workers }, i => {
            byte[] header = new byte[26];
            using (var stream = new FileStream(candidates[i], FileMode.Open, FileAccess.Read, FileShare.ReadWrite)) {
                int read = stream.Read(header, 0, header.Length);
                if (read < 2 || (header[0] & 0xf0) != 0x80 || header[1] != 0x7d)
                    System.Threading.Interlocked.Increment(ref plain);
            }
        });
        timer.Stop();
        return new object[] { timer.Elapsed.TotalSeconds, candidates.Count, plain };
    }
    static byte[] Rc4(byte[] key, byte[] data) {
        byte[] s = new byte[256]; for (int i = 0; i < 256; i++) s[i] = (byte)i;
        int j = 0;
        for (int i = 0; i < 256; i++) { j = (j + s[i] + key[i % key.Length]) & 255; byte t = s[i]; s[i] = s[j]; s[j] = t; }
        byte[] output = new byte[data.Length]; int x = 0; j = 0;
        for (int n = 0; n < data.Length; n++) { x = (x + 1) & 255; j = (j + s[x]) & 255; byte t = s[x]; s[x] = s[j]; s[j] = t; output[n] = (byte)(data[n] ^ s[(s[x] + s[j]) & 255]); }
        return output;
    }
    static byte Crc(byte[] h) {
        byte state = 255;
        for (int i = 8; i < 12; i++) state = Step(state, h[i]);
        for (int i = 28; i < 512; i++) if (i != 46) state = Step(state, h[i]);
        return (byte)(255 - state);
    }
    public static void CreateEncrypted(string path, int payloadBytes, int seed) {
        byte[] parameter = { 0x78, 0x56, 0x34, 0x12 };
        byte[] check = Encoding.ASCII.GetBytes("TESTKEY!");
        byte[] header = new byte[4096]; header[0] = 0x89; header[1] = 0x7d; header[2] = 0x1c;
        header[4] = 0x49; header[6] = 0x0f; Buffer.BlockCopy(parameter, 0, header, 8, 4);
        byte[] wrapped = Rc4(parameter, check); Buffer.BlockCopy(wrapped, 0, header, 12, 8);
        byte[] selected = { check[6], check[0], check[5] }; byte[] repeated = new byte[16];
        for (int i = 0; i < 16; i++) repeated[i] = parameter[i % 4];
        byte[] stage = Rc4(selected, repeated); Buffer.BlockCopy(selected, 0, stage, 0, 3);
        byte[] key = Rc4(parameter, stage); byte[] stream = Rc4(key, new byte[512]);
        header[46] = Crc(header);
        byte[] payload = new byte[payloadBytes]; new Random(seed).NextBytes(payload);
        byte[] cipher = new byte[4096 + payloadBytes]; Buffer.BlockCopy(header, 0, cipher, 0, 4096);
        for (int i = 0; i < payload.Length; i++) cipher[4096 + i] = (byte)(payload[i] ^ stream[i & 511]);
        File.WriteAllBytes(path, cipher);
    }
    public static object[] BoundedScan(string root, int workers, int capacity) {
        var timer = Stopwatch.StartNew(); var dirs = new Stack<string>(); dirs.Push(root);
        var files = new BlockingCollection<string>(capacity); int plain = 0, count = 0;
        Task consumer = Task.Run(() => Parallel.ForEach(files.GetConsumingEnumerable(), new ParallelOptions { MaxDegreeOfParallelism = workers }, path => {
            byte[] h = new byte[26];
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)) {
                int n = fs.Read(h, 0, h.Length); Interlocked.Increment(ref count);
                if (n < 2 || (h[0] & 0xf0) != 0x80 || h[1] != 0x7d) Interlocked.Increment(ref plain);
            }
        }));
        while (dirs.Count > 0) {
            string dir = dirs.Pop();
            foreach (string entry in Directory.GetFileSystemEntries(dir)) {
                var attrs = File.GetAttributes(entry);
                if ((attrs & FileAttributes.ReparsePoint) != 0) continue;
                if ((attrs & FileAttributes.Directory) != 0) dirs.Push(entry); else files.Add(entry);
            }
        }
        files.CompleteAdding(); consumer.GetAwaiter().GetResult(); timer.Stop();
        return new object[] { timer.Elapsed.TotalSeconds, count, plain };
    }
    public static object[] HashRead(string path, int rounds) {
        var hash = SHA256.Create(); var buffer = new byte[1024 * 1024];
        var timer = Stopwatch.StartNew(); long bytes = 0;
        for (int i = 0; i < rounds; i++) using (var fs = File.OpenRead(path)) { int n; while ((n = fs.Read(buffer, 0, buffer.Length)) > 0) { hash.TransformBlock(buffer, 0, n, buffer, 0); bytes += n; } hash.TransformFinalBlock(new byte[0], 0, 0); hash.Initialize(); }
        timer.Stop(); hash.Dispose(); return new object[] { timer.Elapsed.TotalSeconds, bytes };
    }
}
'@
if (-not ('UnlockPerfBench' -as [type])) { Add-Type -TypeDefinition $benchmarkSource }
$root = Join-Path ([IO.Path]::GetTempPath()) ('unlock-perf-' + [guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($root) | Out-Null

try {
    $payload = New-Object byte[] 128
    for ($i = 0; $i -lt $FileCount; $i++) {
        if (($i % 100) -eq 0) {
            $directory = Join-Path $root ('d{0:D4}' -f [int]($i / 100))
            [IO.Directory]::CreateDirectory($directory) | Out-Null
        }
        $path = Join-Path $directory ('f{0:D5}.bin' -f $i)
        [IO.File]::WriteAllBytes($path, $payload)
    }

    $scanRows = @()
    foreach ($workerCount in @(1, 2, 4, 8, 16)) {
        $legacy = [UnlockPerfBench]::OldScan($root, $workerCount)
        $scanTimer = [Diagnostics.Stopwatch]::StartNew()
        $scan = [UnlockPortable.EngineV2]::StartScan($root, $workerCount)
        $result = $scan.Task.GetAwaiter().GetResult()
        $scanTimer.Stop()
        $bounded = [UnlockPerfBench]::BoundedScan($root, $workerCount, [Math]::Max(64, $workerCount * 8))
        $scanRows += [pscustomobject]@{ Workers = $workerCount; LegacySeconds = [Math]::Round([double]$legacy[0], 3); CurrentSeconds = [Math]::Round($scanTimer.Elapsed.TotalSeconds, 3); BoundedSeconds = [Math]::Round([double]$bounded[0], 3); Files = $result.Scanned; Errors = $result.Errors }
    }

    $encryptedRoot = Join-Path $root 'encrypted-samples'
    [IO.Directory]::CreateDirectory($encryptedRoot) | Out-Null
    $sampleCount = [Math]::Min(100, [Math]::Max(10, [int]($FileCount / 100)))
    for ($i = 0; $i -lt $sampleCount; $i++) { [UnlockPerfBench]::CreateEncrypted((Join-Path $encryptedRoot ('e{0:D4}.bin' -f $i)), 4096, $i + 1) }
    $candidateTimer = [Diagnostics.Stopwatch]::StartNew()
    $candidateJob = [UnlockPortable.EngineV2]::StartScan($encryptedRoot, $Workers)
    $candidateResult = $candidateJob.Task.GetAwaiter().GetResult()
    $candidateTimer.Stop()

    $decryptRows = @()
    $decryptRoot = Join-Path $root 'decrypt-samples'
    [IO.Directory]::CreateDirectory($decryptRoot) | Out-Null
    $decryptCount = [Math]::Min(32, [Math]::Max(8, [int]($FileCount / 250)))
    $sources = New-Object 'System.Collections.Generic.List[string]'
    $targets = New-Object 'System.Collections.Generic.List[string]'
    for ($i = 0; $i -lt $decryptCount; $i++) {
        $source = Join-Path $decryptRoot ('source{0:D3}.bin' -f $i)
        [UnlockPerfBench]::CreateEncrypted($source, 1024 * 1024, $i + 100)
        $sources.Add($source); $targets.Add((Join-Path $decryptRoot ('out{0:D3}.bin' -f $i)))
    }
    foreach ($workerCount in @(1, 2, 4, 8, 16)) {
        $job = [UnlockPortable.EngineV2]::StartBatch($sources.ToArray(), $targets.ToArray(), $workerCount)
        $decryptTimer = [Diagnostics.Stopwatch]::StartNew()
        $batch = $job.Task.GetAwaiter().GetResult()
        $decryptTimer.Stop()
        foreach ($target in $targets) { Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue }
        $decryptRows += [pscustomobject]@{ Workers = $workerCount; Seconds = [Math]::Round($decryptTimer.Elapsed.TotalSeconds, 3); Success = @($batch | Where-Object Ok).Count; Failures = @($batch | Where-Object { -not $_.Ok }).Count }
    }

    $hashSample = Join-Path $decryptRoot 'source000.bin'
    $hashCost = [UnlockPerfBench]::HashRead($hashSample, 2)

    $crcHeader = New-Object byte[] 512
    $crcTimes = [UnlockPerfBench]::Run($crcHeader, 100000)

    'Ordinary scan matrix (seconds):'
    $scanRows | Format-Table -AutoSize
    'Supported-header scan:'
    [pscustomobject]@{ Files = $sampleCount; Workers = $Workers; Seconds = [Math]::Round($candidateTimer.Elapsed.TotalSeconds, 3); Matches = $candidateResult.Files.Count; Errors = $candidateResult.Errors } | Format-List
    'Decrypt matrix (synthetic 1 MiB payloads):'
    $decryptRows | Format-Table -AutoSize
    'SHA-256 read-only cost (2 passes over one ciphertext file):'
    [pscustomobject]@{ Seconds = [Math]::Round([double]$hashCost[0], 3); BytesRead = $hashCost[1] } | Format-List
    'CRC microbenchmark:'
    [pscustomobject]@{
        Files = $FileCount
        Workers = $Workers
        BitwiseCrc100kSeconds = [Math]::Round([double]$crcTimes[0], 3)
        TableCrc100kSeconds = [Math]::Round([double]$crcTimes[1], 3)
    } | Format-List
}
finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
