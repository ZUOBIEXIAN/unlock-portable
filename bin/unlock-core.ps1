param(
    [Parameter(Position = 0)][string]$SourcePath,
    [Parameter(Position = 1)][string]$DestinationPath,
    [Alias('s')][switch]$ScanOnly,
    [Alias('M')][switch]$Monitor,
    [ValidateRange(1, 32)][int]$W = 4,
    [switch]$NoProgress,
    [Alias('Ms')][switch]$MonitorStatus,
    [Alias('Mx')][switch]$MonitorStop,
    [switch]$Help,
    [switch]$MonitorWorker,
    [switch]$Library
)

$ErrorActionPreference = 'Stop'

function Show-UnlockHelp {
    Write-Host @'
用法：unlock <源路径> [目标路径] [参数]
参数顺序：源路径 目标路径 -s/-M -W -NoProgress -Ms/-Mx（大小写不敏感）

位置参数：
  <源路径>          文件或文件夹（必填；-Ms/-Mx 除外）
  [目标路径]        输出文件或目录（可选，省略时原位解密）

开关参数：
  -s, -ScanOnly     只扫描
  -M, -Monitor      后台监控，新增加密文件自动解密
  -W <n>            并行线程数（默认 4，1-32）
  -NoProgress       关闭进度显示
  -Ms, -MonitorStatus  查看监控状态
  -Mx, -MonitorStop    关闭监控（带文件夹关单个，不带关全部）
  -Help             显示帮助

示例：
  unlock "D:\资料\示例.docx"
  unlock "D:\资料"
  unlock "D:\资料\示例.docx" "D:\输出.docx"
  unlock "D:\资料" "D:\输出目录"
  unlock "D:\资料" -s
  unlock "D:\资料" -M
  unlock "D:\资料" -W 8
  unlock -Ms
  unlock -Mx
'@
}

if ($Help -or $SourcePath -in @('--help', '-h', '/?') -or (-not $SourcePath -and -not $Library -and -not $Monitor -and -not $MonitorWorker -and -not $MonitorStatus -and -not $MonitorStop)) {
    Show-UnlockHelp
    exit 0
}

# 引擎优先加载同目录预编译 DLL（unlock-engine.dll，由 unlock-engine.cs 编译），缺失时回落到内嵌源码编译。
# 更新引擎后必须重新编译 DLL 或删除它，否则会加载旧引擎。
if (-not ('UnlockPortable.EngineV2' -as [type])) {
    $engineDll = Join-Path $PSScriptRoot 'unlock-engine.dll'
    if (Test-Path -LiteralPath $engineDll) {
        Add-Type -Path $engineDll
    } else {
    Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.IO;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace UnlockPortable {
    public sealed class HeaderInfo {
        public string Kind;
        public string Reason;
        public long FileBytes;
    }

    public sealed class DecryptResult {
        public string Destination;
        public long PlainBytes;
        public string SHA256;
    }

    public static class EngineV2 {
        const int HeaderSize = 4096;
        const int Period = 512;
        const uint FindFirstExLargeFetch = 2;
        const uint FileAttributeDirectory = 0x10;
        const uint FileAttributeReparsePoint = 0x400;
        const int ErrorFileNotFound = 2;
        const int ErrorNoMoreFiles = 18;
        [ThreadStatic] static byte[] inspectHeader;
        static readonly byte[] crcTable = CreateCrcTable();

        static byte[] CreateCrcTable() {
            byte[] table = new byte[256];
            for (int value = 0; value < table.Length; value++) {
                int next = value;
                for (int bit = 0; bit < 8; bit++) next = (next >> 1) ^ ((next & 1) != 0 ? 0xe0 : 0);
                table[value] = (byte)next;
            }
            return table;
        }

        static byte[] GetInspectHeader() {
            if (inspectHeader == null) inspectHeader = new byte[512];
            return inspectHeader;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct FindData {
            public uint Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint Reserved0;
            public uint Reserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string FileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string AlternateFileName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindFirstFileExW(string fileName, int infoLevel, out FindData findData,
            int searchOp, IntPtr searchFilter, uint additionalFlags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindFirstFileW(string fileName, out FindData findData);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool FindNextFileW(IntPtr findHandle, out FindData findData);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool FindClose(IntPtr findHandle);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern uint GetFileAttributesW(string path);

        static int ReadUpTo(Stream stream, byte[] bytes, int count) {
            int total = 0;
            while (total < count) {
                int read = stream.Read(bytes, total, count - total);
                if (read == 0) break;
                total += read;
            }
            return total;
        }

        static byte CRCStep(byte state, byte value) {
            return crcTable[state ^ value];
        }

        static byte HeaderCRC(byte[] header) {
            byte state = 255;
            for (int i = 8; i < 12; i++) state = CRCStep(state, header[i]);
            for (int i = 28; i < 512; i++) if (i != 46) state = CRCStep(state, header[i]);
            return (byte)(255 - state);
        }

        static HeaderInfo InspectStream(FileStream stream, out byte[] header) {
            header = GetInspectHeader();
            long length = stream.Length;
            HeaderInfo info = new HeaderInfo {Kind = "Plain", Reason = "未发现加密头", FileBytes = length};
            int count = ReadUpTo(stream, header, 26);
            // Magic family 0x7d8?. Do not treat an arbitrary binary extension as encrypted.
            if (count < 2 || (header[0] & 0xf0) != 0x80 || header[1] != 0x7d) return info;
            if (count < 26 || length < HeaderSize) {
                info.Kind = "Invalid"; info.Reason = "加密头不完整"; return info;
            }
            // The tested profile. Do not guess an unverified mode or version.
            if (header[0] != 0x89 || header[2] != 0x1c) {
                info.Kind = "Unsupported";
                info.Reason = String.Format("不支持的加密版本或模式（版本字节 0x{0:X2}，模式字节 0x{1:X2}）", header[0], header[2]);
                return info;
            }
            // Metadata byte 4 is deliberately not fixed to 0x25/0x40.
            // Bytes 6..7 are also metadata, not an encryption-mode selector.
            // Both 0x000f and 0x000d samples have the same verified derivation.
            // The enterprise marker/password index at 20..25 is not a universal magic.
            int more = 512 - count;
            while (more > 0) {
                int read = stream.Read(header, count, more);
                if (read == 0) break;
                count += read; more -= read;
            }
            if (count != 512 || HeaderCRC(header) != header[46]) {
                info.Kind = "Invalid"; info.Reason = "加密头 CRC 校验失败"; return info;
            }
            info.Kind = "Supported"; info.Reason = "版本 9 / 已验证的 RC4 格式";
            return info;
        }

        public static HeaderInfo Inspect(string filename) {
            using (FileStream stream = new FileStream(filename, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)) {
                byte[] header;
                return InspectStream(stream, out header);
            }
        }

        static byte[] Slice(byte[] data, int offset, int count) {
            byte[] part = new byte[count];
            Buffer.BlockCopy(data, offset, part, 0, count);
            return part;
        }

        static byte[] RC4(byte[] key, byte[] input) {
            byte[] state = new byte[256];
            for (int n = 0; n < 256; n++) state[n] = (byte)n;
            int j = 0;
            for (int n = 0; n < 256; n++) {
                j = (j + state[n] + key[n % key.Length]) & 255;
                byte t = state[n]; state[n] = state[j]; state[j] = t;
            }
            int i = 0; j = 0;
            byte[] output = new byte[input.Length];
            for (int n = 0; n < input.Length; n++) {
                i = (i + 1) & 255;
                j = (j + state[i]) & 255;
                byte t = state[i]; state[i] = state[j]; state[j] = t;
                output[n] = (byte)(input[n] ^ state[(state[i] + state[j]) & 255]);
            }
            Array.Clear(state, 0, state.Length);
            return output;
        }

        static byte[] KeyStream(byte[] header) {
            byte[] parameter = Slice(header, 8, 4);
            byte[] check = RC4(parameter, Slice(header, 12, 8));
            byte[] selected = new byte[] {check[6], check[0], check[5]};
            byte[] repeated = new byte[16];
            for (int i = 0; i < 16; i++) repeated[i] = parameter[i % 4];
            byte[] stage1 = RC4(selected, repeated);
            Buffer.BlockCopy(selected, 0, stage1, 0, selected.Length);
            byte[] key = RC4(parameter, stage1);
            byte[] stream = RC4(key, new byte[Period]);
            Array.Clear(check, 0, check.Length);
            Array.Clear(selected, 0, selected.Length);
            Array.Clear(stage1, 0, stage1.Length);
            Array.Clear(key, 0, key.Length);
            return stream;
        }

        static string Hex(byte[] data) { return BitConverter.ToString(data).Replace("-", "").ToLowerInvariant(); }

        public static DecryptResult DecryptFile(string source, string destination, Action<long,long> progress) {
            source = Path.GetFullPath(source);
            destination = Path.GetFullPath(destination);
            bool inPlace = String.Equals(source, destination, StringComparison.OrdinalIgnoreCase);
            if ((File.GetAttributes(source) & FileAttributes.ReparsePoint) != 0) throw new IOException("不处理符号链接或重解析点");
            if (!inPlace && (File.Exists(destination) || Directory.Exists(destination))) throw new IOException("输出文件已存在，拒绝覆盖：" + destination);
            string parent = Path.GetDirectoryName(destination);
            bool parentExisted = Directory.Exists(parent);
            DateTime parentWriteTime = parentExisted ? Directory.GetLastWriteTimeUtc(parent) : DateTime.MinValue;
            Directory.CreateDirectory(parent);
            string temporary = Path.Combine(parent, "unlock_" + Guid.NewGuid().ToString("N") + "_" + Path.GetFileName(destination) + ".tmp");
            byte[] stream = null;
            bool committed = false;
            long plainBytes = 0;
            long originalLength = 0;
            DateTime originalWrite = File.GetLastWriteTimeUtc(source);
            string digest = null;
            try {
                // Disallow writers while reading. Scan results are revalidated here.
                using (FileStream input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read)) {
                    originalLength = input.Length;
                    byte[] header;
                    HeaderInfo info = InspectStream(input, out header);
                    if (info.Kind != "Supported") throw new InvalidDataException(info.Reason);
                    stream = KeyStream(header);
                    long expected = originalLength - HeaderSize;
                    input.Position = HeaderSize;
                    using (SHA256 sha = SHA256.Create())
                    using (FileStream output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None)) {
                        byte[] buffer = new byte[1024 * 1024];
                        Stopwatch clock = Stopwatch.StartNew();
                        if (progress != null) progress(0, expected);
                        int read;
                        while ((read = input.Read(buffer, 0, buffer.Length)) > 0) {
                            for (int i = 0; i < read; i++) buffer[i] ^= stream[(int)((plainBytes + i) & 511)];
                            sha.TransformBlock(buffer, 0, read, buffer, 0);
                            output.Write(buffer, 0, read);
                            plainBytes += read;
                            if (progress != null && clock.ElapsedMilliseconds >= 120) { progress(plainBytes, expected); clock.Restart(); }
                        }
                        sha.TransformFinalBlock(new byte[0], 0, 0);
                        digest = Hex(sha.Hash);
                        output.Flush(true);
                        if (plainBytes != expected) throw new IOException("读取期间原文件长度发生变化");
                        if (progress != null) progress(plainBytes, expected);
                    }
                }
                using (SHA256 sha = SHA256.Create())
                using (FileStream check = new FileStream(temporary, FileMode.Open, FileAccess.Read, FileShare.Read)) {
                    if (check.Length != plainBytes || Hex(sha.ComputeHash(check)) != digest) throw new IOException("临时输出校验失败");
                }
                if (new FileInfo(source).Length != originalLength || File.GetLastWriteTimeUtc(source) != originalWrite) {
                    throw new IOException("替换前原文件已发生变化");
                }
                if (inPlace) {
                    // Atomic replacement, not delete-then-rename. Failure preserves the source.
                    FileAttributes originalAttributes = File.GetAttributes(source);
                    bool readOnly = (originalAttributes & FileAttributes.ReadOnly) != 0;
                    if (readOnly) File.SetAttributes(source, originalAttributes & ~FileAttributes.ReadOnly);
                    try {
                        File.Replace(temporary, source, null);
                    } finally {
                        if (readOnly && File.Exists(source)) File.SetAttributes(source, originalAttributes);
                    }
                } else {
                    File.Move(temporary, destination);
                }
                committed = true;
                // Preserve the source timestamps so timestamp-based incremental
                // builds do not treat the decrypted file (or its directory) as changed.
                try { File.SetLastWriteTimeUtc(destination, originalWrite); } catch { }
                if (parentExisted) { try { Directory.SetLastWriteTimeUtc(parent, parentWriteTime); } catch { } }
                return new DecryptResult {Destination = destination, PlainBytes = plainBytes, SHA256 = digest};
            } finally {
                if (stream != null) Array.Clear(stream, 0, stream.Length);
                if (!committed && File.Exists(temporary)) {
                    try { File.Delete(temporary); } catch { }
                }
            }
        }

        static T WithReadablePath<T>(string path, Func<string, T> action) {
            if (!String.Equals(Path.GetExtension(path), ".ps1", StringComparison.OrdinalIgnoreCase)) return action(path);
            string directory = Path.GetDirectoryName(path);
            string name = Path.GetFileName(path);
            string temporaryName = Path.GetFileNameWithoutExtension(name) + "." + Guid.NewGuid().ToString("N").Substring(0, 8) + ".txt";
            string temporary = Path.Combine(directory, temporaryName);
            DateTime directoryWriteTime = Directory.GetLastWriteTimeUtc(directory);
            File.Move(path, temporary);
            try {
                return action(temporary);
            } finally {
                Exception moveFailure = null;
                try { File.Move(temporary, path); }
                catch (Exception ex) { moveFailure = ex; }
                // Renaming in and out updates the directory timestamp; scans must
                // not make untouched .ps1 files (or their directory) look changed.
                try { Directory.SetLastWriteTimeUtc(directory, directoryWriteTime); } catch { }
                if (moveFailure != null) throw new IOException("无法自动改回 .ps1 名称，请手动把 " + temporary + " 改回 " + name + "：" + moveFailure.Message, moveFailure);
            }
        }

        public static ScanJob StartScan(string root, int workers) {
            ScanJob job = new ScanJob();
            job.Task = Task.Run(() => RunScan(root, workers, job));
            return job;
        }

        static ScanResult RunScan(string root, int workers, ScanJob job)
        {
            ScanResult result = new ScanResult();
            Regex temporaryPattern = new Regex("^unlock_[0-9a-f]{32}_.+\\.tmp$", RegexOptions.IgnoreCase);
            uint rootAttributes = GetFileAttributesW(root);
            if (rootAttributes == UInt32.MaxValue)
            {
                result.Errors++;
                result.Issues.Add("读取失败：" + root + " — " + new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()).Message);
                return result;
            }
            if ((rootAttributes & FileAttributeReparsePoint) != 0)
            {
                result.Links++;
                return result;
            }

            // 流水线扫描：枚举线程并行游走目录（不排除任何目录），识别线程同时消费候选文件。
            // 小于加密头尺寸的文件直接判普通文件：用枚举返回的大小，不必打开。
            var dirQueue = new ConcurrentQueue<string>();
            var fileQueue = new ConcurrentQueue<string>();
            var matched = new ConcurrentBag<string>();
            var issues = new ConcurrentBag<string>();
            int pendingDirs = 0;
            int plain = 0, invalid = 0, unsupported = 0, errors = 0, links = 0, scanned = 0;
            var traversalDone = new ManualResetEventSlim(false);

            ThreadStart traverseWorker = () =>
            {
                while (true)
                {
                    WaitWhilePaused();
                    if (CancelRequested) break;
                    string directory;
                    if (!dirQueue.TryDequeue(out directory))
                    {
                        if (Volatile.Read(ref pendingDirs) == 0) break;
                        Thread.Sleep(1);
                        continue;
                    }
                    try
                    {
                        FindData data;
                        string pattern = Path.Combine(directory, "*");
                        IntPtr handle = FindFirstFileExW(pattern, 0, out data, 0, IntPtr.Zero, FindFirstExLargeFetch);
                        if (handle == new IntPtr(-1))
                        {
                            int firstError = Marshal.GetLastWin32Error();
                            if (firstError == 87 || firstError == 50)
                                handle = FindFirstFileW(pattern, out data);
                        }
                        if (handle == new IntPtr(-1))
                        {
                            int error = Marshal.GetLastWin32Error();
                            if (error != ErrorFileNotFound && error != ErrorNoMoreFiles)
                            {
                                Interlocked.Increment(ref errors);
                                issues.Add("目录读取失败：" + directory + " — " + new System.ComponentModel.Win32Exception(error).Message);
                            }
                            continue;
                        }
                        try
                        {
                            do
                            {
                                WaitWhilePaused();
                                if (CancelRequested) break;
                                string name = data.FileName;
                                if (name == "." || name == "..") continue;
                                string entry = Path.Combine(directory, name);
                                if ((data.Attributes & FileAttributeReparsePoint) != 0) { Interlocked.Increment(ref links); continue; }
                                if ((data.Attributes & FileAttributeDirectory) != 0)
                                {
                                    Interlocked.Increment(ref pendingDirs);
                                    dirQueue.Enqueue(entry);
                                    continue;
                                }
                                if (temporaryPattern.IsMatch(name)) continue;
                                long size = (((long)data.FileSizeHigh) << 32) | (long)data.FileSizeLow;
                                Interlocked.Increment(ref scanned);
                                if (size < HeaderSize)
                                {
                                    Interlocked.Increment(ref plain);
                                    continue;
                                }
                                fileQueue.Enqueue(entry);
                                Interlocked.Increment(ref job.Total);
                            } while (FindNextFileW(handle, out data));
                            if (!CancelRequested)
                            {
                                int error = Marshal.GetLastWin32Error();
                                if (error != ErrorNoMoreFiles)
                                {
                                    Interlocked.Increment(ref errors);
                                    issues.Add("目录读取失败：" + directory + " — " + new System.ComponentModel.Win32Exception(error).Message);
                                }
                            }
                        }
                        finally { FindClose(handle); }
                    }
                    finally
                    {
                        Interlocked.Decrement(ref pendingDirs);
                    }
                }
            };

            ThreadStart inspectWorker = () =>
            {
                while (true)
                {
                    WaitWhilePaused();
                    if (CancelRequested) return;
                    string candidate;
                    if (!fileQueue.TryDequeue(out candidate))
                    {
                        if (traversalDone.IsSet) return;
                        Thread.Sleep(1);
                        continue;
                    }
                    try
                    {
                        HeaderInfo info = WithReadablePath(candidate, p => Inspect(p));
                        switch (info.Kind)
                        {
                            case "Supported": matched.Add(candidate); break;
                            case "Plain": Interlocked.Increment(ref plain); break;
                            case "Invalid": Interlocked.Increment(ref invalid); issues.Add("损坏或不完整：" + candidate + " — " + info.Reason); break;
                            case "Unsupported": Interlocked.Increment(ref unsupported); issues.Add("暂不支持：" + candidate + " — " + info.Reason); break;
                        }
                    }
                    catch (Exception ex)
                    {
                        Interlocked.Increment(ref errors);
                        issues.Add("读取失败：" + candidate + " — " + ex.GetBaseException().Message);
                    }
                    Interlocked.Increment(ref job.Done);
                }
            };

            try
            {
                var inspectThreads = new List<Thread>();
                for (int i = 0; i < workers; i++)
                {
                    var thread = new Thread(inspectWorker);
                    thread.IsBackground = true;
                    inspectThreads.Add(thread);
                    thread.Start();
                }
                if ((rootAttributes & FileAttributeDirectory) == 0)
                {
                    fileQueue.Enqueue(root);
                    job.Total = 1;
                    Interlocked.Increment(ref scanned);
                    traversalDone.Set();
                }
                else
                {
                    Interlocked.Increment(ref pendingDirs);
                    dirQueue.Enqueue(root);
                    var traverseThreads = new List<Thread>();
                    for (int i = 0; i < workers; i++)
                    {
                        var thread = new Thread(traverseWorker);
                        thread.IsBackground = true;
                        traverseThreads.Add(thread);
                        thread.Start();
                    }
                    foreach (var thread in traverseThreads) thread.Join();
                    traversalDone.Set();
                }
                foreach (var thread in inspectThreads) thread.Join();
            }
            finally
            {
                traversalDone.Dispose();
            }
            if (CancelRequested) throw new OperationCanceledException("扫描已取消");

            result.Scanned = scanned;
            result.Plain = plain;
            result.Invalid = invalid;
            result.Unsupported = unsupported;
            result.Errors = errors;
            result.Links = links;
            result.Files = new List<string>(matched);
            result.Issues = new List<string>(issues);
            result.Files.Sort(StringComparer.OrdinalIgnoreCase);
            result.Issues.Sort(StringComparer.OrdinalIgnoreCase);
            return result;
        }

        public static volatile bool CancelRequested;

        public static volatile bool PauseRequested;

        public static void InstallCancelHandler() {
            try { Console.TreatControlCAsInput = true; } catch { return; }
            AppDomain.CurrentDomain.ProcessExit += (sender, args) => {
                try { Console.TreatControlCAsInput = false; } catch { }
            };
        }

        public static bool ConsumeCtrlC() {
            bool pressed = false;
            try {
                while (Console.KeyAvailable) {
                    ConsoleKeyInfo key = Console.ReadKey(true);
                    if (key.Key == ConsoleKey.C && (key.Modifiers & ConsoleModifiers.Control) != 0) pressed = true;
                }
            } catch { return false; }
            return pressed;
        }

        static void WaitWhilePaused() {
            while (PauseRequested && !CancelRequested) Thread.Sleep(100);
        }

        public static BatchJob StartBatch(string[] sources, string[] targets, int workers) {
            BatchJob job = new BatchJob {Total = sources.Length};
            job.Task = Task.Run(() => DecryptBatch(sources, targets, workers, job));
            return job;
        }

        static BatchResult[] DecryptBatch(string[] sources, string[] targets, int workers, BatchJob job) {
            BatchResult[] results = new BatchResult[sources.Length];
            Parallel.For(0, sources.Length, new ParallelOptions {MaxDegreeOfParallelism = workers}, i => {
                WaitWhilePaused();
                BatchResult item = new BatchResult {Source = sources[i]};
                if (CancelRequested) {
                    item.Cancelled = true;
                    results[i] = item;
                    Interlocked.Increment(ref job.Done);
                    return;
                }
                try {
                    bool inPlace = String.Equals(sources[i], targets[i], StringComparison.OrdinalIgnoreCase);
                    DecryptResult done = WithReadablePath(sources[i], readable => DecryptFile(readable, inPlace ? readable : targets[i], null));
                    item.Ok = true;
                    item.PlainBytes = done.PlainBytes;
                } catch (Exception ex) {
                    item.Error = ex.GetBaseException().Message;
                }
                results[i] = item;
                Interlocked.Increment(ref job.Done);
            });
            return results;
        }
    }

    public sealed class ScanResult {
        public List<string> Files = new List<string>();
        public List<string> Issues = new List<string>();
        public int Scanned;
        public int Plain;
        public int Invalid;
        public int Unsupported;
        public int Links;
        public int Errors;
    }

    public sealed class ScanJob {
        public int Total;
        public int Done;
        public Task<ScanResult> Task;
    }

    public sealed class BatchJob {
        public int Total;
        public int Done;
        public Task<BatchResult[]> Task;
    }

    public sealed class BatchResult {
        public string Source;
        public bool Ok;
        public long PlainBytes;
        public string Error;
        public bool Cancelled;
    }
}
'@
    }
}

function Invoke-WithReadablePath([string]$Path, [scriptblock]$Action) {
    if ([IO.Path]::GetExtension($Path) -ine '.ps1') { return & $Action $Path }
    $directory = Split-Path -Parent $Path
    $name = Split-Path -Leaf $Path
    $temporaryName = [IO.Path]::GetFileNameWithoutExtension($name) + '.' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt'
    $directoryWriteTime = (Get-Item -LiteralPath $directory).LastWriteTimeUtc
    Rename-Item -LiteralPath $Path -NewName $temporaryName -ErrorAction Stop
    $temporary = Join-Path $directory $temporaryName
    try { return & $Action $temporary }
    finally {
        try { Rename-Item -LiteralPath $temporary -NewName $name -ErrorAction Stop }
        catch { Write-Warning "无法自动改回 .ps1 名称，请手动把 $temporary 改回 $name：$($_.Exception.Message)" }
        try { [IO.Directory]::SetLastWriteTimeUtc($directory, $directoryWriteTime) } catch { }
    }
}

function Show-Bar([string]$Label, [long]$Done, [long]$Total) {
    $spinFrames = @('⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏')
    $script:UnlockSpinIndex = ($script:UnlockSpinIndex + 1) % $spinFrames.Count
    $spin = $spinFrames[$script:UnlockSpinIndex]
    if ($Total -gt 0) {
        $width = 20
        $ratio = [Math]::Min(1.0, [double]$Done / $Total)
        $filled = [int][Math]::Floor($ratio * $width)
        $percent = [int][Math]::Floor($ratio * 100)
        Write-Host "`r$Label $spin $(('━' * $filled))" -NoNewline -ForegroundColor Cyan
        Write-Host ('─' * ($width - $filled)) -NoNewline -ForegroundColor DarkCyan
        Write-Host (' {0,3}% ({1}/{2})          ' -f $percent, $Done, $Total) -NoNewline -ForegroundColor White
    } else {
        Write-Host "`r$Label $spin …          " -NoNewline -ForegroundColor Cyan
    }
}

function Test-UnlockKeys {
    if ([Console]::IsInputRedirected) { return }
    if (-not [UnlockPortable.EngineV2]::ConsumeCtrlC()) { return }
    [UnlockPortable.EngineV2]::PauseRequested = $true
    Show-UnlockCursor
    Write-Host ''
    while ($true) {
        $answer = "$(Read-Host '已暂停。是否退出？(Y 退出 / N 继续)')".Trim()
        if ($answer -ieq 'N') {
            [UnlockPortable.EngineV2]::PauseRequested = $false
            Hide-UnlockCursor
            return
        }
        if ($answer -ieq 'Y') {
            [UnlockPortable.EngineV2]::PauseRequested = $false
            [UnlockPortable.EngineV2]::CancelRequested = $true
            return
        }
        Write-Host '请输入 Y 或 N，然后按回车。' -ForegroundColor DarkYellow
    }
}

function Hide-UnlockCursor { try { [Console]::CursorVisible = $false } catch { } }
function Show-UnlockCursor { try { [Console]::CursorVisible = $true } catch { } }

function Get-UnlockMonitorDir {
    $dir = Join-Path $env:LOCALAPPDATA 'Programs\unlock-cli'
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    return $dir
}

function Get-UnlockMonitorKey([string]$Root) {
    $normalized = $Root.TrimEnd('\').ToLowerInvariant()
    $hash = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($normalized))
    return ([BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant()).Substring(0, 12)
}

function Get-UnlockMonitorStatePath([string]$Root) {
    return (Join-Path (Get-UnlockMonitorDir) ('monitor-state-' + (Get-UnlockMonitorKey $Root) + '.json'))
}

function Get-UnlockMonitorStopPath([string]$Root) {
    return (Join-Path (Get-UnlockMonitorDir) ('monitor-stop-' + (Get-UnlockMonitorKey $Root) + '.flag'))
}

function Get-UnlockMonitorStateFor([string]$Root) {
    $path = Get-UnlockMonitorStatePath $Root
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    try { $state = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json } catch { return $null }
    if (-not (Get-Process -Id $state.Pid -ErrorAction SilentlyContinue)) { return $null }
    return $state
}

function Get-UnlockMonitorStates {
    $dir = Get-UnlockMonitorDir
    Remove-Item -LiteralPath (Join-Path $dir 'monitor-state.json') -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $dir 'monitor-stop.flag') -Force -ErrorAction SilentlyContinue
    $result = @()
    Get-ChildItem -LiteralPath $dir -Filter 'monitor-state-*.json' -ErrorAction SilentlyContinue | ForEach-Object {
        $state = $null
        try { $state = Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json } catch { }
        if ($state -and (Get-Process -Id $state.Pid -ErrorAction SilentlyContinue)) { $result += $state }
        else { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
    }
    return $result
}

function Show-MonitorStatus {
    $states = @(Get-UnlockMonitorStates)
    if ($states.Count -eq 0) {
        Write-Host '未在监控。' -ForegroundColor Cyan
        exit 0
    }
    foreach ($state in $states) {
        Write-Host "正在监控：$($state.Root)"
        Write-Host "进程 PID：$($state.Pid)  启动时间：$($state.Started)  线程数：$($state.Workers)"
    }
    exit 0
}

function Stop-UnlockMonitor([string]$Root) {
    $states = @()
    if ($Root) {
        $one = Get-UnlockMonitorStateFor $Root
        if ($one) { $states = @($one) }
    } else {
        $states = @(Get-UnlockMonitorStates)
    }
    if ($states.Count -eq 0) {
        Write-Host '未在监控。' -ForegroundColor Cyan
        exit 0
    }
    $pids = @()
    foreach ($state in $states) {
        New-Item -ItemType File -Path (Get-UnlockMonitorStopPath $state.Root) -Force | Out-Null
        Write-Host "正在关闭监控（PID $($state.Pid)）：$($state.Root)"
        $pids += [int]$state.Pid
    }
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        $alive = @($pids | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue })
        if ($alive.Count -eq 0) { break }
        Start-Sleep -Milliseconds 100
    }
    $forced = $false
    foreach ($pidValue in $pids) {
        if (Get-Process -Id $pidValue -ErrorAction SilentlyContinue) {
            Stop-Process -Id $pidValue -Force -ErrorAction SilentlyContinue
            $forced = $true
        }
    }
    if ($forced) { Write-Host '部分监控进程未在限时内退出，已强制停止。' -ForegroundColor DarkYellow }
    else { Write-Host '监控已关闭。' -ForegroundColor Cyan }
    foreach ($state in $states) {
        Remove-Item -LiteralPath (Get-UnlockMonitorStatePath $state.Root) -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Get-UnlockMonitorStopPath $state.Root) -Force -ErrorAction SilentlyContinue
    }
    exit 0
}

function Invoke-DecryptPass([string[]]$Files, [bool]$ShowProgress) {
    $job = [UnlockPortable.EngineV2]::StartBatch($Files, $Files, $W)
    if ($ShowProgress -and -not $NoProgress) { Hide-UnlockCursor }
    while (-not $job.Task.IsCompleted) {
        if ($ShowProgress) { Test-UnlockKeys }
        if ($ShowProgress -and -not $NoProgress -and -not [UnlockPortable.EngineV2]::CancelRequested) { Show-Bar '解密' $job.Done $job.Total }
        Start-Sleep -Milliseconds 50
    }
    if ($ShowProgress -and -not $NoProgress -and -not [UnlockPortable.EngineV2]::CancelRequested) {
        Show-Bar '解密' $job.Total $job.Total
        Write-Host ''
    }
    if ($ShowProgress) { Show-UnlockCursor }
    return $job.Task.Result
}

function Start-UnlockMonitorWorker([string]$Root) {
    $existing = Get-UnlockMonitorStateFor $Root
    if ($null -ne $existing) { throw "该文件夹已在监控中：$Root（PID $($existing.Pid)）。重复启动已拒绝，先运行 unlock -MonitorStop 关闭。" }
    $dir = Get-UnlockMonitorDir
    $logPath = Join-Path $dir ('monitor-' + (Get-UnlockMonitorKey $Root) + '.log')
    $core = Join-Path $PSScriptRoot 'unlock-core.ps1'
    $errPath = $logPath + '.err'
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $core + '" -MonitorWorker "' + $Root + '" -W ' + $W
    $started = Start-Process -FilePath $powershell -ArgumentList $arguments -WindowStyle Hidden -RedirectStandardOutput $logPath -RedirectStandardError $errPath -PassThru -ErrorAction Stop
    if ($started.HasExited) { throw "后台监控进程启动后立即退出，请查看日志：$logPath" }
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $deadline) {
        $state = Get-UnlockMonitorStateFor $Root
        if ($null -ne $state) {
            Write-Host "监控已在后台运行（PID $($state.Pid)，日志：$logPath）" -ForegroundColor Cyan
            Write-Host "监控目录：$Root"
            return
        }
        Start-Sleep -Milliseconds 250
    }
    throw "后台监控进程未就绪，请查看日志：$logPath"
}

function Invoke-UnlockMonitor([string]$Root) {
    $statePath = Get-UnlockMonitorStatePath $Root
    $stopPath = Get-UnlockMonitorStopPath $Root
    $existing = Get-UnlockMonitorStateFor $Root
    if ($null -ne $existing) { throw "该文件夹已在监控中：$Root（PID $($existing.Pid)）。重复启动已拒绝，先运行 unlock -MonitorStop 关闭。" }
    Remove-Item -LiteralPath $stopPath -Force -ErrorAction SilentlyContinue
    @{ Pid = $PID; Root = $Root; Started = (Get-Date).ToString('s'); Workers = $W } | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding UTF8
    $watcher = New-Object IO.FileSystemWatcher
    $watcher.Path = $Root
    $watcher.IncludeSubdirectories = $true
    $watcher.NotifyFilter = [IO.NotifyFilters]::FileName -bor [IO.NotifyFilters]::LastWrite -bor [IO.NotifyFilters]::Size
    $watcher.EnableRaisingEvents = $true
    try {
        $scan = Find-UnlockFiles $Root
        Write-Host "扫描完成：已扫描 $($scan.Scanned) 个，匹配 $($scan.Files.Count) 个，普通文件 $($scan.Plain) 个"
        $failures = New-Object 'System.Collections.Generic.List[string]'
        foreach ($issue in $scan.Issues) { $failures.Add($issue) }
        $failed = $scan.Invalid + $scan.Unsupported + $scan.Errors
        if ($scan.Files.Count -gt 0) {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $outcomes = Invoke-DecryptPass ([string[]]$scan.Files.ToArray()) $true
            $success = 0
            foreach ($outcome in $outcomes) {
                if ($outcome.Ok) { $success++ }
                elseif (-not $outcome.Cancelled) { $failed++; $failures.Add("$($outcome.Source) — $($outcome.Error)") }
            }
            Show-Report $success $failed $sw.Elapsed.TotalSeconds $failures
        } elseif ($failures.Count -gt 0) {
            Show-Failures $failures
        }
        if ([UnlockPortable.EngineV2]::CancelRequested) { return }
        Write-Host "正在监控：$Root（新增加密文件将自动解密，unlock -MonitorStop 关闭）" -ForegroundColor Cyan
        $NoProgress = $true
        $lastSafety = Get-Date
        while (-not (Test-Path -LiteralPath $stopPath)) {
            $changed = $watcher.WaitForChanged([IO.WatcherChangeTypes]::All, 1000)
            $byEvent = (-not $changed.TimedOut)
            if ($byEvent) {
                while ($true) {
                    $more = $watcher.WaitForChanged([IO.WatcherChangeTypes]::All, 500)
                    if ($more.TimedOut) { break }
                }
            }
            $due = $byEvent
            if (((Get-Date) - $lastSafety).TotalSeconds -ge 60) { $due = $true }
            if (-not $due) { continue }
            $lastSafety = Get-Date
            $scan2 = Find-UnlockFiles $Root
            if ($scan2.Files.Count -gt 0) {
                $outcomes2 = Invoke-DecryptPass ([string[]]$scan2.Files.ToArray()) $false
                $decrypted = @($outcomes2 | Where-Object { $_.Ok }).Count
                if ($decrypted -gt 0) { Write-Host ("[{0}] 自动解密 {1} 个文件" -f (Get-Date).ToString('HH:mm:ss'), $decrypted) -ForegroundColor Cyan }
            }
            if ($byEvent -and $scan2.Issues.Count -gt 0) { Show-Failures $scan2.Issues }
        }
    } finally {
        $watcher.EnableRaisingEvents = $false
        $watcher.Dispose()
        Remove-Item -LiteralPath $statePath -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $stopPath -Force -ErrorAction SilentlyContinue
    }
}

function Find-UnlockFiles([string]$Root) {
    $job = [UnlockPortable.EngineV2]::StartScan($Root, $W)
    if (-not $NoProgress) { Hide-UnlockCursor }
    while (-not $job.Task.IsCompleted) {
        Test-UnlockKeys
        if (-not $NoProgress -and -not [UnlockPortable.EngineV2]::CancelRequested) { Show-Bar '扫描' $job.Done $job.Total }
        Start-Sleep -Milliseconds 50
    }
    if ([UnlockPortable.EngineV2]::CancelRequested) { Show-UnlockCursor; exit 1 }
    if (-not $NoProgress) { Show-Bar '扫描' $job.Total $job.Total; Write-Host '' }
    Show-UnlockCursor
    $job.Task.Result
}

function Show-Failures($Failures) {
    if ($Failures.Count -eq 0) { return }
    Write-Host '失败明细：' -ForegroundColor Red
    foreach ($item in $Failures) { Write-Host "  $item" -ForegroundColor Red }
}

function Show-Report([int]$Success, [int]$Failed, [double]$Seconds, $Failures) {
    Write-Host "解密完成：成功 $Success 个，失败 $Failed 个，用时 $([Math]::Round($Seconds, 1)) 秒" -ForegroundColor Cyan
    Show-Failures $Failures
}

if ($Library) { return }

try {
    [UnlockPortable.EngineV2]::InstallCancelHandler()
    if ($MonitorStatus) { Show-MonitorStatus }
    if (($Monitor -or $MonitorWorker) -and -not $SourcePath) { throw '缺少要监控的文件夹路径。用法：unlock <文件夹> -M' }
    if ($MonitorStop) {
        $stopRoot = $null
        if ($SourcePath) {
            try { $stopRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SourcePath) }
            catch { $stopRoot = [IO.Path]::GetFullPath($SourcePath) }
        }
        Stop-UnlockMonitor $stopRoot
    }
    $sourceItem = Get-Item -LiteralPath $SourcePath -Force -ErrorAction Stop
    if ($sourceItem.PSProvider.Name -ne 'FileSystem') { throw '只支持本地或网络文件系统路径。' }
    if ($sourceItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw '不处理符号链接或重解析点。' }
    $source = $sourceItem.FullName
    $destination = $null
    if ($DestinationPath) { $destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DestinationPath) }
    if ($Monitor -or $MonitorWorker) {
        if ($DestinationPath) { throw '监控模式不支持输出路径。' }
        if ($ScanOnly) { throw '监控模式不能与 -ScanOnly 同时使用。' }
        if (-not $sourceItem.PSIsContainer) { throw '监控模式只支持文件夹。' }
        if ($MonitorWorker) { Invoke-UnlockMonitor $source } else { Start-UnlockMonitorWorker $source }
        exit 0
    }
    $files = New-Object 'System.Collections.Generic.List[string]'
    $failed = 0
    $failures = New-Object 'System.Collections.Generic.List[string]'
    if ($sourceItem.PSIsContainer) {
        if ($destination -and $destination.TrimEnd('\') -ieq $source.TrimEnd('\')) { $destination = $null }
        if ($destination -and $destination.StartsWith($source.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw '输出目录不能放在源目录内部。' }
        $scanStopwatch = [Diagnostics.Stopwatch]::StartNew()
        $scan = Find-UnlockFiles $source
        $files = $scan.Files
        $failed = $scan.Invalid + $scan.Unsupported + $scan.Errors
        foreach ($issue in $scan.Issues) { $failures.Add($issue) }
        Write-Host "扫描完成：已扫描 $($scan.Scanned) 个，匹配 $($files.Count) 个，普通文件 $($scan.Plain) 个，用时 $([Math]::Round($scanStopwatch.Elapsed.TotalSeconds, 1)) 秒"
    } else {
        $info = Invoke-WithReadablePath $source { param($p) [UnlockPortable.EngineV2]::Inspect($p) }
        if ($info.Kind -eq 'Plain') { Write-Host '跳过：文件没有支持的加密包头。'; exit 0 }
        if ($info.Kind -ne 'Supported') { throw "$($info.Kind)：$($info.Reason)" }
        $files.Add($source)
    }
    if ($ScanOnly) {
        foreach ($file in $files) { Write-Output $file }
        Show-Failures $failures
        if ($failed) { exit 1 }; exit 0
    }
    if ($sourceItem.PSIsContainer) {
        $targets = New-Object 'System.Collections.Generic.List[string]'
        foreach ($file in $files) {
            if ($destination) { $targets.Add((Join-Path $destination $file.Substring($source.TrimEnd('\').Length + 1))) }
            else { $targets.Add($file) }
        }
        $workers = $W
        if ($files.Count -eq 0) {
            Write-Host '没有需要解密的加密文件。' -ForegroundColor Cyan
            Show-Failures $failures
            if ($failed) { exit 1 }
            exit 0
        }
        $batchStopwatch = [Diagnostics.Stopwatch]::StartNew()
        $job = [UnlockPortable.EngineV2]::StartBatch([string[]]$files.ToArray(), [string[]]$targets.ToArray(), $workers)
        if (-not $NoProgress) { Hide-UnlockCursor }
        while (-not $job.Task.IsCompleted) {
            Test-UnlockKeys
            if (-not $NoProgress -and -not [UnlockPortable.EngineV2]::CancelRequested) { Show-Bar '解密' $job.Done $job.Total }
            Start-Sleep -Milliseconds 50
        }
        if (-not $NoProgress -and -not [UnlockPortable.EngineV2]::CancelRequested) {
            Show-Bar '解密' $job.Total $job.Total
            Write-Host ''
        }
        Show-UnlockCursor
        $outcomes = $job.Task.Result
        $success = 0
        $skipped = 0
        foreach ($outcome in $outcomes) {
            if ($outcome.Cancelled) { $skipped++ }
            elseif ($outcome.Ok) { $success++ }
            else { $failed++; $failures.Add("$($outcome.Source) — $($outcome.Error)") }
        }
        Show-Report $success $failed $batchStopwatch.Elapsed.TotalSeconds $failures
        if ($skipped) { Write-Host "已取消：未处理 $skipped 个文件（正在处理的文件已完整结束，原文件状态正常）" -ForegroundColor DarkYellow }
        if ($failed -or $skipped) { exit 1 }
        exit 0
    }
    $success = 0
    $decryptStopwatch = [Diagnostics.Stopwatch]::StartNew()
    if (-not $NoProgress) { Hide-UnlockCursor }
    foreach ($file in $files) {
        $target = $file
        if ($destination) {
            if ($sourceItem.PSIsContainer) { $target = Join-Path $destination $file.Substring($source.TrimEnd('\').Length + 1) }
            else { $target = $destination }
        }
        $progress = $null
        if (-not $NoProgress) { $progress = [Action[long,long]]{ param($d, $t) Show-Bar '解密' $d $t } }
        try {
            $result = Invoke-WithReadablePath $file { param($p) $output = if ($target -ieq $file) { $p } else { $target }; [UnlockPortable.EngineV2]::DecryptFile($p, $output, $progress) }
            if (-not $NoProgress) { Show-Bar '解密' $result.PlainBytes $result.PlainBytes; Write-Host '' }
            $success++
        } catch {
            if (-not $NoProgress) { Write-Host '' }
            $failed++
            $failures.Add("$file — $($_.Exception.GetBaseException().Message)")
        }
    }
    Show-UnlockCursor
    Show-Report $success $failed $decryptStopwatch.Elapsed.TotalSeconds $failures
    if ($failed) { exit 1 }
    exit 0
} catch {
    Show-UnlockCursor
    if ($_.Exception.GetBaseException() -is [OperationCanceledException]) {
        Write-Host '已取消：扫描已停止，没有修改任何文件。' -ForegroundColor DarkYellow
        exit 1
    }
    Write-Warning $_.Exception.GetBaseException().Message
    exit 1
}
