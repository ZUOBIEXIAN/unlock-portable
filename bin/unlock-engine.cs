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
