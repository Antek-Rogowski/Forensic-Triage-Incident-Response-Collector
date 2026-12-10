// PrefetchNative.cs
// 1) PrefetchDecompressor - dekompresja plikow Prefetch z Windows 10/11 (naglowek "MAM", algorytm
//    XPRESS Huffman) przez funkcje systemowe z ntdll.dll (RtlDecompressBufferEx). Dziala tylko na Windows.
// 2) PrefetchParser - parser rozpakowanego formatu "SCCA" (wersje 17, 23, 26, 30, 31).
//    Parser dziala na samej tablicy bajtow, wiec mozna go testowac takze na Linuksie.
//
// Opis formatu: projekt libscca (Joachim Metz), "Windows Prefetch File (PF) format".
// Skladnia C# 5 - musi sie kompilowac takze w Windows PowerShell 5.1.

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace ForensicTriage.Native
{
    public static class PrefetchDecompressor
    {
        private const ushort CompressionFormatXpressHuff = 4;
        private const int MaxUncompressedSize = 64 * 1024 * 1024; // ochrona przed uszkodzonym naglowkiem

        [DllImport("ntdll.dll")]
        private static extern uint RtlGetCompressionWorkSpaceSize(ushort compressionFormatAndEngine,
            out uint compressBufferWorkSpaceSize, out uint compressFragmentWorkSpaceSize);

        [DllImport("ntdll.dll")]
        private static extern uint RtlDecompressBufferEx(ushort compressionFormat,
            byte[] uncompressedBuffer, int uncompressedBufferSize,
            byte[] compressedBuffer, int compressedBufferSize,
            out int finalUncompressedSize, IntPtr workSpace);

        [DllImport("ntdll.dll")]
        private static extern uint RtlCompressBuffer(ushort compressionFormatAndEngine,
            byte[] uncompressedBuffer, int uncompressedBufferSize,
            byte[] compressedBuffer, int compressedBufferSize,
            uint uncompressedChunkSize, out int finalCompressedSize, IntPtr workSpace);

        /// <summary>Czy dane zaczynaja sie od sygnatury "MAM" (skompresowany Prefetch Win10+).</summary>
        public static bool IsCompressed(byte[] data)
        {
            return data != null && data.Length >= 8 && data[0] == 0x4D && data[1] == 0x41 && data[2] == 0x4D;
        }

        /// <summary>
        /// Zwraca rozpakowane dane. Jesli plik nie jest skompresowany, zwraca go bez zmian.
        /// </summary>
        public static byte[] Decompress(byte[] data)
        {
            if (!IsCompressed(data))
            {
                return data;
            }

            int uncompressedSize = BitConverter.ToInt32(data, 4);
            if (uncompressedSize <= 0 || uncompressedSize > MaxUncompressedSize)
            {
                throw new InvalidDataException("Nieprawidlowy rozmiar w naglowku MAM: " + uncompressedSize);
            }

            // Mlodsze 4 bity = algorytm, najstarszy bit = obecnosc sumy CRC32 (wtedy dane od offsetu 12)
            ushort format = (ushort)(data[3] & 0x0F);
            int headerSize = (data[3] & 0x80) != 0 ? 12 : 8;
            if (format != CompressionFormatXpressHuff)
            {
                throw new InvalidDataException("Nieobslugiwany algorytm kompresji MAM: " + format);
            }

            uint workSpaceSize;
            uint fragmentWorkSpaceSize;
            uint status = RtlGetCompressionWorkSpaceSize(format, out workSpaceSize, out fragmentWorkSpaceSize);
            if (status != 0)
            {
                throw new InvalidOperationException("RtlGetCompressionWorkSpaceSize: NTSTATUS 0x" + status.ToString("X8"));
            }

            byte[] compressed = new byte[data.Length - headerSize];
            Buffer.BlockCopy(data, headerSize, compressed, 0, compressed.Length);
            byte[] output = new byte[uncompressedSize];

            // Dokumentacja wymaga bufora o rozmiarze "fragment workspace"; bierzemy wiekszy z dwoch dla bezpieczenstwa
            IntPtr workSpace = Marshal.AllocHGlobal((int)Math.Max(Math.Max(workSpaceSize, fragmentWorkSpaceSize), 1));
            try
            {
                int finalSize;
                status = RtlDecompressBufferEx(format, output, output.Length, compressed, compressed.Length, out finalSize, workSpace);
                if (status != 0)
                {
                    throw new InvalidDataException("RtlDecompressBufferEx: NTSTATUS 0x" + status.ToString("X8"));
                }
                if (finalSize != uncompressedSize)
                {
                    throw new InvalidDataException("Rozmiar po dekompresji (" + finalSize + ") rozny od naglowka (" + uncompressedSize + ")");
                }
            }
            finally
            {
                Marshal.FreeHGlobal(workSpace);
            }

            return output;
        }

        /// <summary>
        /// Kompresuje dane do formatu MAM (uzywane tylko w testach jednostkowych, zeby sprawdzic dekompresje).
        /// </summary>
        public static byte[] CompressToMam(byte[] raw)
        {
            uint workSpaceSize;
            uint fragmentWorkSpaceSize;
            uint status = RtlGetCompressionWorkSpaceSize(CompressionFormatXpressHuff, out workSpaceSize, out fragmentWorkSpaceSize);
            if (status != 0)
            {
                throw new InvalidOperationException("RtlGetCompressionWorkSpaceSize: NTSTATUS 0x" + status.ToString("X8"));
            }

            byte[] buffer = new byte[raw.Length + 4096];
            IntPtr workSpace = Marshal.AllocHGlobal((int)workSpaceSize);
            int finalSize;
            try
            {
                status = RtlCompressBuffer(CompressionFormatXpressHuff, raw, raw.Length, buffer, buffer.Length, 4096, out finalSize, workSpace);
                if (status != 0)
                {
                    throw new InvalidOperationException("RtlCompressBuffer: NTSTATUS 0x" + status.ToString("X8"));
                }
            }
            finally
            {
                Marshal.FreeHGlobal(workSpace);
            }

            byte[] result = new byte[8 + finalSize];
            result[0] = 0x4D; result[1] = 0x41; result[2] = 0x4D; result[3] = 0x04;
            Buffer.BlockCopy(BitConverter.GetBytes(raw.Length), 0, result, 4, 4);
            Buffer.BlockCopy(buffer, 0, result, 8, finalSize);
            return result;
        }
    }

    public class PrefetchVolume
    {
        public string DevicePath;
        public string SerialNumber;
        public DateTime? CreationTimeUtc;
    }

    public class PrefetchInfo
    {
        public int Version;
        public string FormatVariant;
        public string ExecutableName;
        public string PrefetchHash;
        public int RunCount;
        public DateTime[] LastRunTimesUtc;
        public PrefetchVolume[] Volumes;
        public string[] FileNames;
    }

    public static class PrefetchParser
    {
        private const int FileInfoOffset = 84; // naglowek pliku ma 84 bajty

        /// <summary>Parsuje rozpakowany plik Prefetch (sygnatura "SCCA").</summary>
        public static PrefetchInfo Parse(byte[] data)
        {
            if (data == null || data.Length < FileInfoOffset + 68)
            {
                throw new InvalidDataException("Plik zbyt krotki na naglowek Prefetch");
            }
            if (data[4] != 0x53 || data[5] != 0x43 || data[6] != 0x43 || data[7] != 0x41)
            {
                throw new InvalidDataException("Brak sygnatury SCCA");
            }

            PrefetchInfo info = new PrefetchInfo();
            info.Version = ReadInt32(data, 0);
            info.ExecutableName = ReadUtf16String(data, 16, 60);
            info.PrefetchHash = ((uint)ReadInt32(data, 76)).ToString("X8");

            int metricsOffset = ReadInt32(data, FileInfoOffset + 0);
            int stringsOffset = ReadInt32(data, FileInfoOffset + 16);
            int stringsSize = ReadInt32(data, FileInfoOffset + 20);
            int volumesOffset = ReadInt32(data, FileInfoOffset + 24);
            int volumesCount = ReadInt32(data, FileInfoOffset + 28);

            int lastRunOffset;
            int lastRunCount;
            int runCountOffset;
            int volumeEntrySize;

            switch (info.Version)
            {
                case 17: // Windows XP / 2003
                    lastRunOffset = 0x78; lastRunCount = 1; runCountOffset = 0x90; volumeEntrySize = 40;
                    info.FormatVariant = "v17";
                    break;
                case 23: // Windows Vista / 7
                    lastRunOffset = 0x80; lastRunCount = 1; runCountOffset = 0x98; volumeEntrySize = 104;
                    info.FormatVariant = "v23";
                    break;
                case 26: // Windows 8.x
                    lastRunOffset = 0x80; lastRunCount = 8; runCountOffset = 0xD0; volumeEntrySize = 104;
                    info.FormatVariant = "v26";
                    break;
                case 30: // Windows 10
                case 31: // Windows 11
                    lastRunOffset = 0x80; lastRunCount = 8; volumeEntrySize = 96;
                    // Dwa warianty sekcji informacji o pliku: 224 bajty (licznik na 0xD0)
                    // albo krotszy (licznik na 0xC8). Rozpoznajemy po tym, gdzie zaczyna sie
                    // tablica metryk, ktora lezy zaraz za ta sekcja.
                    if (metricsOffset >= FileInfoOffset + 224)
                    {
                        runCountOffset = 0xD0; info.FormatVariant = "v" + info.Version + "-variant1";
                    }
                    else
                    {
                        runCountOffset = 0xC8; info.FormatVariant = "v" + info.Version + "-variant2";
                    }
                    break;
                default:
                    throw new InvalidDataException("Nieobslugiwana wersja Prefetch: " + info.Version);
            }

            List<DateTime> runTimes = new List<DateTime>();
            for (int i = 0; i < lastRunCount; i++)
            {
                long ft = ReadInt64(data, lastRunOffset + i * 8);
                DateTime? dt = FileTimeToUtc(ft);
                if (dt.HasValue)
                {
                    runTimes.Add(dt.Value);
                }
            }
            info.LastRunTimesUtc = runTimes.ToArray();
            info.RunCount = ReadInt32(data, runCountOffset);

            if (info.Version >= 30)
            {
                // Kontrola krzyzowa wariantu: gdy zapisano mniej niz 8 czasow uruchomien, licznik
                // powinien byc rowny ich liczbie; przy 8 czasach - co najmniej 8. Jesli pasuje
                // tylko drugi kandydat, to on jest wlasciwy (regula z offsetem metryk to tylko rezerwa).
                int other = runCountOffset == 0xD0 ? 0xC8 : 0xD0;
                int otherValue = ReadInt32(data, other);
                bool currentOk = IsPlausibleRunCount(info.RunCount, runTimes.Count);
                bool otherOk = IsPlausibleRunCount(otherValue, runTimes.Count);
                if (!currentOk && otherOk)
                {
                    info.RunCount = otherValue;
                    info.FormatVariant = "v" + info.Version + (other == 0xD0 ? "-variant1" : "-variant2") + " (cross-checked)";
                }
            }

            info.FileNames = ReadFileNames(data, stringsOffset, stringsSize);
            info.Volumes = ReadVolumes(data, volumesOffset, volumesCount, volumeEntrySize);
            return info;
        }

        private static string[] ReadFileNames(byte[] data, int offset, int size)
        {
            List<string> names = new List<string>();
            if (offset <= 0 || size <= 0 || (long)offset + size > data.Length)
            {
                return names.ToArray();
            }

            // Sekcja to ciag napisow UTF-16 zakonczonych zerem
            string all = Encoding.Unicode.GetString(data, offset, size - (size % 2));
            foreach (string part in all.Split('\0'))
            {
                if (part.Length > 0)
                {
                    names.Add(part);
                }
            }
            return names.ToArray();
        }

        private static PrefetchVolume[] ReadVolumes(byte[] data, int offset, int count, int entrySize)
        {
            List<PrefetchVolume> volumes = new List<PrefetchVolume>();
            if (offset <= 0 || count <= 0 || count > 256)
            {
                return volumes.ToArray();
            }

            for (int i = 0; i < count; i++)
            {
                int entry = offset + i * entrySize;
                if (entry + 20 > data.Length)
                {
                    break;
                }

                PrefetchVolume v = new PrefetchVolume();
                int pathOffset = ReadInt32(data, entry);
                int pathChars = ReadInt32(data, entry + 4);
                v.CreationTimeUtc = FileTimeToUtc(ReadInt64(data, entry + 8));
                v.SerialNumber = ((uint)ReadInt32(data, entry + 16)).ToString("X8");

                // Przesuniecie sciezki urzadzenia jest liczone od poczatku sekcji woluminow
                long pathStart = (long)offset + pathOffset;
                if (pathChars > 0 && pathChars < 1024 && pathStart + pathChars * 2 <= data.Length)
                {
                    v.DevicePath = Encoding.Unicode.GetString(data, (int)pathStart, pathChars * 2);
                }
                volumes.Add(v);
            }
            return volumes.ToArray();
        }

        private static bool IsPlausibleRunCount(int runCount, int runTimesCount)
        {
            if (runCount <= 0 || runCount > 10000000)
            {
                return false;
            }
            return runTimesCount < 8 ? runCount == runTimesCount : runCount >= 8;
        }

        private static DateTime? FileTimeToUtc(long fileTime)
        {
            if (fileTime <= 0)
            {
                return null;
            }
            try
            {
                return DateTime.FromFileTimeUtc(fileTime);
            }
            catch (ArgumentOutOfRangeException)
            {
                return null;
            }
        }

        private static string ReadUtf16String(byte[] data, int offset, int maxBytes)
        {
            string s = Encoding.Unicode.GetString(data, offset, maxBytes);
            int zero = s.IndexOf('\0');
            return zero >= 0 ? s.Substring(0, zero) : s;
        }

        private static int ReadInt32(byte[] data, int offset)
        {
            if (offset < 0 || offset + 4 > data.Length)
            {
                throw new InvalidDataException("Odczyt poza koncem pliku (offset " + offset + ")");
            }
            return BitConverter.ToInt32(data, offset);
        }

        private static long ReadInt64(byte[] data, int offset)
        {
            if (offset < 0 || offset + 8 > data.Length)
            {
                throw new InvalidDataException("Odczyt poza koncem pliku (offset " + offset + ")");
            }
            return BitConverter.ToInt64(data, offset);
        }
    }
}
