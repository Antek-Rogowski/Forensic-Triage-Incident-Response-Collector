// RegistryNative.cs
// Odczyt czasu ostatniej modyfikacji klucza rejestru (LastWriteTime).
// .NET nie udostepnia tej informacji, wiec wywolujemy RegQueryInfoKey z advapi32.dll.
// Skladnia C# 5 - musi sie kompilowac takze w Windows PowerShell 5.1.

using System;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace ForensicTriage.Native
{
    public static class RegistryNative
    {
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegQueryInfoKey(
            SafeRegistryHandle hKey,
            IntPtr lpClass,
            IntPtr lpcchClass,
            IntPtr lpReserved,
            IntPtr lpcSubKeys,
            IntPtr lpcbMaxSubKeyLen,
            IntPtr lpcbMaxClassLen,
            IntPtr lpcValues,
            IntPtr lpcbMaxValueNameLen,
            IntPtr lpcbMaxValueLen,
            IntPtr lpcbSecurityDescriptor,
            out long lpftLastWriteTime);

        /// <summary>
        /// Zwraca LastWriteTime klucza w UTC albo null, jesli nie da sie go odczytac.
        /// </summary>
        public static DateTime? GetLastWriteTimeUtc(RegistryKey key)
        {
            if (key == null)
            {
                return null;
            }

            long fileTime;
            int status = RegQueryInfoKey(key.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, out fileTime);

            if (status != 0 || fileTime <= 0)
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
    }
}
