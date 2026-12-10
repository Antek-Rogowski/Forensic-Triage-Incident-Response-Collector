// SqliteReader.cs
// Minimalny czytnik plikow bazy SQLite 3 tylko do odczytu, bez zewnetrznych bibliotek
// (bez System.Data.SQLite i bez natywnego sqlite3.dll).
//
// Obslugiwane: naglowek bazy, tabela sqlite_master, B-drzewa tabel (strony 0x05 i 0x0D),
// strony przepelnienia (overflow), wszystkie typy wartosci rekordu, kodowania UTF-8/UTF-16.
// Nieobslugiwane (swiadomie): tabele WITHOUT ROWID, scalanie pliku -wal, odzyskiwanie usunietych rekordow.
//
// Opis formatu: https://www.sqlite.org/fileformat2.html
// Skladnia C# 5 - musi sie kompilowac takze w Windows PowerShell 5.1.

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace ForensicTriage.Native
{
    public class SqliteSchemaEntry
    {
        public string Type;
        public string Name;
        public string TableName;
        public long RootPage;
        public string Sql;
    }

    public class SqliteTable
    {
        public string Name;
        public string[] Columns;
        public List<object[]> Rows = new List<object[]>();
        public bool Truncated;
    }

    public sealed class SqliteReader : IDisposable
    {
        private const int MaxDepth = 64;                      // glebokosc B-drzewa (ochrona przed petla)
        private const long MaxPayloadSize = 64L * 1024 * 1024; // pojedynczy rekord

        private readonly FileStream _stream;
        private readonly int _pageSize;
        private readonly int _usableSize;
        private readonly Encoding _textEncoding;
        private readonly long _pageCount;

        public int PageSize { get { return _pageSize; } }
        public long PageCount { get { return _pageCount; } }

        public SqliteReader(string path)
        {
            _stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            try
            {
                byte[] header = new byte[100];
                ReadExact(0, header);

                string magic = Encoding.ASCII.GetString(header, 0, 16);
                if (magic != "SQLite format 3\0")
                {
                    throw new InvalidDataException("To nie jest baza SQLite 3 (zla sygnatura)");
                }

                int pageSize = (header[16] << 8) | header[17];
                if (pageSize == 1)
                {
                    pageSize = 65536;
                }
                if (pageSize < 512 || pageSize > 65536 || (pageSize & (pageSize - 1)) != 0)
                {
                    throw new InvalidDataException("Nieprawidlowy rozmiar strony: " + pageSize);
                }

                _pageSize = pageSize;
                _usableSize = pageSize - header[20];
                _pageCount = _stream.Length / pageSize;

                int encoding = ReadBigEndian32(header, 56);
                if (encoding == 2) { _textEncoding = Encoding.Unicode; }
                else if (encoding == 3) { _textEncoding = Encoding.BigEndianUnicode; }
                else { _textEncoding = new UTF8Encoding(false); }
            }
            catch
            {
                _stream.Dispose();
                throw;
            }
        }

        public void Dispose()
        {
            _stream.Dispose();
        }

        // ------------------------------------------------------------------ API publiczne

        /// <summary>Zwraca wpisy z sqlite_master (tabele, indeksy, widoki, wyzwalacze).</summary>
        public List<SqliteSchemaEntry> GetSchema()
        {
            List<SqliteSchemaEntry> result = new List<SqliteSchemaEntry>();
            WalkTable(1, 0, delegate(long rowId, byte[] payload)
            {
                List<object> values = DecodeRecord(payload);
                SqliteSchemaEntry e = new SqliteSchemaEntry();
                e.Type = values.Count > 0 ? values[0] as string : null;
                e.Name = values.Count > 1 ? values[1] as string : null;
                e.TableName = values.Count > 2 ? values[2] as string : null;
                e.RootPage = values.Count > 3 && values[3] is long ? (long)values[3] : 0;
                e.Sql = values.Count > 4 ? values[4] as string : null;
                result.Add(e);
                return true;
            });
            return result;
        }

        /// <summary>Zwraca nazwy zwyklych tabel w bazie.</summary>
        public string[] GetTableNames()
        {
            List<string> names = new List<string>();
            foreach (SqliteSchemaEntry e in GetSchema())
            {
                if (e.Type == "table" && e.RootPage > 0)
                {
                    names.Add(e.Name);
                }
            }
            return names.ToArray();
        }

        /// <summary>
        /// Czyta wiersze tabeli. maxRows = 0 oznacza brak limitu.
        /// </summary>
        public SqliteTable ReadTable(string tableName, int maxRows)
        {
            SqliteSchemaEntry entry = null;
            foreach (SqliteSchemaEntry e in GetSchema())
            {
                if (e.Type == "table" && string.Equals(e.Name, tableName, StringComparison.OrdinalIgnoreCase))
                {
                    entry = e;
                    break;
                }
            }
            if (entry == null)
            {
                throw new ArgumentException("Brak tabeli: " + tableName);
            }
            if (entry.RootPage <= 0)
            {
                throw new NotSupportedException("Tabela wirtualna nie jest obslugiwana: " + tableName);
            }
            if (entry.Sql != null && entry.Sql.ToUpperInvariant().Replace(" ", "").Contains("WITHOUTROWID"))
            {
                throw new NotSupportedException("Tabele WITHOUT ROWID nie sa obslugiwane: " + tableName);
            }

            int rowIdAliasIndex;
            SqliteTable table = new SqliteTable();
            table.Name = entry.Name;
            table.Columns = ParseColumnNames(entry.Sql, out rowIdAliasIndex);

            WalkTable(entry.RootPage, 0, delegate(long rowId, byte[] payload)
            {
                if (maxRows > 0 && table.Rows.Count >= maxRows)
                {
                    table.Truncated = true;
                    return false;
                }

                List<object> values = DecodeRecord(payload);
                object[] row = new object[table.Columns.Length];
                for (int i = 0; i < row.Length && i < values.Count; i++)
                {
                    row[i] = values[i];
                }
                // Kolumna INTEGER PRIMARY KEY jest aliasem rowid - w rekordzie ma wartosc NULL
                if (rowIdAliasIndex >= 0 && rowIdAliasIndex < row.Length)
                {
                    row[rowIdAliasIndex] = rowId;
                }
                table.Rows.Add(row);
                return true;
            });

            return table;
        }

        // ------------------------------------------------------------------ B-drzewo

        // Zwrot false z callbacku przerywa przegladanie
        private delegate bool RecordCallback(long rowId, byte[] payload);

        private bool WalkTable(long pageNumber, int depth, RecordCallback onRecord)
        {
            if (depth > MaxDepth)
            {
                throw new InvalidDataException("Zbyt gleboka struktura B-drzewa (uszkodzona baza?)");
            }

            byte[] page = ReadPage(pageNumber);
            int headerOffset = pageNumber == 1 ? 100 : 0;
            byte pageType = page[headerOffset];
            int cellCount = ReadBigEndian16(page, headerOffset + 3);

            if (pageType == 0x0D)
            {
                // Lisc tabeli: komorki zawieraja rekordy
                for (int i = 0; i < cellCount; i++)
                {
                    int cellOffset = ReadBigEndian16(page, headerOffset + 8 + i * 2);
                    long rowId;
                    byte[] payload = ReadLeafCell(page, cellOffset, out rowId);
                    if (payload == null)
                    {
                        continue;
                    }
                    if (!onRecord(rowId, payload))
                    {
                        return false;
                    }
                }
                return true;
            }

            if (pageType == 0x05)
            {
                // Wezel wewnetrzny: lewe dzieci w kolejnosci, na koncu wskaznik "right-most"
                for (int i = 0; i < cellCount; i++)
                {
                    int cellOffset = ReadBigEndian16(page, headerOffset + 12 + i * 2);
                    long childPage = (uint)ReadBigEndian32(page, cellOffset);
                    if (!WalkTable(childPage, depth + 1, onRecord))
                    {
                        return false;
                    }
                }
                long rightMost = (uint)ReadBigEndian32(page, headerOffset + 8);
                return WalkTable(rightMost, depth + 1, onRecord);
            }

            throw new InvalidDataException("Nieoczekiwany typ strony B-drzewa tabeli: 0x" + pageType.ToString("X2") + " (strona " + pageNumber + ")");
        }

        private byte[] ReadLeafCell(byte[] page, int offset, out long rowId)
        {
            int pos = offset;
            long payloadSize = ReadVarint(page, ref pos);
            rowId = ReadVarint(page, ref pos);

            if (payloadSize < 0 || payloadSize > MaxPayloadSize)
            {
                return null;
            }

            // Ile bajtow rekordu lezy bezposrednio na stronie (wzor z dokumentacji SQLite)
            int usable = _usableSize;
            long maxLocal = usable - 35;
            long localSize;
            if (payloadSize <= maxLocal)
            {
                localSize = payloadSize;
            }
            else
            {
                long minLocal = ((usable - 12) * 32 / 255) - 23;
                long k = minLocal + ((payloadSize - minLocal) % (usable - 4));
                localSize = k <= maxLocal ? k : minLocal;
            }

            if (pos + localSize > page.Length)
            {
                throw new InvalidDataException("Komorka wychodzi poza strone");
            }

            byte[] payload = new byte[payloadSize];
            Buffer.BlockCopy(page, pos, payload, 0, (int)localSize);

            if (localSize < payloadSize)
            {
                // Reszta rekordu jest na liscie stron przepelnienia
                long overflowPage = (uint)ReadBigEndian32(page, pos + (int)localSize);
                long written = localSize;
                int guard = 0;
                while (written < payloadSize && overflowPage != 0)
                {
                    if (++guard > _pageCount)
                    {
                        throw new InvalidDataException("Petla w lancuchu stron przepelnienia");
                    }
                    byte[] ov = ReadPage(overflowPage);
                    long chunk = Math.Min(usable - 4, payloadSize - written);
                    Buffer.BlockCopy(ov, 4, payload, (int)written, (int)chunk);
                    written += chunk;
                    overflowPage = (uint)ReadBigEndian32(ov, 0);
                }
            }

            return payload;
        }

        // ------------------------------------------------------------------ Rekordy

        private List<object> DecodeRecord(byte[] payload)
        {
            List<object> values = new List<object>();
            int pos = 0;
            long headerSize = ReadVarint(payload, ref pos);
            if (headerSize > payload.Length)
            {
                throw new InvalidDataException("Naglowek rekordu dluzszy niz rekord");
            }

            List<long> serialTypes = new List<long>();
            while (pos < headerSize)
            {
                serialTypes.Add(ReadVarint(payload, ref pos));
            }

            int dataPos = (int)headerSize;
            foreach (long st in serialTypes)
            {
                values.Add(ReadValue(payload, st, ref dataPos));
            }
            return values;
        }

        private object ReadValue(byte[] data, long serialType, ref int pos)
        {
            switch (serialType)
            {
                case 0: return null;
                case 1: return ReadSignedBigEndian(data, ref pos, 1);
                case 2: return ReadSignedBigEndian(data, ref pos, 2);
                case 3: return ReadSignedBigEndian(data, ref pos, 3);
                case 4: return ReadSignedBigEndian(data, ref pos, 4);
                case 5: return ReadSignedBigEndian(data, ref pos, 6);
                case 6: return ReadSignedBigEndian(data, ref pos, 8);
                case 7:
                {
                    EnsureAvailable(data, pos, 8);
                    byte[] b = new byte[8];
                    Buffer.BlockCopy(data, pos, b, 0, 8);
                    if (BitConverter.IsLittleEndian) { Array.Reverse(b); }
                    pos += 8;
                    return BitConverter.ToDouble(b, 0);
                }
                case 8: return 0L;
                case 9: return 1L;
                case 10:
                case 11:
                    throw new InvalidDataException("Zarezerwowany typ wartosci: " + serialType);
            }

            if (serialType >= 12 && serialType % 2 == 0)
            {
                int len = (int)((serialType - 12) / 2);
                EnsureAvailable(data, pos, len);
                byte[] blob = new byte[len];
                Buffer.BlockCopy(data, pos, blob, 0, len);
                pos += len;
                return blob;
            }
            else
            {
                int len = (int)((serialType - 13) / 2);
                EnsureAvailable(data, pos, len);
                string text = _textEncoding.GetString(data, pos, len);
                pos += len;
                return text;
            }
        }

        private static long ReadSignedBigEndian(byte[] data, ref int pos, int length)
        {
            EnsureAvailable(data, pos, length);
            long value = (sbyte)data[pos]; // pierwszy bajt ze znakiem -> poprawne rozszerzenie znaku
            for (int i = 1; i < length; i++)
            {
                value = (value << 8) | data[pos + i];
            }
            pos += length;
            return value;
        }

        // ------------------------------------------------------------------ Schemat

        /// <summary>
        /// Wyciaga nazwy kolumn z polecenia CREATE TABLE. Proste parsowanie: dzielimy definicje
        /// po przecinkach na najwyzszym poziomie nawiasow i bierzemy pierwsze slowo kazdej definicji.
        /// </summary>
        public static string[] ParseColumnNames(string createSql, out int rowIdAliasIndex)
        {
            rowIdAliasIndex = -1;
            List<string> columns = new List<string>();
            if (string.IsNullOrEmpty(createSql))
            {
                return columns.ToArray();
            }

            int open = createSql.IndexOf('(');
            int close = createSql.LastIndexOf(')');
            if (open < 0 || close <= open)
            {
                return columns.ToArray();
            }

            string inner = createSql.Substring(open + 1, close - open - 1);
            List<string> definitions = new List<string>();
            StringBuilder current = new StringBuilder();
            int depth = 0;
            char quote = '\0';
            foreach (char c in inner)
            {
                if (quote != '\0')
                {
                    current.Append(c);
                    if (c == quote) { quote = '\0'; }
                    continue;
                }
                if (c == '"' || c == '\'' || c == '`') { quote = c; current.Append(c); continue; }
                if (c == '[') { quote = ']'; current.Append(c); continue; }
                if (c == '(') { depth++; }
                if (c == ')') { depth--; }
                if (c == ',' && depth == 0)
                {
                    definitions.Add(current.ToString());
                    current.Length = 0;
                    continue;
                }
                current.Append(c);
            }
            if (current.Length > 0) { definitions.Add(current.ToString()); }

            string[] constraintKeywords = new string[] { "CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN" };
            foreach (string rawDef in definitions)
            {
                string def = rawDef.Trim();
                if (def.Length == 0) { continue; }

                int consumed;
                string firstWord = ReadIdentifier(def, out consumed);
                bool isConstraint = false;
                foreach (string kw in constraintKeywords)
                {
                    if (string.Equals(firstWord, kw, StringComparison.OrdinalIgnoreCase) && !def.StartsWith("\"") && !def.StartsWith("["))
                    {
                        isConstraint = true;
                        break;
                    }
                }
                if (isConstraint) { continue; }

                // Typ kolumny to pierwsze slowo po nazwie
                string rest = " " + def.Substring(consumed).Trim().ToUpperInvariant() + " ";
                if (rest.StartsWith(" INTEGER ") && rest.Contains(" PRIMARY KEY") && rowIdAliasIndex < 0)
                {
                    rowIdAliasIndex = columns.Count;
                }
                columns.Add(firstWord);
            }
            return columns.ToArray();
        }

        private static string ReadIdentifier(string def, out int consumed)
        {
            char first = def[0];
            if (first == '"' || first == '`' || first == '[')
            {
                char end = first == '[' ? ']' : first;
                int endIdx = def.IndexOf(end, 1);
                if (endIdx > 0)
                {
                    consumed = endIdx + 1;
                    return def.Substring(1, endIdx - 1);
                }
            }
            int i = 0;
            while (i < def.Length && !char.IsWhiteSpace(def[i])) { i++; }
            consumed = i;
            return def.Substring(0, i);
        }

        // ------------------------------------------------------------------ Niskopoziomowe I/O

        private byte[] ReadPage(long pageNumber)
        {
            if (pageNumber < 1 || pageNumber > _pageCount)
            {
                throw new InvalidDataException("Numer strony poza zakresem: " + pageNumber);
            }
            byte[] page = new byte[_pageSize];
            ReadExact((pageNumber - 1) * _pageSize, page);
            return page;
        }

        private void ReadExact(long position, byte[] buffer)
        {
            _stream.Seek(position, SeekOrigin.Begin);
            int total = 0;
            while (total < buffer.Length)
            {
                int read = _stream.Read(buffer, total, buffer.Length - total);
                if (read <= 0)
                {
                    throw new EndOfStreamException("Nieoczekiwany koniec pliku bazy");
                }
                total += read;
            }
        }

        /// <summary>Varint SQLite: 1-9 bajtow, big-endian, 7 bitow na bajt (9. bajt - pelne 8 bitow).</summary>
        public static long ReadVarint(byte[] data, ref int pos)
        {
            long value = 0;
            for (int i = 0; i < 9; i++)
            {
                if (pos >= data.Length)
                {
                    throw new InvalidDataException("Varint wychodzi poza dane");
                }
                byte b = data[pos++];
                // Dodawanie zamiast '|' - mlodsze bity po przesunieciu sa zerami, a stary kompilator
                // z PS 5.1 traktuje '|' na liczbie ze znakiem jako blad (CS0675)
                if (i == 8)
                {
                    return (value << 8) + b;
                }
                value = (value << 7) + (b & 0x7F);
                if ((b & 0x80) == 0)
                {
                    return value;
                }
            }
            return value;
        }

        private static int ReadBigEndian16(byte[] data, int offset)
        {
            EnsureAvailable(data, offset, 2);
            return (data[offset] << 8) | data[offset + 1];
        }

        private static int ReadBigEndian32(byte[] data, int offset)
        {
            EnsureAvailable(data, offset, 4);
            return (data[offset] << 24) | (data[offset + 1] << 16) | (data[offset + 2] << 8) | data[offset + 3];
        }

        private static void EnsureAvailable(byte[] data, int offset, int length)
        {
            if (offset < 0 || length < 0 || offset + length > data.Length)
            {
                throw new InvalidDataException("Odczyt poza granica bufora (offset " + offset + ", dlugosc " + length + ")");
            }
        }
    }
}
