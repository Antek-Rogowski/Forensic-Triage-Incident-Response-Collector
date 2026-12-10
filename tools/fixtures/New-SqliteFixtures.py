"""
Generator deterministycznych baz SQLite do testow czytnika SqliteReader.cs.

Uruchomienie (z katalogu repozytorium):
    python tools/fixtures/New-SqliteFixtures.py

Bazy trafiaja do collector/tests/fixtures/sqlite/ i sa commitowane do repozytorium,
wiec testy nie wymagaja Pythona. Wartosci sa liczone wzorami - testy Pester znaja
te same wzory i porownuja wyniki.
"""
import os
import sqlite3

OUT_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "collector", "tests", "fixtures", "sqlite")

# 2026-01-01T00:00:00Z w formacie WebKit (mikrosekundy od 1601-01-01)
WEBKIT_BASE = (1767225600 + 11644473600) * 1_000_000
URL_COUNT = 3000
VISIT_COUNT = 6000
LONG_TITLE_ID = 42  # ten wiersz ma bardzo dlugi tytul (strony overflow)


def fresh(path):
    if os.path.exists(path):
        os.remove(path)
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode=DELETE")
    return con


def chrome_history(path):
    con = fresh(path)
    con.execute("PRAGMA page_size=4096")
    con.execute(
        "CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,title LONGVARCHAR,"
        "visit_count INTEGER DEFAULT 0 NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,"
        "last_visit_time INTEGER NOT NULL,hidden INTEGER DEFAULT 0 NOT NULL)"
    )
    con.execute(
        "CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,"
        "visit_time INTEGER NOT NULL,from_visit INTEGER,transition INTEGER DEFAULT 0 NOT NULL,"
        "segment_id INTEGER,visit_duration INTEGER DEFAULT 0 NOT NULL)"
    )
    con.execute("CREATE INDEX urls_url_index ON urls (url)")
    con.execute("CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)")
    con.execute("INSERT INTO meta VALUES ('version', '69')")

    for i in range(1, URL_COUNT + 1):
        title = f"Strona {i} - zażółć gęślą jaźń"
        if i == LONG_TITLE_ID:
            title = "OVERFLOW-" + ("abcdefghij" * 1500) + "-END"  # 15 000+ znakow
        con.execute(
            "INSERT INTO urls(id,url,title,visit_count,typed_count,last_visit_time,hidden) VALUES (?,?,?,?,?,?,0)",
            (i, f"https://example{i}.com/page?q={i}", title, i % 17, i % 3, WEBKIT_BASE + i * 1_000_000),
        )

    for v in range(1, VISIT_COUNT + 1):
        url_id = (v % URL_COUNT) + 1
        # transition: rdzen w mlodszym bajcie (0..10) + flagi w starszych bitach
        transition = (v % 11) | 0x30000000
        con.execute(
            "INSERT INTO visits(id,url,visit_time,from_visit,transition,segment_id,visit_duration) VALUES (?,?,?,?,?,?,?)",
            (v, url_id, WEBKIT_BASE + v * 60_000_000, 0, transition, None, v * 1000),
        )
    con.commit()
    con.close()


def value_types(path):
    con = fresh(path)
    con.execute("PRAGMA page_size=1024")
    con.execute(
        'CREATE TABLE "typed values" ("id" INTEGER PRIMARY KEY, [int value] INTEGER, real_value REAL, '
        "text_value TEXT, blob_value BLOB, CONSTRAINT chk CHECK (id > 0))"
    )
    ints = [0, 1, 127, -128, 32767, -32768, 8388607, -8388608, 2147483647, -2147483648,
            140737488355327, -140737488355328, 9223372036854775807, -9223372036854775808]
    for idx, value in enumerate(ints, start=1):
        con.execute(
            'INSERT INTO "typed values" VALUES (?,?,?,?,?)',
            (idx, value, idx + 0.5, f"tekst-{idx}-łódź", bytes([idx, 0, 255])),
        )
    con.execute('INSERT INTO "typed values" VALUES (100, NULL, NULL, NULL, NULL)')

    # Kolumna dodana pozniej: starsze rekordy maja mniej pol niz schemat
    con.execute("CREATE TABLE evolving(id INTEGER PRIMARY KEY, a TEXT)")
    con.execute("INSERT INTO evolving VALUES (1, 'old')")
    con.execute("ALTER TABLE evolving ADD COLUMN b TEXT")
    con.execute("INSERT INTO evolving VALUES (2, 'new', 'bbb')")

    con.execute("CREATE TABLE no_rowid(k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID")
    con.execute("INSERT INTO no_rowid VALUES ('a', 'b')")
    con.commit()
    con.close()


def utf16(path):
    con = fresh(path)
    con.execute("PRAGMA encoding='UTF-16le'")
    con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT)")
    con.execute("INSERT INTO t VALUES (1, 'Zażółć UTF-16')")
    con.commit()
    con.close()


def firefox_places(path):
    con = fresh(path)
    con.execute(
        "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, "
        "rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL, "
        "typed INTEGER DEFAULT 0 NOT NULL, frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER)"
    )
    con.execute(
        "CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, "
        "visit_date INTEGER, visit_type INTEGER, session INTEGER)"
    )
    base = 1767225600 * 1_000_000  # 2026-01-01T00:00:00Z, PRTime (mikrosekundy od 1970)
    for i in range(1, 11):
        con.execute(
            "INSERT INTO moz_places(id,url,title,visit_count,typed,last_visit_date) VALUES (?,?,?,?,?,?)",
            (i, f"https://mozilla{i}.org/", f"Firefox {i}", i, i % 2, base + i * 1_000_000),
        )
        con.execute(
            "INSERT INTO moz_historyvisits(id,from_visit,place_id,visit_date,visit_type,session) VALUES (?,?,?,?,?,0)",
            (i, 0, i, base + i * 1_000_000, 2 if i % 2 else 1),
        )
    con.commit()
    con.close()


if __name__ == "__main__":
    os.makedirs(OUT_DIR, exist_ok=True)
    chrome_history(os.path.join(OUT_DIR, "chrome_history.sqlite"))
    value_types(os.path.join(OUT_DIR, "value_types.sqlite"))
    utf16(os.path.join(OUT_DIR, "utf16.sqlite"))
    firefox_places(os.path.join(OUT_DIR, "firefox_places.sqlite"))
    for name in sorted(os.listdir(OUT_DIR)):
        print(f"{name}: {os.path.getsize(os.path.join(OUT_DIR, name))} B")
