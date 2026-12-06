# DoShare

DOS-Programm, das Verzeichnisse per **NFSv3 über UDP** für moderne Rechner freigibt.

| Datei | Zweck |
|---|---|
| `bin/DSNET.COM` | Phase 1: Netzwerktest (DHCP, Ping) |
| `bin/DOSHARE.COM` | NFS-Server als TSR (resident ca. 21 KB, 9 KB im XMS) |
| `bin/DoShareClient.exe` | Windows-Gegenstück: Verbinden/Trennen, Zwei-Fenster-Ansicht, Kopieren per Drag & Drop |
| `bin/SHARES.TXT` | Freigaben, muss neben DOSHARE.COM liegen |
| `src/*.asm` | Quelltext (NASM), bauen mit `BUILD.BAT` / `build.sh` |

## SHARES.TXT
```
; Name     Pfad          Recht
TAUSCH     C:\TRANSFER   RW
DOS        C:\DOS        RO
```

## Weitere Einstellungen in SHARES.TXT
```
ALLOW      192.168.1.0/24   ; nur dieses Netz darf zugreifen (bis zu 4 Zeilen, ohne ALLOW: alle)
ALLOW      192.168.1.20     ; einzelner Rechner
TZ         +1               ; DOS-Uhr = UTC+1 (Sommerzeit: +2)
```

## Start auf dem DOS-Rechner
```
3C90XPD.COM /I=0x60
DOSHARE          (holt per DHCP die IP, zeigt sie an und bleibt resident)
DOSHARE /U       (entlädt DoShare wieder)
```
Mit `LH DOSHARE` kann es in den oberen Speicher geladen werden. Am schnellsten ist der Transfer am DOS-Prompt bzw. in Programmen, die auf Tastatureingaben warten; in laufenden Programmen wird nur bei jedem Timer-Tick (18x/s) gearbeitet.

## Windows 10 Pro (Client für NFS) – einmalig einrichten
DoShare spricht nur UDP. Den Windows-Client daher auf UDP umstellen (Eingabeaufforderung als Administrator):
```
nfsadmin client stop
nfsadmin client config protocol=UDP
nfsadmin client start
```

## Einbinden (normale Eingabeaufforderung, nicht als Administrator)
```
mount -o anon,nolock,rsize=8,wsize=8 \\<IP-des-DOS-Rechners>\TAUSCH Z:
```
Freigabeliste anzeigen: `showmount -e <IP>`. Trennen: `umount Z:`

Linux: `sudo mount -t nfs -o vers=3,proto=udp,mountproto=udp,nolock,rsize=8192,wsize=8192 <IP>:/TAUSCH /mnt/dos`

## Lange Dateinamen
Lange Namen (z. B. „Neuer Ordner“, „Urlaub 2024.jpg“) werden auf DOS-Kurznamen wie `NEUERO~1` bzw. `URLAUB~1.JPG` abgebildet.
Die Zuordnung steht pro Ordner in der Textdatei `DOSHARE.LFN` (Zeilen `KURZNAME|Langer Name`), auch Groß-/Kleinschreibung wird dort gemerkt.
Windows sieht nur die langen Namen, DOS nur die kurzen. Die Datei `DOSHARE.LFN` nicht löschen, sonst erscheinen wieder die Kurznamen.
Umlaute in langen Namen werden gespeichert, im Kurznamen durch `_` ersetzt.

## Einschränkungen (Stand 0.2)
- Ohne XMS-Treiber (HIMEM.SYS) sind Schreibblöcke auf 1 KB begrenzt.
- Empfangspuffer (8 x 1,5 KB) und Arbeitspuffer müssen im konventionellen/oberen Speicher liegen; mit `LH DOSHARE` belegt DoShare keinen konventionellen Speicher.
- Programme im Protected Mode (DOS4GW-Spiele, Windows 3.x) können den Hintergrundbetrieb stören.
- Ordner-Zeitstempel können nicht gesetzt werden (DOS-Grenze), nur Dateien.

## Windows-Client (DoShareClient.exe)
Kleines Programm für Windows 10/11 (benötigt nur das eingebaute .NET Framework 4.x und den „Client für NFS“):
- IP des DOS-Rechners eingeben, **Freigaben** abfragen, Freigabe und Laufwerksbuchstaben wählen, **Verbinden** (ruft `mount` mit 8-KB-Blöcken auf), **Trennen** (`umount`).
- Links der eigene PC, rechts der DOS-Rechner. Kopieren per Drag & Drop (auch aus dem Explorer hinein), mit `F5` oder den Pfeil-Schaltflächen. Eigene Kopierroutine mit Fortschritt, Geschwindigkeit und Restzeit, Dateizeiten bleiben erhalten.
- `F2` umbenennen, `F7` neuer Ordner, `Entf` löschen, Doppelklick öffnet Ordner/Datei.
- Einstellungen werden in `DoShareClient.ini` neben der EXE gespeichert.

Selbst bauen: `client\BUILD.BAT` (nutzt den in Windows enthaltenen `csc.exe`). Bei jedem Push baut GitHub Actions die EXE automatisch neu und legt sie in `bin/` ab.

## Lizenz
Copyright (C) 2026 struuunz

DoShare (DOS-Programme und Windows-Client) ist freie Software: Du kannst es unter den Bedingungen der
**GNU General Public License Version 3** (oder, nach deiner Wahl, einer späteren Version), wie von der
Free Software Foundation veröffentlicht, weitergeben und/oder verändern.
Die Veröffentlichung erfolgt in der Hoffnung, dass es nützlich ist, aber **ohne jede Gewährleistung**.
Den vollständigen Lizenztext findest du in der Datei [`LICENSE`](LICENSE).
