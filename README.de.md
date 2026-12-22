[English](README.md) · [Русский](README.ru.md) · **Deutsch**

# syncapp

Zwei-Wege-Dateisynchronisation zwischen Windows und macOS über das lokale Netz.
Keine Cloud, kein Server, kein Konto — zwei Rechner werden einander einmal
vorgestellt und reden danach direkt miteinander.

Gebaut für Datenmengen, an denen andere Werkzeuge aufgeben. Es läuft täglich auf
einem Ordner von rund **zwei Millionen Dateien und 115 GB**, zwischen einem
Windows-Desktop und einem MacBook über gewöhnliches WLAN. Der größte kontrollierte
Lauf brachte 1 778 539 Dateien und 85,27 GiB auf beiden Seiten Byte für Byte zur
Deckung, geprüft mit stichprobenhaft gerechnetem SHA-256.

Stand: läuft, täglich im Einsatz. 290 Tests.

```
cargo build --release
```

## In fünf Minuten zum synchronen Paar

Die Rechner einander vorstellen. Einer wartet, der andere fragt; beide Seiten
bestätigen, und das Vertrauen wird festgehalten, damit es nie wieder nötig ist.

```bash
syncapp pair
```

```bash
syncapp pair --with <die ID, die der andere Rechner ausgegeben hat>
```

Danach auf jedem Rechner einen Daemon starten — auf den Ordner, den dieser
Rechner hält, und mit derselben `--folder-id` an beiden Enden:

```bash
syncapp daemon --folder D:\work --folder-id 1
```

```bash
syncapp daemon --folder ~/work --folder-id 1
```

Erst die Ordner-ID macht `D:\work` hier und `~/work` dort zum **selben** Ordner.
Die Pfade unterscheiden sich von Rechner zu Rechner, die ID nicht.

Jeder Daemon gibt eine Panel-Adresse aus — standardmäßig
`http://127.0.0.1:8384` — und dort sieht man ihm bei der Arbeit zu.

## Das Panel

Nur localhost, eine Seite, im Sekundentakt aktualisiert. Es zeigt, was der
Daemon weiß: wie viele Dateien im Index stehen, welche Gegenstellen erreichbar
sind, was gerade wie schnell übertragen wird, den Fortschritt über den ganzen
Ordner statt über die laufende Abgleichswelle, und was zuletzt passiert ist.

Sechs Dinge dort können etwas auslösen:

- **Synchronisieren** — prüft erst, ob überhaupt jemand da ist, und bittet dann
  um einen Durchlauf. Ist die Übertragung fertig, lässt der Daemon denselben
  Vergleich laufen wie „Prüfen", und die Schaltfläche meldet dessen Urteil —
  „fertig" ist gemessen, nicht angenommen. Nötig, wenn die Daemons mit
  `--listen-only` laufen (siehe unten).
- **Adresse einer Gegenstelle** — `192.168.1.5` eintippen, wenn die andere
  Maschine nicht automatisch gefunden wird. Der Port wird ergänzt; ein selbst
  angegebener gewinnt. Eine von Hand gesetzte Adresse steht über dem, was die
  Erkennung findet, solange sie antwortet. Schweigt sie und meldet dasselbe
  Gerät im selben Subnetz und auf demselben Port eine andere Adresse, hat DHCP
  es verschoben, und der Daemon zieht nach.
- **Prüfen** — vergleicht beide Ordner wirklich: jede Seite bildet
  eine 256-Bit-Summe über sämtliche Pfade und Inhalts-Hashes, und die stimmen
  genau dann überein, wenn in beiden Ordnern dasselbe liegt. Es wird nichts
  übertragen. Ein Dateizähler stimmt zufällig überein; das hier nicht. Weichen
  sie ab, geht „finde wo" mit derselben Summe durch den Baum — ein Austausch pro
  Ebene, alle Unterordner der Ebene auf einmal — und nennt die Unterordner, in
  denen der Unterschied liegt, und ganz unten die Dateien selbst, mit der Größe
  jeder einzelnen auf beiden Rechnern.
- **Ein Unterordner** — mit der Ordner-Schaltfläche auswählen, und beide
  Schaltflächen arbeiten nur noch darauf. Ein Ordner, in den den ganzen Tag
  geschrieben wird, meldet nie Übereinstimmung als Ganzes, und die Frage, die
  jemand tatsächlich hat, betrifft meist genau den Teil, an dem er gerade
  gearbeitet hat.
- **Der Konfliktzähler** — anklicken, und es steht da, welche Dateien im Konflikt
  stehen und wo die unterlegene Kopie liegt. Ein Konflikt wird einmal
  entschieden. Treffen dieselben zwei Versionen beim nächsten Abgleich wieder
  aufeinander, ist das nie ein Mensch, und das Panel sagt es in Rot, mit dem
  Pfad: ein Fehler zum Melden, kein Grund, noch einmal abzugleichen.
- **Zurückgehaltene Löschungen** — ein Stapel, den die Sicherung verweigert hat,
  erscheint als Banner auf der Maschine, deren Dateien es sind, und mit dem,
  was er enthält: in welchen Verzeichnissen, ob jeweils vollständig, und ob die
  Bytes jeder Datei noch anderswo im Ordner liegen. Ein verschobener oder
  umbenannter Ordner sieht für die Sicherung aus wie eine Massenlöschung seiner
  alten Pfade; der Bericht zeigt, dass jedes Byte unter den neuen Namen
  weiterlebt und wohin der Ordner gegangen ist. Dateien ohne Kopie stehen
  zuerst, denn sie verdienen einen Blick. Die vollständige Liste öffnet sich in
  einem Fenster und liegt als Textdatei neben dem Index. Der Knopf lässt genau
  die gezeigte Liste durch. Das Panel der anderen Maschine sagt, dass der
  Stapel zurückgehalten wurde und warum, und welche ihrer Löschungen es waren —
  mit demselben Bericht: was ein Verschieben war und was wirklich gelöscht ist.

Die schreibenden Routen sind durch ein Token geschützt, das pro Lauf erzeugt
und in die Seite eingebacken wird, die der Daemon selbst ausliefert: die
Schaltflächen funktionieren ohne Umstände, eine Anfrage von woanders bekommt
403. Nichts am Panel kann einen Ordner umkonfigurieren, und das Einzige, was
eine Datei entfernen kann — einen zurückgehaltenen Stapel durchlassen —
entfernt nur, was die andere Maschine bereits gelöscht hat, nur auf Geheiß
einer Person an dieser Maschine und nur nach `.syncapp/trash`. Eine Anfrage,
deren Host-Header keinen Loopback-Namen trägt, bekommt 403 — sonst könnte eine
fremde Seite ihren eigenen Namen auf 127.0.0.1 zeigen lassen und die Seite samt
Token lesen.

Die Beschriftungen im Panel selbst sind auf Russisch; die Namen oben sagen, was
die Schaltflächen tun. Alles andere — Code, Kommentare, Dokumentation — ist auf
Englisch.

## Dauerhaft an, oder auf Knopfdruck

Standardmäßig synchronisiert ein Daemon, sobald er eine Änderung bemerkt. Von
einem Laptop will man das nicht immer.

`--listen-only` behält die nützliche Hälfte eines dauerhaft laufenden Daemons und
lässt den Rest weg: der Index bleibt warm, der Ordner wird weiter beobachtet, und
was eine Gegenstelle eröffnet, wird vollständig beantwortet — nur eröffnet er
selbst nichts. Es geht nichts über die Leitung, bis jemand fragt. Lokale
Änderungen werden weiterhin indiziert; sie warten nur.

`--once` ist die andere Hälfte. Es indiziert, gleicht ab, überträgt und endet,
sobald beide Ordner übereinstimmen und die Verbindung ein paar Sekunden ruhig
war. Rückgabewert 0 heißt: sie sind zur Deckung gekommen.

Beide Rechner beim Anmelden mit `--listen-only` starten und über die Schaltfläche
im Panel synchronisieren — dann passiert Synchronisation genau dann, wenn man es
sagt. Ein Gespräch braucht einen Zuhörer, und dafür ist der dauerhafte Daemon da.

## Was an den schwierigen Stellen passiert

**Was neuer ist, entscheidet die Historie, nicht die Uhr.** Die Uhren zweier
Rechner stimmen nicht überein, und ein Synchronisierer, der ihnen glaubt, wählt
stillschweigend die falsche Datei. Jede Datei trägt einen Versionsvektor: A ist
nur dann neuer als B, wenn es alles gesehen hat, was B gesehen hat, und noch
mehr. Hat keine Seite alles von der anderen gesehen, sind die Änderungen
**nebenläufig** — zwei Leute haben dieselbe Datei bearbeitet, ohne voneinander
zu wissen — und kein Blick auf eine Uhr macht daraus eine Reihenfolge.

**Ein Konflikt kommt nie in den Ordner.** Der Gewinner wird über den
Inhalts-Hash bestimmt: willkürlich, aber **auf jedem Rechner identisch** — und
genau darauf kommt es an. Eine Regel nach Änderungszeit ließe drei Rechner drei
verschiedene Gewinner wählen. Die unterlegene Kopie geht nach
`.syncapp/conflicts`, außerhalb des synchronisierten Baums, und nichts davon
verbreitet sich weiter. Eine Datei `file.sync-conflict-2026.txt` neben dem
Original würde selbst synchronisiert, danach hätte jedes Gerät eine
Konfliktkopie, und die Kopien stünden untereinander im Konflikt. Nur die
unterlegene Seite schreibt etwas auf, und sie übernimmt die Geschichte des
Gewinners: Ein mittendrin abgebrochener Abgleich hinterlässt den Konflikt dem
nächsten, statt einer Geschichte, in der die unterlegene Änderung bloß alt
aussieht.

**Bevor etwas entschieden wird, wird die Platte gefragt.** Der Index ist nur so
frisch wie das letzte Lesen des Änderungsjournals — auf einem ausgelasteten Mac
bis zu einer Minute —, und jede Entscheidung wägt die Version der Gegenstelle
gegen das ab, was hier laut Index liegt. Eine in dieser Lücke bearbeitete Datei
sah aus wie die alte Version, die Kopie der Gegenstelle gewann nach Geschichte,
und die Änderung wurde ohne jede Kopie überschrieben. Jetzt wird zuerst die
Platte gefragt: ein stat, und ein Hash nur, wenn sich das stat bewegt hat. Eine
Änderung, die der Index noch nicht kennt, wird genau so verbucht, wie das
Journal sie verbuchen würde, und die Entscheidung ist eine echte — mit Konflikt
und Quarantäne, wenn nötig. Die sendende Seite tut dasselbe, damit die
Geschichte, die mit den Bytes reist, auch diese Bytes beschreibt; und eine große
Datei, deren Blöcke Minuten brauchen, wird noch einmal geprüft, bevor sie etwas
ersetzt.

**Maschinell erzeugte Caches bleiben lokal.** Eine `.pyc` in `__pycache__`
schreibt Python aus der Quelle daneben, mit deren mtime im Kopf — zwei Rechner
halten nie lange dieselben Bytes, und das Synchronisieren solcher Dateien kommt
nie zur Deckung: der nächste Lauf des Codes überschreibt, was der Abgleich
gerade gebracht hat. Sie werden deshalb weder indiziert noch angeboten noch
geholt; jeder Rechner behält seinen eigenen. Gefunden als die einzige Abweichung
zwischen zwei Ordnern mit 1,9 Millionen Dateien, die kein Abgleich beseitigte.

**Löschungen verbreiten sich, und sie haben eine Sicherung.** Eine gelöschte
Datei hinterlässt einen Grabstein, damit „diese Gegenstelle hat gelöscht"
unterscheidbar bleibt von „diese Gegenstelle hat es noch nicht bekommen". Bevor
auch nur eine angewandt wird, sieht sich die Sicherung alles an, was die
Gegenstelle in diesem Abgleich gelöscht haben will, und fragt, ob das eher nach
einem geleerten Ordner aussieht als nach gelöschten Dateien — über 10 000
Dateien oder über die Hälfte des Ordners — und verweigert das Ganze, laut, im
Panel der Maschine, deren Dateien verschwinden würden. Die andere Maschine
erfährt es ebenfalls: ihr Panel sagt, wie viele Löschungen zurückgehalten wurden
und warum, statt nur, dass die Ordner noch verschieden sind. Ein
zurückgehaltener Stapel wird mit einem Knopf unter diesem Banner freigegeben —
genau die Dateien, die auf dem Bildschirm standen, nur von dieser Gegenstelle,
verbraucht von der Sitzung, die sie anwendet — ohne Neustart. Verlangt die
andere Maschine inzwischen etwas anderes, greift die Freigabe nicht, und die
Sicherung beurteilt den neuen Stapel für sich: früher war eine Freigabe eine
Zahl, und ein Stapel anderer Dateien derselben Größe ging mit einer Antwort
durch, die über den ersten gegeben worden war. Was angewandt wird, geht zuerst
nach `.syncapp/trash` und bleibt dort dreißig Tage oder zehn Gigabyte, je
nachdem, was zuerst aufgebraucht ist.

**Ein Pfad von der Gegenstelle entscheidet nichts.** Jeder Pfad, der über die
Leitung kommt, wird geprüft, bevor etwas gelesen, geschrieben oder gelöscht
wird: `..`, ein absoluter Pfad, ein Laufwerksbuchstabe, ein Backslash unter
Windows und das eigene `.syncapp` werden abgewiesen, und Blöcke gibt es nur für
Dateien, die der Index kennt. Das Pairing vertraut einem Gerät einen Ordner an,
nicht die Maschine, auf der er liegt.

**Abwürgen verliert nichts.** Jeder Schreibvorgang ist dauerhaft, bevor er
verbucht wird; die Position des Beobachters wird erst gespeichert, wenn die von
ihr abgedeckten Änderungen im Index stehen; und eine Sitzung ist von Bauart
wegwerfbar: alles, was sie weiß, leitet sich aus den beiden Indizes ab, also
hinterlässt eine abgebrochene Sitzung keinen Zustand, den man reparieren müsste.
Neu verbinden, eine frische starten, und sie leitet genau das ab, was noch
fehlt. Teilweise übertragene Dateien bleiben erhalten und werden fortgesetzt
statt neu begonnen. Die Crash-Suite fährt **jeden** Abbruchpunkt eines
Arbeitsablaufs ab, zweimal — ganze Schreibvorgänge und an der Sektorgrenze
zerrissene — gegen eine einzige Eigenschaft: *der Index behauptet nie, was er
nicht beweisen kann.*

Einen Shutdown-Handler gibt es, und er ist Höflichkeit, nicht Korrektheit: auf
ein Signal des Systems schließt er die Verbindung, damit die Gegenstelle es
sofort erfährt statt einen Timeout abzuwarten, und schreibt eine letzte Zeile ins
Log, damit „heruntergefahren oder abgestürzt" beantwortbar ist. Nichts hängt
davon ab, dass er läuft. Ein Pfad, der laufen *müsste*, wäre ein Pfad, dessen
Fehlen ein Datenverlustfehler ist — und genau davor schützte es, gar keinen zu
haben.

**Die Leitung wird nicht plattgemacht.** Der Abgleich von 1,7 Millionen Pfaden
erzeugt Hunderte Frames und Hunderte Megabyte; alle auf einmal gesendet, blieb
für nichts anderes Platz, und der Verbindungsaufbau der Gegenstelle kam nicht
mehr innerhalb ihres eigenen Timeouts zustande. Jetzt verlassen die
Abgleichs-Frames das Haus in einem Fenster, und jeder von der Gegenstelle
eintreffende Frame gibt einen weiteren frei — wer antwortet, hat Platz.

## Worauf es aufsetzt

- **Index** — redb, einer je Ordner, außerhalb des Ordners. BLAKE3-Inhalts-Hashes,
  Versionsvektoren, Grabsteine.
- **Änderungsstrom** — das USN-Journal unter Windows, FSEvents unter macOS, beide
  mit gespeicherter Position gestartet, sodass ein Neustart nachspielt statt neu
  einzulesen. Eine verlorene Position erzwingt einen vollen Durchlauf und sagt
  das auch. Ein umbenannter oder verschobener Ordner wird sofort ganz
  durchlaufen — die Dateien darin erzeugen keine eigenen Ereignisse — und sein
  alter Ort verlässt den Index.
- **Transport** — QUIC (quinn), eine Verbindung je Gegenstelle, jede Nachricht in
  einem eigenen unidirektionalen Stream. Standardmäßig geschlossen: verbinden
  dürfen sich nur gepaarte Geräte.
- **Erkennung** — mDNS, als Bequemlichkeit verstanden, nicht als Voraussetzung.
  Access Points blockieren Multicast, VPN-Adapter zerlegen es, und DHCP verschiebt
  Adressen; die Antwort darauf sind `--addr` und das Adressfeld im Panel, und
  beide stehen über der Erkennung.
- **Übertragung** — kleine Dateien werden gebündelt, große in Blöcke und
  Blockkarten zerlegt, sodass nur das Abweichende über die Leitung geht,
  zwischengelagert in einer Teildatei, die eine Unterbrechung übersteht. Blöcke
  werden in einem 64-MiB-Fenster über die ganze Sitzung angefordert, sodass eine
  Datei beliebiger Größe jede Seite ein Fenster Speicher kostet statt der Datei.

## Flags, die man kennen sollte

| Flag | Wofür |
|---|---|
| `--folder-id <n>` | Auf beiden Rechnern gleich. Ordner heißen nach ID, nicht nach Pfad. |
| `--listen-only` | Antworten, nie anrufen. Die dauerhafte Hälfte von „Synchronisation auf Knopfdruck". |
| `--once` | Einmal synchronisieren und beenden. Die andere Hälfte. |
| `--send-only` | Diesen Ordner ausliefern und nie hineinschreiben. Für einen Quellordner, dessen Besitzer sicher sein muss, dass Synchronisieren ihn nicht verändert. |
| `--addr <id>=<ip:port>` | Wo eine Gegenstelle ist, wenn die Erkennung es nicht sagen kann. |
| `--force-deletions` | Alles anwenden, was die Sicherung zurückhält, nur für diesen Lauf und ohne Nachfrage. Der übliche Weg ist der Knopf unter dem Banner im Panel; das Flag ist für eine Maschine ohne Browser. |
| `--ui-port <n>` | Port des Panels. Ist er belegt, wird ein freier genommen, damit zwei Daemons auf einem Rechner beide ein Panel bekommen. |

`syncapp <befehl> --help` hat den Rest — und sagt nicht nur *was*, sondern
*warum*.

## Tests

```bash
cargo test
```

258 Stück, und die interessanten sind keine Unit-Tests. Der
Konvergenztest fährt Tausende reproduzierbarer Fälle zufälliger Arbeit auf zwei
Gegenstellen — Anlegen, Bearbeiten, Teiländerungen großer Dateien, Löschen,
Umbenennen von Dateien und Ordnern, Kopieren, Berühren, Größen rund um die
Grenzen, an denen sich der Pfad durch den Code ändert —, mit Indizes, die per
Scan, per Journal oder gar nicht nachziehen, und Abgleichen, die zu Ende laufen,
mittendrin abbrechen oder laufen, während sich Dateien noch ändern. Danach prüft
er, worauf es ankommt: Beide Ordner sind gleich, und jede Version, die jemand
geschrieben und niemand ersetzt hat, liegt im Ordner oder in einer
Konfliktkopie. Er fand sechs Wege, eine Änderung oder eine Datei zu verlieren,
an die kein von Hand geschriebenes Szenario herankam. `SimNet` fährt
das Protokoll unter Umsortierung, Verdopplung und Netztrennung; `SimFs` fährt
das Schreiben gegen ein Dateisystem, das Absturzsemantik ehrlich nachbildet; die
Semantik-Suite treibt zwei echte Gegenstellen durch echte Dateien und prüft,
dass die Version, die verliert, danach noch irgendwo auf der Platte liegt.

Der Inhalts-Hash einer Datei, der Hash eines Blocks und eine Löschung sind drei
Typen statt eines Arrays aus 32 Bytes. Zwei der Fehler, die das Live-Paar fand,
kamen davon, das eine dort zu übergeben, wo das andere gemeint war, und keiner
von beiden kompiliert mehr.

Etliche Tests gibt es, weil eine Änderung sie hat scheitern lassen. Im Kommentar
über einem solchen Test steht, was es gekostet hat, ihn zu finden — und das ist
der Teil, den aufzuheben sich lohnt.

## Aufbau

```
crates/core/           die Maschine: Index, Scanner, Abgleich, Sitzungen,
                       Übertragung, Versionen, Sicherungen, Transport, Beobachter
crates/cli/            das Programm: pair, daemon, panel
crates/cli/examples/   Nur-Lese-Werkzeuge, um den Index zu befragen: der
                       Versionsvektor eines Pfades, die Einträge unter einem
                       Präfix, Zählungen je Verzeichnis, um zu finden, wo zwei
                       Indizes auseinandergehen
```

Warum eine Entscheidung so ausfiel, steht neben der Entscheidung, in dem Modul,
dem sie gehört, meist zusammen mit der Messung, die sie festgelegt hat. Ein
eigenes Entwurfsdokument, das veralten kann, gibt es hier nicht.

## Dateien für den Betrieb

Autostart-Einträge, Verknüpfungen auf dem Desktop und Adresslisten sind
rechnergebunden: sie enthalten echte Pfade, Geräte-IDs und LAN-Adressen und sind
anderswo nutzlos — deshalb liegen sie nicht im Repository. Sie sind klein: eine
Verknüpfung im Autostart oder ein launchd-Agent, der `syncapp daemon
--listen-only` startet, und eine Schaltfläche daneben.

Diese Schaltfläche soll den **laufenden Daemon fragen**: `POST /sync` an sein
Panel, mit dem Token aus der Seite, die er selbst ausliefert. Die naheliegende
Alternative — ein zweiter Daemon mit `--once` — muss den dauerhaften erst
anhalten, da redb nur einen Schreiber zulässt, und einen Daemon mitten im Empfang
zu töten ist nicht umsonst. Ein Empfang ist erst dauerhaft, dann verbucht: die
Bytes liegen an ihrem Platz, bevor der Index ihren Hash notiert. Ein dazwischen
getöteter Daemon hinterlässt die Datei neu auf der Platte und alt im Index, und
der nächste Start liest den Inhalt der Gegenstelle als eigene Arbeit und erfindet
eine Änderung, die niemand vorgenommen hat. Der Abgleich sieht das nicht — er
vergleicht `(Pfad, Hash)`, und die Bytes stimmen überein — und es taucht später
als Konflikt auf, den der größere Hash entscheidet, ohne Rücksicht darauf, was
neuer ist. Das Panel zu fragen kommt ganz ohne Töten aus.

## Lizenz

MIT oder Apache-2.0, nach Wahl.
