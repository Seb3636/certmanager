/* © Sebastian Hansen 2026 – CertManager: interne Dokumentation (Inhalte der Hilfe-Ansicht)
 *
 * Jedes Thema: id (Anker, z. B. #hilfe/sophos), group (Kapitel im Inhaltsverzeichnis), title, body (HTML).
 * Querverweise: <a data-help="thema">…</a> bzw. <a data-help="thema#abschnitt">…</a>.
 * Abschnitte innerhalb eines Themas: <h3 id="abschnitt">.
 * Bei neuen Funktionen bitte hier mitpflegen – die README beschreibt Installation/Betrieb, diese Hilfe die Bedienung.
 */
'use strict';

const HELP_GROUPS = ['Grundlagen', 'Zertifikate', 'DNS-Konten', 'Zielsysteme', 'Betrieb'];

const HELP = [
// ================================================================ Grundlagen
{
  id: 'start', group: 'Grundlagen', title: 'Erste Schritte',
  body: `
<p>CertManager stellt Let's-Encrypt-Zertifikate per <b>DNS-01-Challenge</b> aus, erneuert sie automatisch und verteilt sie auf
Zielsysteme (Sophos Firewall, Windows/IIS, Linux, Windows-Freigaben). Nach der Einrichtung läuft alles von selbst –
Sie werden per Mail informiert, wenn etwas schiefgeht.</p>

<h3 id="reihenfolge">Ersteinrichtung in dieser Reihenfolge</h3>
<ol>
  <li><b>Einstellungen</b> öffnen: E-Mail für Let's Encrypt eintragen, CA zunächst auf <b>Staging</b> stellen, SMTP für
    Benachrichtigungen einrichten und mit <i>Testmail</i> prüfen. Für Pull-Agents die <i>Öffentliche URL</i> setzen.
    → <a data-help="einstellungen">Einstellungen</a></li>
  <li><b>DNS-Konten</b> › <i>Neu</i>: Zugang zum DNS-Anbieter anlegen, über den die Domains erreichbar sind.
    → <a data-help="dns">DNS-Konten</a></li>
  <li><b>Zielsysteme</b> › <i>Neu</i>: Firewall bzw. Server anlegen und mit <i>Speichern &amp; testen</i> die Verbindung prüfen.
    → <a data-help="systeme">Zielsysteme</a></li>
  <li><b>Zertifikate</b> › <i>Neu</i>: Domains eintragen, DNS-Konto wählen, <i>Speichern &amp; ausstellen</i>.
    Den Fortschritt zeigt <b>Jobs</b>. → <a data-help="zertifikate">Zertifikate</a></li>
  <li>Im Zertifikat <b>+ Ziel</b>: Zielsystem zuordnen und die Optionen festlegen (z. B. Name auf der Firewall, IIS-Bindings, Dateipfade).
    → <a data-help="ziele">Ziele zuordnen</a></li>
  <li>Läuft alles fehlerfrei: in den Einstellungen die CA auf <b>Produktion</b> umstellen und im Zertifikat <i>Erneuern</i>.</li>
</ol>
<div class="hint"><b>Warum zuerst Staging?</b> Let's Encrypt begrenzt die Zahl der Ausstellungen (Rate-Limits). Staging-Zertifikate
sind nicht vertrauenswürdig, eignen sich aber zum gefahrlosen Testen von DNS und Zielsystemen. Achtung: Ein Staging-Zertifikat,
das auf eine produktive WAF oder IIS-Seite verteilt wird, erzeugt Zertifikatsfehler im Browser – zum Testen Ziele ohne
Verwendung bzw. „Nur importieren“ nutzen.</div>

<h3 id="navigation">Aufbau der Oberfläche</h3>
<table>
  <tr><th>Bereich</th><th>Zweck</th></tr>
  <tr><td>Übersicht</td><td>Zustand aller Zertifikate auf einen Blick, offene Aufgaben (z. B. TXT-Record setzen), letzte Jobs.</td></tr>
  <tr><td>Zertifikate</td><td>Anlegen, ausstellen, erneuern, Ziele zuordnen und deployen.</td></tr>
  <tr><td>Jobs</td><td>Warteschlange mit vollständigem Protokoll jeder Ausstellung und jedes Deploys.</td></tr>
  <tr><td>Zielsysteme</td><td>Verbindungsdaten zu Firewalls, Servern und Freigaben.</td></tr>
  <tr><td>DNS-Konten</td><td>Zugänge zu DNS-Anbietern für die Challenge.</td></tr>
  <tr><td>Einstellungen</td><td>ACME, Zeitplan, Pull-Agent, E-Mail, Erscheinungsbild.</td></tr>
  <tr><td>Hilfe</td><td>Diese Dokumentation. In fast jeder Ansicht führt das <b>?</b> direkt zum passenden Kapitel.</td></tr>
</table>
<p>Auf dem Handy liegen DNS-Konten, Einstellungen und Hilfe hinter <b>Mehr</b>.</p>`,
},
{
  id: 'ablauf', group: 'Grundlagen', title: 'Begriffe & Ablauf',
  body: `
<h3 id="begriffe">Begriffe</h3>
<table>
  <tr><th>Begriff</th><th>Bedeutung</th></tr>
  <tr><td>Zertifikat</td><td>Ein Satz Domains (auch Wildcards), der gemeinsam als ein Zertifikat ausgestellt wird.</td></tr>
  <tr><td>DNS-Konto</td><td>Zugang zum DNS-Anbieter. Darüber wird der TXT-Record <code>_acme-challenge.&lt;domain&gt;</code> gesetzt, mit dem Let's Encrypt prüft, dass Ihnen die Domain gehört.</td></tr>
  <tr><td>Zielsystem</td><td>Eine Firewall, ein Server oder eine Freigabe mit Verbindungsdaten. Ein Zielsystem kann viele Zertifikate erhalten.</td></tr>
  <tr><td>Ziel (Zuordnung)</td><td>Verbindung Zertifikat → Zielsystem mit eigenen Optionen (z. B. Name auf der Firewall, Dateipfad).</td></tr>
  <tr><td>Job</td><td>Ein Arbeitsschritt in der Warteschlange: <i>Ausstellung</i> (issue) oder <i>Deploy</i>.</td></tr>
  <tr><td>Deploy</td><td>Verteilen des aktuellen Zertifikats auf ein Ziel, inklusive Kontrolle.</td></tr>
</table>

<h3 id="lebenszyklus">Lebenszyklus eines Zertifikats</h3>
<ol>
  <li><b>Ausstellung:</b> CertManager setzt über das DNS-Konto den TXT-Record, Let's Encrypt prüft ihn, das Zertifikat wird gespeichert.</li>
  <li><b>Deploy:</b> Direkt danach wird für jedes aktive Push-Ziel ein Deploy-Job eingeplant. Pull-Agents holen das Zertifikat beim nächsten Lauf selbst ab.</li>
  <li><b>Kontrolle:</b> Jeder Deploy prüft das Ergebnis (Seriennummer auf der Firewall, Thumbprint der IIS-Bindings, Prüfsumme der Datei …).
    Erst dann gilt das Ziel als <i>aktuell</i>.</li>
  <li><b>Erneuerung:</b> Der Zeitplaner prüft regelmäßig (Standard stündlich). Erneuert wird, wenn die Restlaufzeit unter der
    eingestellten Grenze liegt (Standard 30 Tage) oder sich die Domainliste geändert hat.</li>
  <li><b>Nachziehen:</b> Jedes Ziel, das nicht die aktuelle Seriennummer hat, wird erneut deployt – auch nach einem Fehler, dann mit Wartezeit.</li>
</ol>

<h3 id="wiederholung">Automatische Wiederholung</h3>
<p>Schlägt eine Ausstellung fehl, versucht CertManager es nach <i>Neuversuch Ausstellung</i> (Standard 6 h) erneut, einen Deploy nach
<i>Neuversuch Deploy</i> (Standard 60 min). Bei jedem Fehler kommt eine Mail (höchstens alle 12 h je Job-Art und Ziel).
Manuell lässt sich jederzeit sofort neu starten (<i>Erneuern</i> bzw. <i>Deployen</i>).</p>`,
},
{
  id: 'uebersicht', group: 'Grundlagen', title: 'Übersicht & Statusanzeigen',
  body: `
<p>Die Übersicht sortiert alle Zertifikate nach Dringlichkeit. Oben stehen die Kennzahlen, darunter offene Aufgaben und die letzten Jobs.
Die Ansicht aktualisiert sich alle 10 Sekunden von selbst.</p>

<h3 id="kennzahlen">Kennzahlen</h3>
<table>
  <tr><th>Kachel</th><th>Bedeutung</th></tr>
  <tr><td>gültig</td><td>Zertifikate mit 30 oder mehr Tagen Restlaufzeit ohne Fehler.</td></tr>
  <tr><td>bald fällig</td><td>14–29 Tage Restlaufzeit, oder gültig aber letzte Erneuerung fehlgeschlagen.</td></tr>
  <tr><td>kritisch</td><td>Unter 14 Tagen, abgelaufen oder Fehler ohne gültiges Zertifikat.</td></tr>
  <tr><td>Ziel-Fehler</td><td>Anzahl aktiver Ziele, deren letzter Deploy fehlgeschlagen ist (von allen aktiven Zielen).</td></tr>
</table>

<h3 id="zertifikatsstatus">Status eines Zertifikats</h3>
<table>
  <tr><th>Anzeige</th><th>Bedeutung</th></tr>
  <tr><td><span class="badge">neu</span></td><td>Noch nie ausgestellt.</td></tr>
  <tr><td><span class="badge info">läuft</span></td><td>Ausstellung läuft gerade.</td></tr>
  <tr><td><span class="badge ok">74 Tage</span></td><td>Gültig, Restlaufzeit in Tagen.</td></tr>
  <tr><td><span class="badge warn">21 Tage</span></td><td>Erneuerung steht an bzw. läuft.</td></tr>
  <tr><td><span class="badge warn">40 Tage · Fehler</span></td><td>Noch gültig, aber die letzte Erneuerung ist fehlgeschlagen – Job-Protokoll prüfen.</td></tr>
  <tr><td><span class="badge err">Fehler</span> / <span class="badge err">abgelaufen</span></td><td>Sofort handeln.</td></tr>
  <tr><td><span class="badge warn">TXT setzen 1/2</span></td><td>Manuelles DNS: Ein TXT-Record muss jetzt eingetragen werden. → <a data-help="dns-manuell">Manuelles DNS</a></td></tr>
</table>
<p>Die farbigen Punkte rechts in der Zertifikatsliste stehen für die Ziele (grün = aktuell, gelb = ausstehend, rot = Fehler).</p>

<h3 id="zielstatus">Status eines Ziels</h3>
<table>
  <tr><th>Anzeige</th><th>Bedeutung</th></tr>
  <tr><td><span class="badge ok">aktuell</span></td><td>Das Ziel hat die aktuelle Seriennummer, die Kontrolle war erfolgreich.</td></tr>
  <tr><td><span class="badge warn">ausstehend</span></td><td>Ein neues Zertifikat wurde noch nicht verteilt (Deploy folgt automatisch).</td></tr>
  <tr><td><span class="badge warn">wartet auf Agent</span></td><td>Pull-Agent hat das neue Zertifikat noch nicht abgeholt.</td></tr>
  <tr><td><span class="badge warn">Hostname prüfen</span></td><td>Sophos: verteilt, aber eine WAF-Regel enthält einen Hostnamen, den das Zertifikat nicht abdeckt. → <a data-help="sophos#uebersicht">Sophos</a></td></tr>
  <tr><td><span class="badge err">Fehler</span></td><td>Letzter Deploy fehlgeschlagen. Die Meldung steht direkt am Ziel, Details im Job.</td></tr>
  <tr><td><span class="badge">aus</span></td><td>Ziel deaktiviert, wird nicht beliefert.</td></tr>
</table>

<h3 id="pruefen">Schaltfläche „Prüfen“</h3>
<p>Startet die Fälligkeitsprüfung sofort, statt auf das nächste Prüfintervall zu warten. Fällige Ausstellungen und ausstehende Deploys
werden als Jobs eingeplant.</p>`,
},

// ================================================================ Zertifikate
{
  id: 'zertifikate', group: 'Zertifikate', title: 'Zertifikate anlegen & verwalten',
  body: `
<h3 id="anlegen">Neues Zertifikat</h3>
<table>
  <tr><th>Feld</th><th>Hinweis</th></tr>
  <tr><td>Name</td><td>Frei wählbar, erscheint in Listen, Jobs und Mails.</td></tr>
  <tr><td>Domains</td><td>Eine je Zeile. Wildcards als <code>*.example.de</code>. Alle Namen müssen über das gewählte DNS-Konto
    (oder per CNAME-Delegation) erreichbar sein. → <a data-help="wildcard">Wildcard-Zertifikate</a></td></tr>
  <tr><td>DNS-Konto</td><td>Über dieses Konto wird die Challenge gesetzt.</td></tr>
  <tr><td>Schlüsseltyp</td><td><b>RSA2048</b> ist Standard und am kompatibelsten (Sophos, ältere Windows-Server). ECDSA-Schlüssel nur wählen, wenn alle Ziele sie unterstützen.</td></tr>
  <tr><td>Aktiv</td><td>Ausgeschaltet wird das Zertifikat nicht mehr automatisch erneuert und nicht mehr verteilt.</td></tr>
</table>
<p><i>Speichern &amp; ausstellen</i> legt das Zertifikat an und startet sofort die erste Ausstellung. Bei manuellem DNS zeigt der
Dialog vorab, welche TXT-Namen benötigt werden.</p>

<h3 id="aktionen">Aktionen im Zertifikat</h3>
<table>
  <tr><th>Schaltfläche</th><th>Wirkung</th></tr>
  <tr><td>Ausstellen / Erneuern</td><td>Stellt sofort ein neues Zertifikat aus (unabhängig von der Restlaufzeit). Danach werden alle Ziele beliefert.</td></tr>
  <tr><td>Alle deployen</td><td>Verteilt das vorhandene Zertifikat erneut an alle aktiven Push-Ziele, ohne neu auszustellen.</td></tr>
  <tr><td>Bearbeiten</td><td>Name, Domains, DNS-Konto, Schlüsseltyp. Geänderte Domains lösen beim nächsten Prüflauf eine Neuausstellung aus.</td></tr>
  <tr><td>PEM-ZIP</td><td>Download von <code>cert.pem</code>, <code>chain.pem</code>, <code>fullchain.pem</code> und <code>privkey.pem</code> –
    enthält den privaten Schlüssel, entsprechend sorgsam behandeln.</td></tr>
  <tr><td>+ Ziel</td><td>Zielsystem zuordnen. → <a data-help="ziele">Ziele zuordnen</a></td></tr>
  <tr><td>Weitere Details › Zertifikat löschen</td><td>Löscht Zertifikat und alle Zuordnungen in CertManager. Auf den Zielsystemen bleibt das Zertifikat bestehen.</td></tr>
</table>

<h3 id="erneuerung">Wann wird erneuert?</h3>
<ul>
  <li>Restlaufzeit unter <i>Erneuern, wenn weniger als X Tage gültig</i> (Standard 30 Tage; Let's-Encrypt-Zertifikate gelten 90 Tage).</li>
  <li>Die Domainliste wurde geändert.</li>
  <li>Noch nie ausgestellt.</li>
</ul>
<p>Nach einem Fehler wartet CertManager <i>Neuversuch Ausstellung</i> (Standard 6 h), bevor es erneut versucht.</p>`,
},
{
  id: 'wildcard', group: 'Zertifikate', title: 'Wildcard-Zertifikate',
  body: `
<p>Ein Wildcard-Zertifikat <code>*.example.de</code> gilt für alle Hostnamen <b>genau eine Ebene</b> unterhalb von <code>example.de</code>.</p>
<table>
  <tr><th>Hostname</th><th>abgedeckt von <code>*.example.de</code>?</th></tr>
  <tr><td><code>www.example.de</code>, <code>owa.example.de</code></td><td>ja</td></tr>
  <tr><td><code>example.de</code> (Basisdomain)</td><td><b>nein</b> – zusätzlich als eigene Domain aufnehmen</td></tr>
  <tr><td><code>a.b.example.de</code> (zwei Ebenen)</td><td><b>nein</b> – eigenes Wildcard <code>*.b.example.de</code> oder den Namen einzeln aufnehmen</td></tr>
</table>
<div class="hint"><b>Empfehlung:</b> Domains <code>example.de</code> und <code>*.example.de</code> gemeinsam in ein Zertifikat aufnehmen.</div>

<h3 id="challenge">Challenge bei Wildcards</h3>
<p>Wildcards lassen sich nur per DNS-01 ausstellen. <code>example.de</code> und <code>*.example.de</code> teilen sich denselben TXT-Namen
<code>_acme-challenge.example.de</code>. CertManager arbeitet diese Namen deshalb nacheinander ab (bei manuellem DNS erscheinen die Werte
nacheinander).</p>

<h3 id="verteilung">Wildcards verteilen</h3>
<ul>
  <li><b>Sophos:</b> Die Übersicht am Ziel zeigt für jede WAF-Regel die eingetragenen Hostnamen und markiert rot, was das Zertifikat
    nicht abdeckt. Außerdem listet sie WAF-Regeln mit anderem Zertifikat, die auf das Wildcard umgestellt werden könnten.
    → <a data-help="sophos#uebersicht">Sophos – Übersicht</a></li>
  <li><b>Windows/IIS:</b> Im Binding-Modus <i>Automatisch</i> werden alle HTTPS-Bindings umgestellt, deren Hostname zum Wildcard passt.
    → <a data-help="windows">Windows / IIS</a></li>
  <li><b>Linux/SMB:</b> Platzhalter <code>{domain}</code> wird bei Wildcards zu <code>wildcard.example.de</code>.</li>
</ul>`,
},
{
  id: 'ziele', group: 'Zertifikate', title: 'Ziele zuordnen & deployen',
  body: `
<p>Ein Ziel verbindet ein Zertifikat mit einem Zielsystem. Ein Zertifikat kann beliebig viele Ziele haben, ein Zielsystem beliebig viele Zertifikate.</p>
<h3 id="anlegen">Ziel hinzufügen</h3>
<ol>
  <li>Zertifikat öffnen › <b>+ Ziel</b>.</li>
  <li>Zielsystem wählen. Die Optionen hängen vom Typ ab – siehe <a data-help="sophos">Sophos</a>, <a data-help="windows">Windows (Push)</a>,
    <a data-help="windows-pull">Windows (Pull-Agent)</a>, <a data-help="linux">Linux</a>, <a data-help="smb">SMB</a>.</li>
  <li>Speichern. Ist bereits ein Zertifikat ausgestellt, wird es beim nächsten Prüflauf verteilt – oder sofort über <i>Deployen</i>.</li>
</ol>
<h3 id="aktionen">Aktionen am Ziel</h3>
<table>
  <tr><th>Schaltfläche</th><th>Wirkung</th></tr>
  <tr><td>Deployen</td><td>Plant sofort einen Deploy-Job ein.</td></tr>
  <tr><td>Firewall prüfen</td><td>Nur Sophos: liest live, wo das Zertifikat verwendet wird (ändert nichts).</td></tr>
  <tr><td>Bearbeiten</td><td>Optionen ändern. Danach wird das Ziel als <i>ausstehend</i> markiert und neu beliefert.</td></tr>
  <tr><td>Installation / Skript / Token neu</td><td>Nur Pull-Agent. → <a data-help="windows-pull">Pull-Agent</a></td></tr>
  <tr><td>Entfernen</td><td>Löscht nur die Zuordnung in CertManager, nicht das Zertifikat auf dem Zielsystem.</td></tr>
</table>
<p>Ein deaktiviertes Ziel (Schalter <i>Aktiv</i> im Ziel) wird nicht beliefert, bleibt aber erhalten.</p>`,
},

// ================================================================ DNS
{
  id: 'dns', group: 'DNS-Konten', title: 'DNS-Konten – Überblick',
  body: `
<p>Für die DNS-01-Challenge muss CertManager einen TXT-Record <code>_acme-challenge.&lt;domain&gt;</code> setzen können.
Dafür gibt es folgende Kontotypen:</p>
<table>
  <tr><th>Typ</th><th>Einsatz</th></tr>
  <tr><td>Cloudflare</td><td>Empfohlen. API-Token, schnell und zuverlässig. Auch als Ziel für CNAME-Delegation. → <a data-help="dns-cloudflare">Cloudflare</a></td></tr>
  <tr><td>Manuell</td><td>Für Anbieter ohne API: Sie tragen den Wert bei jeder Erneuerung selbst ein. → <a data-help="dns-manuell">Manuell</a></td></tr>
  <tr><td>Strato, Host Europe</td><td>Automatisierung des Kundenlogins. Störanfällig, CNAME-Delegation bevorzugen. → <a data-help="dns-weitere">Weitere Anbieter</a></td></tr>
  <tr><td>Anderer Provider (lego)</td><td>Rund 220 Anbieter mit API (Hetzner, INWX, IONOS, netcup, RFC2136 …). → <a data-help="dns-weitere#lego">lego</a></td></tr>
</table>

<h3 id="optionen">Gemeinsame Optionen</h3>
<table>
  <tr><th>Feld</th><th>Bedeutung</th></tr>
  <tr><td>Propagation-Timeout</td><td>Wie lange auf die Sichtbarkeit des TXT-Records an den autoritativen Nameservern gewartet wird.</td></tr>
  <tr><td>Prüfintervall</td><td>Abstand zwischen zwei Prüfungen.</td></tr>
  <tr><td>Feste Wartezeit statt Prüfung</td><td>0 = aktiv prüfen (empfohlen). Ein Wert &gt; 0 schaltet die Prüfung ab und wartet nur.</td></tr>
  <tr><td>Prüfung autoritativer NS abschalten</td><td>Nur, wenn die autoritativen Nameserver aus dem Container nicht erreichbar sind.</td></tr>
  <tr><td>DNS-Resolver</td><td>Überschreibt die globalen Resolver aus den Einstellungen.</td></tr>
</table>
<p>Die Liste zeigt je Konto, wie viele Zertifikate es nutzen. Ein verwendetes Konto kann nicht gelöscht werden.</p>`,
},
{
  id: 'dns-cloudflare', group: 'DNS-Konten', title: 'Cloudflare & CNAME-Delegation',
  body: `
<h3 id="token">API-Token anlegen</h3>
<ol>
  <li>Cloudflare-Dashboard › Profil › <b>API-Tokens</b> › <i>Token erstellen</i>.</li>
  <li>Berechtigungen: <b>Zone › DNS › Bearbeiten</b> und <b>Zone › Zone › Lesen</b>, beschränkt auf die betroffenen Zonen.</li>
  <li>Token in CertManager als <i>API-Token</i> eintragen. Ein separates <i>Zone-Token</i> ist nur nötig, wenn Lese- und Schreibrechte getrennt vergeben werden.</li>
</ol>

<h3 id="cname">CNAME-Delegation</h3>
<p>Die robusteste Lösung für Domains bei Anbietern ohne (gute) API: Die Challenge wird per CNAME an eine Zone delegiert, die in
Cloudflare liegt. Einmalig beim eigentlichen DNS-Anbieter anlegen:</p>
<pre>_acme-challenge.example.de.   CNAME   _acme-challenge.example.de.&lt;Ihre Cloudflare-Zone&gt;.</pre>
<p>Im Zertifikat dann das <b>Cloudflare-Konto</b> wählen. Let's Encrypt folgt dem CNAME, CertManager schreibt den TXT-Record in die
Cloudflare-Zone. Kein Login beim Anbieter, keine 2FA-Probleme, keine Änderungen an der eigentlichen Zone bei jeder Erneuerung.</p>`,
},
{
  id: 'dns-manuell', group: 'DNS-Konten', title: 'Manuelles DNS (TXT per Hand)',
  body: `
<p>Für DNS-Anbieter ohne API. CertManager fordert Sie bei jeder Ausstellung und Erneuerung auf, einen TXT-Wert einzutragen.</p>
<h3 id="einrichten">Einrichtung</h3>
<ol>
  <li>In den <a data-help="einstellungen#mail">Einstellungen</a> SMTP einrichten – die Aufforderungen kommen per Mail.</li>
  <li>DNS-Konto vom Typ <i>Manuell</i> anlegen. <i>Max. Wartezeit</i> festlegen (Standard 72 h, höchstens 160 h).</li>
  <li>Zertifikat anlegen – der Dialog zeigt, welche TXT-Namen benötigt werden. Optional die Einträge vorab mit beliebigem Wert anlegen
    und eine niedrige TTL (z. B. 300) setzen.</li>
</ol>
<h3 id="ablauf">Ablauf bei jeder Erneuerung</h3>
<ol>
  <li>In der Übersicht erscheint <b>TXT-Record setzen</b> mit Name und Wert (Kopieren-Schaltflächen), zusätzlich kommt eine Mail.</li>
  <li>Den Wert beim DNS-Anbieter unter dem angegebenen Namen eintragen und den alten Wert überschreiben.</li>
  <li>CertManager prüft minütlich und macht von selbst weiter. Bei mehreren Namen erscheint danach der nächste Wert (Anzeige „Eintrag 2/3“).</li>
  <li>Ist alles bestätigt, wird das Zertifikat ausgestellt und automatisch verteilt.</li>
</ol>
<div class="hint">Nur den <b>aktuell angezeigten</b> Wert verwenden – Werte aus älteren Mails sind ungültig. Nach dem Eintragen dauert es
meist 1–10 Minuten (DNS-Cache). Wird innerhalb der Wartezeit kein Eintrag erkannt, bricht die Ausstellung ab und wird nach der
Wiederholungszeit erneut versucht.</div>
<p>Manuelle Ausstellungen laufen in einem eigenen Worker und blockieren keine anderen Jobs.</p>`,
},
{
  id: 'dns-weitere', group: 'DNS-Konten', title: 'Strato, Host Europe & weitere Anbieter',
  body: `
<h3 id="strato">Strato</h3>
<ul>
  <li>Anmeldung mit Kundennummer und Passwort, 2FA per TOTP-Secret und Gerätename möglich.</li>
  <li><b>Achtung:</b> Beim Speichern setzt das Strato-Formular die SPF-Einstellung der Domain auf <code>NONE</code>. Wer SPF in der
    Strato-Oberfläche pflegt, sollte die <a data-help="dns-cloudflare#cname">CNAME-Delegation</a> nutzen.</li>
</ul>
<h3 id="hosteurope">Host Europe (KIS)</h3>
<ul>
  <li>Bedient das KIS per Headless-Browser. Der TXT-Record <code>_acme-challenge.&lt;name&gt;</code> muss je Name bereits existieren (Wert beliebig).</li>
  <li><i>URL DNS-Bearbeitung</i>: im KIS unter Domainservices › Namensserver-/DNS-Einträge die URL einer Zone kopieren und den Domainnamen durch <code>{domain}</code> ersetzen.</li>
  <li><b>Derzeit eingeschränkt:</b> Das KIS-Login ist per reCAPTCHA geschützt und blockiert die Automatisierung. Stattdessen
    <a data-help="dns-manuell">Manuell</a> oder CNAME-Delegation verwenden.</li>
</ul>
<p>Strato und Host Europe setzen Namen nacheinander (setzen → prüfen → entfernen), damit <code>example.de</code> und <code>*.example.de</code>
sich nicht gegenseitig überschreiben.</p>
<h3 id="lego">Andere Provider (lego)</h3>
<ol>
  <li>Kontotyp <i>Anderer Provider</i> wählen und den Provider aus der Liste suchen (z. B. <code>hetzner</code>, <code>inwx</code>, <code>ionos</code>,
    <code>netcup</code>, <code>dnsupdate</code> für RFC2136).</li>
  <li>Das Formular zeigt die benötigten Variablen und einen Link zur Anbieter-Doku. Zugangsdaten eintragen und speichern.</li>
</ol>`,
},

// ================================================================ Zielsysteme
{
  id: 'systeme', group: 'Zielsysteme', title: 'Zielsysteme – Überblick',
  body: `
<table>
  <tr><th>Typ</th><th>Verbindung</th><th>Kontrolle nach dem Deploy</th></tr>
  <tr><td><a data-help="sophos">Sophos Firewall</a></td><td>XML-API (HTTPS, Port 4444)</td><td>Seriennummer, Verwendungen in WAF/Portalen</td></tr>
  <tr><td><a data-help="windows">Windows / IIS (Push)</a></td><td>OpenSSH + PowerShell</td><td>Thumbprint jedes Bindings</td></tr>
  <tr><td><a data-help="windows-pull">Windows / IIS (Pull-Agent)</a></td><td>Agent holt per HTTPS ab</td><td>Agent meldet Thumbprint und Bindings</td></tr>
  <tr><td><a data-help="linux">Linux (SFTP)</a></td><td>SSH/SFTP</td><td>Dateigröße, optional Befehl</td></tr>
  <tr><td><a data-help="smb">Windows-Freigabe (SMB)</a></td><td>SMB 2/3</td><td>Datei wird zurückgelesen (SHA-256)</td></tr>
</table>
<h3 id="anlegen">Zielsystem anlegen</h3>
<ol>
  <li>Zielsysteme › <i>Neu</i>, Typ wählen, Verbindungsdaten eintragen.</li>
  <li><i>Speichern &amp; testen</i> prüft Anmeldung und Erreichbarkeit.</li>
  <li>Danach im Zertifikat über <b>+ Ziel</b> zuordnen.</li>
</ol>
<p>Passwörter und Schlüssel werden verschlüsselt gespeichert und in der Oberfläche maskiert (<code>********</code>). Ein maskiertes Feld
unverändert lassen, um den gespeicherten Wert zu behalten. Ein Zielsystem mit Zuordnungen kann nicht gelöscht und nicht im Typ geändert werden.</p>`,
},
{
  id: 'sophos', group: 'Zielsysteme', title: 'Sophos Firewall (XGS/SFOS)',
  body: `
<h3 id="einrichtung">Einrichtung</h3>
<ol>
  <li>Auf der Firewall: <i>Sicherung &amp; Firmware › API</i> › API-Konfiguration aktivieren und die IP des CertManager-Hosts erlauben.</li>
  <li>Eigenen Admin für die API anlegen. Das Profil braucht Lese- und Schreibrecht auf <b>Zertifikate</b>, <b>Regeln und Richtlinien</b>
    (WAF-Regeln), <b>Administration</b> (Admin-/User-Portal) sowie – falls dort verwendet – <b>E-Mail</b> und <b>VPN</b>.</li>
  <li>In CertManager ein Zielsystem <i>Sophos Firewall</i> anlegen (Port 4444) und testen.</li>
  <li>Im Zertifikat <b>+ Ziel</b> › Sophos wählen und einen <b>Basisname</b> vergeben (max. 36 Zeichen, z. B. <code>LE_wildcard_example_de</code>).</li>
  <li><b>Vor dem ersten Deploy</b> <i>Firewall prüfen</i> klicken und die Übersicht kontrollieren. Ein Backup der Firewall-Konfiguration vorher ist empfehlenswert.</li>
</ol>

<h3 id="zeitstempel">Warum ein Zeitstempel im Namen?</h3>
<p>SFOS kann ein Zertifikat, das gerade verwendet wird (WAF-Regel, Admin-/User-Portal, SMTP-TLS, SSL-VPN), nicht ersetzen.
CertManager legt deshalb jede Erneuerung als <b>neues</b> Zertifikat <code>&lt;Basisname&gt;_JJJJMMTT-HHMM</code> an
(Ausstellungszeitpunkt UTC), stellt alle Verwendungen um und löscht danach den Vorgänger.</p>

<h3 id="ablauf">Ablauf eines Deploys</h3>
<ol>
  <li>Zwischenzertifikat als CA hochladen (falls noch nicht vorhanden).</li>
  <li>Neues Zertifikat anlegen und Seriennummer kontrollieren. Der Name ist je Zertifikat fest – ein wiederholter Deploy legt nichts doppelt an.</li>
  <li>In allen <i>Entitäten mit Zertifikatsbezug</i> jede Referenz auf den Basisnamen oder einen älteren Zeitstempel-Namen auf das neue Zertifikat umstellen.
    Betroffene Firewall-Regelgruppen werden danach wiederhergestellt.</li>
  <li><b>Kontrolle:</b> Firewall erneut auslesen – jede vorher gefundene Stelle muss auf das neue Zertifikat zeigen, sonst Fehler.</li>
  <li>Vorgänger löschen. Wird ein Vorgänger noch irgendwo verwendet, lehnt SFOS das ab und der Deploy endet mit Fehler und Mail –
    so wird keine Stelle übersehen, an der später das alte Zertifikat abläuft.</li>
</ol>

<h3 id="optionen">Optionen am Ziel</h3>
<table>
  <tr><th>Feld</th><th>Bedeutung</th></tr>
  <tr><td>Basisname auf der Firewall</td><td>Erlaubt: A–Z a–z 0–9 _ @ . - (mit Zeitstempel max. 36 Zeichen).</td></tr>
  <tr><td>Namensschema</td><td><i>Mit Zeitstempel</i> (empfohlen) oder <i>Fester Name</i> – Letzteres ersetzt das Zertifikat unter gleichem Namen
    und funktioniert nur, wenn es nirgends verwendet wird. Bisher fest benannte Zertifikate werden beim ersten Lauf mit Zeitstempel automatisch abgelöst.</td></tr>
  <tr><td>Vorgänger löschen</td><td>Standard an. Aus: alte Zertifikate bleiben liegen und werden in der Übersicht angezeigt.</td></tr>
  <tr><td>Zwischenzertifikat als CA hochladen</td><td>Nötig, damit die WAF die vollständige Kette ausliefert.</td></tr>
</table>

<h3 id="entitaeten">Entitäten mit Zertifikatsbezug (am Zielsystem)</h3>
<table>
  <tr><th>Entität</th><th>Bedeutung</th></tr>
  <tr><td><code>FirewallRule</code></td><td>WAF-Regeln (Zertifikat und Hostnamen der Regel)</td></tr>
  <tr><td><code>AdminSettings</code></td><td>Admin-Konsole, User-Portal, Captive Portal</td></tr>
  <tr><td><code>EmailConfiguration</code></td><td>SMTP-TLS-Zertifikat (Mail)</td></tr>
  <tr><td><code>SSLTunnelAccessSettings</code></td><td>Serverzertifikat SSL-VPN</td></tr>
</table>
<p>Weitere Entitäten der XML-API können ergänzt werden (durch Leerzeichen getrennt). Durchsucht werden alle Felder, deren Name „Cert“ enthält.
Unbekannte Entitäten werden mit Hinweis im Job-Log übersprungen.</p>

<h3 id="uebersicht">Übersicht der Verwendungen</h3>
<p>Am Zertifikat zeigt jedes Sophos-Ziel eine Tabelle (Stand des letzten Deploys, auch nach Fehlern):</p>
<table>
  <tr><th>Spalte</th><th>Inhalt</th></tr>
  <tr><td>Status</td><td><span class="badge ok">korrekt</span> zeigt auf das aktuelle Zertifikat ·
    <span class="badge warn">nicht abgedeckt</span> mindestens ein Hostname passt nicht ·
    <span class="badge err">altes Zertifikat</span> zeigt noch auf einen Vorgänger</td></tr>
  <tr><td>Verwendet in</td><td>Name der WAF-Regel bzw. Admin-/User-Portal, Mail, SSL-VPN</td></tr>
  <tr><td>Hostnamen</td><td>In der WAF-Regel eingetragene Domains; <b>rot</b> = vom Zertifikat nicht abgedeckt
    (siehe <a data-help="wildcard">Wildcards</a>)</td></tr>
  <tr><td>Zertifikat</td><td>vorher → nachher</td></tr>
</table>
<p>Aufklappbar darunter: WAF-Regeln mit <b>anderem</b> Zertifikat, deren Hostnamen dieses Zertifikat vollständig abdecken würde –
nützlich beim Umstieg auf ein Wildcard. <b>Firewall prüfen</b> liest den aktuellen Stand live und ändert nichts.</p>

<h3 id="fehler">Fehlerbilder</h3>
<table>
  <tr><th>Meldung</th><th>Ursache / Abhilfe</th></tr>
  <tr><td>Vorgänger … sind noch in Verwendung</td><td>Das alte Zertifikat wird an einer Stelle genutzt, die nicht durchsucht wurde. Auf der Firewall umstellen
    oder die Entität am Zielsystem ergänzen, dann erneut deployen.</td></tr>
  <tr><td>nicht alle Verwendungen umgestellt / nach dem Tausch nicht auf neuem Zertifikat</td><td>SFOS hat die Änderung abgelehnt oder nicht übernommen.
    Details im Job-Log; Rechte des API-Admins prüfen.</td></tr>
  <tr><td>Upload fehlgeschlagen … in Verwendung</td><td>Nur bei <i>Fester Name</i>: auf <i>Mit Zeitstempel</i> umstellen.</td></tr>
  <tr><td>Anmeldung an der API fehlgeschlagen / IP nicht erlaubt</td><td>Benutzer/Passwort bzw. erlaubte IP unter <i>Sicherung &amp; Firmware › API</i> prüfen.</td></tr>
  <tr><td>TLS-Fehler</td><td>Die Firewall nutzt ein selbstsigniertes Admin-Zertifikat: <i>TLS-Zertifikat der Firewall prüfen</i> am Zielsystem abschalten.</td></tr>
  <tr><td>Hostname prüfen</td><td>Ein Hostname der WAF-Regel fehlt im Zertifikat – Domain ins Zertifikat aufnehmen.</td></tr>
</table>`,
},
{
  id: 'windows', group: 'Zielsysteme', title: 'Windows / IIS (Push per OpenSSH)',
  body: `
<h3 id="voraussetzungen">Einmalig auf dem Server</h3>
<p>PowerShell als Administrator:</p>
<pre>Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Set-Service sshd -StartupType Automatic; Start-Service sshd
New-NetFirewallRule -Name sshd-certmanager -DisplayName 'OpenSSH (CertManager)' -Protocol TCP -LocalPort 22 -RemoteAddress &lt;IP-CertManager&gt; -Action Allow</pre>
<p>Der Benutzer muss lokaler Administrator sein. Schlüssel-Login (empfohlen): öffentlichen Schlüssel in
<code>C:\\ProgramData\\ssh\\administrators_authorized_keys</code> eintragen und Rechte setzen:</p>
<pre>icacls C:\\ProgramData\\ssh\\administrators_authorized_keys /inheritance:r /grant "*S-1-5-32-544:F" /grant "SYSTEM:F"</pre>
<p>Der Hostkey wird beim ersten Verbinden gespeichert (Trust on first use). Ändert er sich, bricht der Deploy ab – Feld <i>Gepinnter Hostkey</i>
leeren, um den neuen Schlüssel zu akzeptieren.</p>

<h3 id="ablauf">Ablauf eines Deploys</h3>
<ol>
  <li>PFX und Skript per SFTP ins Arbeitsverzeichnis (Standard <code>C:\\ProgramData\\CertManager</code>).</li>
  <li>Import nach <code>LocalMachine\\My</code>, Zwischenzertifikate nach <code>CA</code>.</li>
  <li>IIS-Bindings umstellen, danach Kontrolle, dass jedes Binding den neuen Thumbprint trägt. Das PFX wird gelöscht.</li>
</ol>

<h3 id="optionen">Optionen am Ziel</h3>
<table>
  <tr><th>Feld</th><th>Bedeutung</th></tr>
  <tr><td>IIS-Bindings: Automatisch</td><td>Alle HTTPS-Bindings, deren Hostname zu den Zertifikatsnamen passt (inkl. Wildcard), plus alle Bindings, die ein Vorgänger-Zertifikat nutzen.</td></tr>
  <tr><td>IIS-Bindings: Explizit</td><td>Zeilen <code>Site|Hostname|Port|IP</code>, z. B. <code>Default Web Site|www.example.de|443</code>. Fehlende Bindings werden mit SNI angelegt; leerer Hostname = IP-Binding.</td></tr>
  <tr><td>IIS-Bindings: Nur importieren</td><td>Kein IIS – z. B. für Exchange oder RDP, kombiniert mit <i>Zusätzliches PowerShell</i>.</td></tr>
  <tr><td>Alte Zertifikate entfernen</td><td>Löscht Vorgänger aus dem Speicher, sofern sie nicht mehr gebunden sind.</td></tr>
  <tr><td>Privaten Schlüssel exportierbar</td><td>Standard aus.</td></tr>
  <tr><td>Anzeigename</td><td>Friendly Name im Zertifikatsspeicher, <code>{date}</code> = Datum.</td></tr>
  <tr><td>PFX-Verschlüsselung</td><td><i>3DES/SHA1</i> (Standard, ab Server 2012 R2) oder <i>AES-256</i> (ab Server 2019). Server 2016 kann AES-PFX nicht lesen.</td></tr>
  <tr><td>Zusätzliches PowerShell</td><td>Läuft nach dem Import, Variablen <code>$Thumbprint</code> und <code>$OldThumbprints</code>.</td></tr>
</table>
<h3 id="beispiele">Beispiele für „Zusätzliches PowerShell“</h3>
<p>RDP-Zertifikat:</p>
<pre>Set-WmiInstance -Path (Get-WmiObject -Class Win32_TSGeneralSetting -Namespace root\\cimv2\\terminalservices -Filter "TerminalName='RDP-tcp'").__path -Arguments @{SSLCertificateSHA1Hash=$Thumbprint}</pre>
<p>Exchange (Snap-In laden, dann Dienste zuweisen):</p>
<pre>Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn
Enable-ExchangeCertificate -Thumbprint $Thumbprint -Services IIS,SMTP -Force</pre>`,
},
{
  id: 'windows-pull', group: 'Zielsysteme', title: 'Windows / IIS (Pull-Agent)',
  body: `
<p>Für Server ohne eingehende Verbindung (DMZ, Kundennetz): Ein PowerShell-Agent holt das Zertifikat selbst per HTTPS ab.</p>
<h3 id="voraussetzungen">Voraussetzungen</h3>
<ul>
  <li>CertManager ist vom Server per HTTPS erreichbar und die <a data-help="einstellungen#agent">Öffentliche URL</a> ist eingetragen.</li>
  <li>Windows Server 2016–2025, Anmeldung als lokaler Administrator.</li>
</ul>
<h3 id="installation">Installation</h3>
<ol>
  <li>Zielsystem vom Typ <i>Windows / IIS (Pull-Agent)</i> anlegen und im Zertifikat zuordnen. Nach dem Speichern öffnet sich die Installationsanleitung
    (später jederzeit über <b>Installation</b> am Ziel).</li>
  <li>Verbindung testen: <code>Invoke-RestMethod &lt;URL&gt;/healthz</code> muss <code>ok : True</code> liefern.</li>
  <li>Agent-Skript herunterladen und auf den Server kopieren. Es enthält einen persönlichen Zugangsschlüssel – wie ein Passwort behandeln.</li>
  <li>Als Administrator ausführen: <code>powershell -ExecutionPolicy Bypass -File .\\certmanager-agent-&lt;Name&gt;.ps1 -Install</code></li>
</ol>
<p>Der Agent läuft als geplante Aufgabe (SYSTEM) alle 6 Stunden und beim Systemstart, prüft Thumbprint und Bindings, holt bei Bedarf das PFX und
meldet das Ergebnis zurück. Log: <code>C:\\ProgramData\\CertManager\\agent-*.log</code>. Entfernen mit <code>-Uninstall</code>.</p>
<h3 id="token">Token</h3>
<p><b>Token neu</b> macht das installierte Skript ungültig (z. B. wenn es in falsche Hände geraten ist). Danach das Skript neu herunterladen und installieren.</p>
<h3 id="ueberwachung">Überwachung</h3>
<p>Meldet sich ein Agent länger als <i>Warnung, wenn Agent X Tage still ist</i> (Standard 3 Tage) nicht, kommt eine Mail.</p>
<div class="hint">Steht die CA auf <b>Staging</b>, das Ziel zum Testen auf <i>Nur importieren</i> stellen – sonst werden passende IIS-Bindings auf ein nicht
vertrauenswürdiges Zertifikat umgestellt.</div>`,
},
{
  id: 'linux', group: 'Zielsysteme', title: 'Linux (SFTP)',
  body: `
<p>Schreibt Zertifikatsdateien per SFTP und führt optional einen Befehl aus (z. B. Reload des Webservers).</p>
<h3 id="dateien">Dateien</h3>
<table>
  <tr><th>Feld</th><th>Inhalt</th></tr>
  <tr><td>Zielpfad</td><td>Basisverzeichnis, z. B. <code>/etc/ssl/{domain}</code></td></tr>
  <tr><td>Fullchain</td><td>Zertifikat + Zwischenzertifikate (nginx <code>ssl_certificate</code>)</td></tr>
  <tr><td>Private Key</td><td>Schlüssel (nginx <code>ssl_certificate_key</code>)</td></tr>
  <tr><td>Zertifikat (nur Leaf), Kette</td><td>einzeln, z. B. für Apache-Altkonfigurationen</td></tr>
  <tr><td>Key+Fullchain</td><td>kombinierte Datei, z. B. HAProxy</td></tr>
  <tr><td>PFX</td><td>optional mit Passwort</td></tr>
</table>
<ul>
  <li>Dateinamen relativ zum Zielpfad oder absolut. Leeres Feld = Datei wird nicht geschrieben. Das Formular zeigt eine Vorschau aller Pfade.</li>
  <li>Platzhalter: <code>{name}</code> = Zertifikatsname, <code>{domain}</code> = erste Domain (<code>*</code> wird zu <code>wildcard</code>).</li>
  <li>Rechte: Standard <code>0644</code> für Zertifikate, <code>0600</code> für Schlüssel/PFX. Optional <code>chown</code> (z. B. <code>root:ssl-cert</code>).</li>
  <li>Dateien werden atomar ersetzt (temporäre Datei + Umbenennen) und nach dem Schreiben geprüft.</li>
</ul>
<h3 id="befehl">Befehl danach</h3>
<p>Beispiele: <code>sudo systemctl reload nginx</code> · <code>docker restart mailcowdockerized-postfix-mailcow-1</code>.
Für <code>sudo</code> ohne Root-Login eine eng gefasste sudoers-Regel anlegen:</p>
<pre># /etc/sudoers.d/certmanager
certdeploy ALL=(root) NOPASSWD: /usr/bin/systemctl reload nginx</pre>
<p>Hostkeys werden beim ersten Verbinden gespeichert; bei Änderung bricht der Deploy mit Hinweis ab.</p>`,
},
{
  id: 'smb', group: 'Zielsysteme', title: 'Windows-Freigabe (SMB)',
  body: `
<p>Legt das Zertifikat als <b>eine Datei</b> im gewählten Format auf einer Windows-/SMB-Freigabe ab – z. B. für Anwendungen, die ihr Zertifikat aus einem
Ordner lesen. Für mehrere Formate je Format ein eigenes Ziel anlegen.</p>
<h3 id="formate">Formate</h3>
<table>
  <tr><th>Format</th><th>Hinweis</th></tr>
  <tr><td>PEM fullchain / nur Zertifikat / nur Kette</td><td>ohne privaten Schlüssel</td></tr>
  <tr><td>PEM privater Schlüssel, PEM Schlüssel+Kette</td><td>mit privatem Schlüssel</td></tr>
  <tr><td>PFX / PKCS#12</td><td>Passwort optional, 3DES/SHA1 oder AES-256</td></tr>
  <tr><td>Java KeyStore (JKS)</td><td>Keystore-Passwort mind. 6 Zeichen, optional eigenes Schlüssel-Passwort, frei wählbarer Alias (manche Anwendungen erwarten z. B. <code>tomcat</code>)</td></tr>
</table>
<h3 id="einrichtung">Einrichtung</h3>
<ul>
  <li>Freigabe nur mit Namen angeben (z. B. <code>Zertifikate</code> oder <code>D$</code>), ohne <code>\\\\server\\</code>.</li>
  <li>Eigenes Dienstkonto mit Schreibrecht nur auf den Zielordner verwenden; Dateien mit Schlüssel per NTFS-Rechten schützen.</li>
  <li>Ordner und Dateiname frei wählbar (Platzhalter <code>{name}</code>, <code>{domain}</code>), fehlende Ordner werden angelegt. Das Formular zeigt den vollständigen UNC-Pfad.</li>
  <li>Die Datei wird atomar ersetzt und danach zurückgelesen und per SHA-256 verglichen.</li>
</ul>
<div class="hint">Über SMB können keine Befehle ausgeführt werden – ein Neustart der Anwendung muss anderweitig erfolgen (z. B. geplante Aufgabe auf dem Server).</div>`,
},

// ================================================================ Betrieb
{
  id: 'jobs', group: 'Betrieb', title: 'Jobs & Protokolle',
  body: `
<p>Jede Ausstellung und jeder Deploy ist ein Job. Die Liste zeigt die letzten 100 Jobs; ein Klick öffnet das vollständige Protokoll,
das sich bei laufenden Jobs live aktualisiert.</p>
<table>
  <tr><th>Status</th><th>Bedeutung</th></tr>
  <tr><td>wartend</td><td>In der Warteschlange. Jobs laufen nacheinander.</td></tr>
  <tr><td>läuft</td><td>Wird gerade ausgeführt.</td></tr>
  <tr><td>ok</td><td>Erfolgreich abgeschlossen.</td></tr>
  <tr><td>fehler</td><td>Fehlgeschlagen – letzte Zeile des Protokolls enthält die Ursache. Eine Mail wurde verschickt.</td></tr>
  <tr><td>abgebrochen</td><td>Durch Neustart des Containers unterbrochen; wird nach der Wiederholungszeit automatisch neu eingeplant.</td></tr>
</table>
<p><i>Auslöser</i> zeigt, woher der Job kam: manuell, Zeitplan oder nach Ausstellung. Ein Job wird nicht doppelt eingeplant, solange der
gleiche Job wartet oder läuft. Abgeschlossene Jobs werden nach 90 Tagen gelöscht.</p>`,
},
{
  id: 'benachrichtigungen', group: 'Betrieb', title: 'E-Mail-Benachrichtigungen',
  body: `
<p>Voraussetzung: SMTP in den <a data-help="einstellungen#mail">Einstellungen</a> eingerichtet und mit <i>Testmail senden</i> geprüft.</p>
<table>
  <tr><th>Anlass</th><th>Häufigkeit</th></tr>
  <tr><td>Ausstellung oder Deploy fehlgeschlagen (mit Protokollauszug)</td><td>höchstens alle 12 h je Zertifikat bzw. Ziel</td></tr>
  <tr><td>Zertifikat läuft in weniger als 14 Tagen ab</td><td>täglich</td></tr>
  <tr><td>Pull-Agent meldet sich nicht</td><td>täglich</td></tr>
  <tr><td>Manuelles DNS: TXT-Record setzen</td><td>je Name und Erneuerung</td></tr>
  <tr><td>Erfolgreiche Erneuerung</td><td>nur wenn <i>Auch bei erfolgreicher Erneuerung benachrichtigen</i> aktiv ist</td></tr>
</table>`,
},
{
  id: 'einstellungen', group: 'Betrieb', title: 'Einstellungen',
  body: `
<h3 id="acme">ACME / Let's Encrypt</h3>
<table>
  <tr><th>Feld</th><th>Bedeutung</th></tr>
  <tr><td>E-Mail für Let's Encrypt</td><td>Konto bei Let's Encrypt, Pflichtfeld.</td></tr>
  <tr><td>CA</td><td>Produktion, Staging (Test) oder eigene ACME-URL.</td></tr>
  <tr><td>Erneuern, wenn weniger als X Tage gültig</td><td>Standard 30.</td></tr>
  <tr><td>DNS-Resolver für Prüfungen</td><td><code>host:port</code>, kommagetrennt. Standard <code>1.1.1.1:53,9.9.9.9:53</code>.</td></tr>
</table>
<h3 id="zeitplan">Zeitplan</h3>
<table>
  <tr><th>Feld</th><th>Standard</th></tr>
  <tr><td>Prüfintervall</td><td>60 Minuten (mindestens 5)</td></tr>
  <tr><td>Neuversuch Ausstellung nach Fehler</td><td>6 Stunden</td></tr>
  <tr><td>Neuversuch Deploy nach Fehler</td><td>60 Minuten</td></tr>
</table>
<h3 id="agent">Pull-Agent</h3>
<table>
  <tr><th>Feld</th><th>Bedeutung</th></tr>
  <tr><td>Öffentliche URL</td><td>Adresse, unter der Agents CertManager erreichen, z. B. <code>https://certs.example.de</code>. Wird ins Agent-Skript eingetragen.</td></tr>
  <tr><td>Warnung, wenn Agent X Tage still ist</td><td>Standard 3.</td></tr>
</table>
<h3 id="mail">E-Mail</h3>
<p>SMTP-Server, Port, Verschlüsselung (STARTTLS, SSL/TLS, keine), Benutzer, Passwort, Absender und Empfänger. <i>Testmail senden</i> verschickt
eine Probe an den Empfänger. → <a data-help="benachrichtigungen">Benachrichtigungen</a></p>
<h3 id="branding">Erscheinungsbild</h3>
<table>
  <tr><th>Feld</th><th>Wirkung</th></tr>
  <tr><td>App-Name</td><td>Kopfzeile, Browser-Tab, Betreff der Mails.</td></tr>
  <tr><td>Firmenname</td><td>Unter dem App-Namen und in der Mail-Signatur.</td></tr>
  <tr><td>Akzentfarbe</td><td>Schaltflächen und Navigation; die Schriftfarbe darauf wird automatisch gewählt.</td></tr>
  <tr><td>Logo</td><td>PNG, SVG, JPEG oder WebP bis 500 KB.</td></tr>
  <tr><td>Favicon</td><td>Quadratisch, ideal 512×512, bis 100 KB. Leer = Logo.</td></tr>
  <tr><td>Support-Kontakt</td><td>Auf der Login-Seite, in der Seitenleiste und in Mails.</td></tr>
</table>
<p>Änderungen am Erscheinungsbild werden als Vorschau angezeigt und erst mit <i>Speichern</i> übernommen. Das Erscheinungsbild ist ohne Anmeldung
sichtbar (Login-Seite) – dort keine vertraulichen Angaben eintragen.</p>`,
},
{
  id: 'update', group: 'Betrieb', title: 'System & Updates',
  body: `
<p>Unter <i>System &amp; Updates</i> (Seitenleiste bzw. <i>Mehr</i>) wird der CertManager aktualisiert, gesichert und bei Bedarf auf ein
Backup zurückgesetzt. Die Aktionen führt ein eigener kleiner <b>Updater-Container</b> aus; dieselben Aktionen gibt es auf dem Docker-Host
als Skript <code>./cm.sh</code>.</p>

<h3 id="einrichtung">Einrichtung</h3>
<p>Der Updater ist in der <code>docker-compose.yml</code> enthalten und startet mit:</p>
<pre>cd ~/cert-manager          # Projektordner mit docker-compose.yml
docker compose up -d --build</pre>
<ul>
  <li><code>docker compose</code> immer <b>im Projektordner</b> aufrufen: der Ordner wird unter demselben Pfad in den Updater eingebunden,
    damit er dasselbe Compose-Projekt steuert.</li>
  <li>Der Projektordner muss ein <code>git clone</code> des Repositorys sein, mit Upstream-Branch (meist <code>main</code>).</li>
  <li>Läuft der Updater nicht, zeigt die Seite einen Hinweis. Alles funktioniert dann weiterhin über die Konsole.</li>
</ul>

<h3 id="repository">Zugang zum Repository</h3>
<p>Ein öffentliches Repository per HTTPS braucht nichts weiter. Für ein <b>privates</b> Repository einen Deploy Key (nur Lesen) anlegen:</p>
<pre>./cm.sh setup-key</pre>
<ol>
  <li>Der Befehl erzeugt einen Schlüssel unter <code>.updater/ssh/</code> und gibt den öffentlichen Teil aus.</li>
  <li>Bei GitHub unter <i>Repository › Settings › Deploy keys › Add deploy key</i> eintragen, <i>Allow write access</i> nicht anhaken.</li>
  <li>Falls das Repository per HTTPS geklont wurde, auf SSH umstellen – der Befehl wird mit ausgegeben
    (<code>git remote set-url origin git@github.com:…</code>).</li>
  <li>Auf der Seite <i>Auf Updates prüfen</i>. Bei Fehlern steht die Meldung von git direkt auf der Seite.</li>
</ol>

<h3 id="ablauf">Ablauf eines Updates</h3>
<ol>
  <li><b>Prüfen:</b> <code>git fetch</code>, Anzeige der neuen Änderungen. Automatisch alle 6 Stunden und nach jeder Aktion.</li>
  <li><b>Backup:</b> komplettes Backup wie unten beschrieben. Schlägt es fehl, wird nichts verändert.</li>
  <li><b>Neue Version holen und bauen</b> (<code>git merge --ff-only</code>, <code>docker compose build</code>). Der laufende CertManager
    arbeitet währenddessen weiter. Schlägt der Build fehl, wird der Code zurückgesetzt – es ändert sich nichts.</li>
  <li><b>Umschalten:</b> Container mit der neuen Version starten (ca. 10–30 Sekunden nicht erreichbar).</li>
  <li><b>Kontrolle:</b> bis zu 3 Minuten auf <code>/healthz</code> warten. Antwortet die neue Version nicht, wird das Backup von Schritt 2
    <b>automatisch eingespielt</b> – Code, Image und Daten sind dann wieder auf dem Stand vor dem Update.</li>
</ol>
<p>Abgebrochen wird vorher, wenn im Projektordner lokale Änderungen an versionierten Dateien liegen oder lokale Commits existieren, die nicht im
Repository sind. Laufen gerade Ausstellungen oder Verteilungen, fragt die Oberfläche nach; unterbrochene Aufträge werden nach dem Neustart
wiederholt.</p>
<p>Nach dem Neustart lädt die Seite automatisch neu und zeigt die neue Version.</p>

<h3 id="backup">Was wird gesichert?</h3>
<table>
  <tr><th>Inhalt</th><th>Zweck</th></tr>
  <tr><td>Daten-Volume <code>/data</code></td><td>Datenbank, Zertifikate und Schlüssel, ACME-Konto, <code>secret.key</code></td></tr>
  <tr><td><code>.env</code></td><td>Admin-Login und <code>CM_SECRET_KEY</code> – ohne den passenden Schlüssel sind gespeicherte Zugangsdaten nicht lesbar</td></tr>
  <tr><td><code>docker-compose.yml</code></td><td>zur Nachvollziehbarkeit</td></tr>
  <tr><td>Docker-Image</td><td>Wiederherstellung ohne Neubau und ohne Internet (abschaltbar mit <code>CM_BACKUP_IMAGE=false</code>)</td></tr>
  <tr><td>Commit</td><td>Code-Stand, auf den bei der Wiederherstellung zurückgesetzt wird</td></tr>
</table>
<ul>
  <li>Ablage: <code>backups/</code> im Projektordner auf dem Docker-Host (änderbar mit <code>CM_BACKUP_DIR</code>; liegt der Ordner außerhalb des Projektordners, muss er unter demselben Pfad auch in den Dienst <code>updater</code> eingebunden werden), eine Datei
    <code>cm-JJJJMMTT-HHMMSS-&lt;commit&gt;.tar</code> je Backup, nur für den Besitzer lesbar.</li>
  <li>Für eine konsistente Datenbank wird der CertManager während der Datensicherung <b>einige Sekunden angehalten</b>.</li>
  <li>Aufbewahrt werden die letzten <code>CM_BACKUP_KEEP</code> Backups (Standard 5, <code>0</code> = unbegrenzt).</li>
  <li>Die Backups enthalten private Schlüssel und Zugangsdaten. Wer sie zusätzlich extern sichert, sollte sie verschlüsselt ablegen.</li>
</ul>

<h3 id="wiederherstellung">Wiederherstellung</h3>
<p><i>Wiederherstellen</i> am Backup setzt alles auf dessen Stand: Daten-Volume, <code>.env</code>, Image und Code-Stand (<code>git reset</code>
auf den Commit des Backups, nur ohne lokale Änderungen). Vorher wird automatisch ein <b>Sicherheits-Backup</b> des aktuellen Stands erstellt –
eine Wiederherstellung lässt sich damit selbst wieder rückgängig machen.</p>
<ul>
  <li>Die bisherige <code>.env</code> bleibt als <code>.env.vor-wiederherstellung-…</code> im Projektordner liegen.</li>
  <li>Nach dem Zurücksetzen zeigt <i>Auf Updates prüfen</i> die neueren Änderungen wieder an; ein Update holt sie zurück.</li>
  <li>Zertifikate, die nach dem Backup ausgestellt wurden, fehlen danach im CertManager. Sie bleiben auf den Zielsystemen gültig und werden bei der
    nächsten Erneuerung ersetzt.</li>
</ul>

<h3 id="konsole">Konsole (ohne Oberfläche)</h3>
<table>
  <tr><th>Befehl</th><th>Wirkung</th></tr>
  <tr><td><code>./cm.sh status</code></td><td>Code-Stand, Container, Backups, verfügbare Updates</td></tr>
  <tr><td><code>./cm.sh update</code></td><td>Update wie oben, <code>--force</code> baut auch ohne neue Änderungen neu</td></tr>
  <tr><td><code>./cm.sh backup "Notiz"</code></td><td>Backup erstellen</td></tr>
  <tr><td><code>./cm.sh list</code></td><td>Backups anzeigen</td></tr>
  <tr><td><code>./cm.sh restore cm-…</code></td><td>Backup einspielen</td></tr>
  <tr><td><code>./cm.sh delete cm-…</code></td><td>Backup löschen</td></tr>
</table>
<p>Das Skript braucht Docker-Rechte (<code>sudo</code> oder Gruppe <code>docker</code>). Es läuft auch, wenn die Oberfläche nicht startet –
der Weg zurück nach einem missglückten Update.</p>

<h3 id="fehler">Fehlerbilder</h3>
<table>
  <tr><th>Meldung</th><th>Vorgehen</th></tr>
  <tr><td>Updater-Container läuft nicht</td><td><code>docker compose up -d --build updater</code> im Projektordner, Log: <code>docker logs certmanager-updater</code></td></tr>
  <tr><td>Repository nicht erreichbar / git fetch fehlgeschlagen</td><td>Netzwerk, URL (<code>git remote -v</code>) und Deploy Key prüfen → <a data-help="update#repository">Zugang</a></td></tr>
  <tr><td>Kein Upstream</td><td><code>git branch -u origin/main</code></td></tr>
  <tr><td>Lokale Änderungen im Repository</td><td><code>git status</code>; eigene Anpassungen sichern und mit <code>git stash</code> oder <code>git checkout -- &lt;Datei&gt;</code> entfernen</td></tr>
  <tr><td>Zu wenig freier Speicher</td><td>Mindestens 500 MB nötig; alte Backups löschen oder <code>CM_BACKUP_KEEP</code> senken</td></tr>
  <tr><td>Update fehlgeschlagen, Stand wiederhergestellt</td><td>Protokoll auf der Seite lesen (enthält die letzten Container-Logs). Der alte Stand läuft weiter.</td></tr>
</table>`,
},
{
  id: 'sicherheit', group: 'Betrieb', title: 'Sicherheit & Datensicherung',
  body: `
<ul>
  <li>Alle Zugangsdaten (DNS, Zielsysteme, SMTP) liegen verschlüsselt in der Datenbank im Volume <code>/data</code>. Der Schlüssel ist
    <code>CM_SECRET_KEY</code> bzw. <code>/data/secret.key</code>.</li>
  <li><b>Datensicherung:</b> das komplette Volume <code>/data</code> sichern – inklusive Schlüssel, sonst sind die Zugangsdaten nach einer
    Wiederherstellung nicht mehr lesbar. Am einfachsten über <a data-help="update#backup">System &amp; Updates › Backups</a>; die Backup-Dateien
    zusätzlich extern ablegen.</li>
  <li>Der Updater-Container hat Zugriff auf den Docker-Socket und damit weitreichende Rechte auf dem Host. Er nimmt nur feste Aufträge
    (prüfen, Backup, Update, Wiederherstellung, Löschen) über das Daten-Volume entgegen; der CertManager selbst hat keinen Docker-Zugriff.
    Wer das nicht möchte, lässt den Dienst <code>updater</code> weg und nutzt <code>./cm.sh</code>.</li>
  <li>Die Anmeldung wird nach 10 Fehlversuchen für 15 Minuten gesperrt.</li>
  <li>Private Schlüssel erscheinen nie in Protokollen; Passwörter werden in der Oberfläche maskiert.</li>
  <li>Für den Produktivbetrieb CertManager nur per HTTPS (Reverse-Proxy) erreichbar machen und <code>CM_COOKIE_SECURE=true</code> setzen.</li>
  <li>API-Benutzer auf Zielsystemen mit den nötigsten Rechten anlegen und den Zugriff per IP einschränken.</li>
</ul>`,
},
{
  id: 'fehlersuche', group: 'Betrieb', title: 'Fehlersuche',
  body: `
<p>Erster Schritt immer: Fehlermeldung am Zertifikat bzw. Ziel lesen und das Protokoll des Jobs öffnen (<a data-help="jobs">Jobs</a>).</p>
<table>
  <tr><th>Problem</th><th>Vorgehen</th></tr>
  <tr><td>Ausstellung bricht mit Timeout bei der DNS-Prüfung ab</td><td>TXT-Record beim Anbieter prüfen; <i>Propagation-Timeout</i> am DNS-Konto erhöhen;
    bei geteilten Nameservern ggf. eigene Resolver eintragen. → <a data-help="dns#optionen">DNS-Optionen</a></td></tr>
  <tr><td>Rate-Limit von Let's Encrypt</td><td>Zu viele Ausstellungen derselben Domains. Mit Staging testen und einige Zeit warten.</td></tr>
  <tr><td>Manuelles DNS: Wert wird nicht erkannt</td><td>Nur den aktuell angezeigten Wert verwenden, alten Wert ersetzen (nicht ergänzen), TTL niedrig halten, 1–10 Minuten warten.</td></tr>
  <tr><td>Deploy: Verbindung abgelehnt / Timeout</td><td>Firewall-Regeln zwischen CertManager und Ziel prüfen; <i>Speichern &amp; testen</i> am Zielsystem.</td></tr>
  <tr><td>Deploy: Hostkey geändert</td><td>Server neu installiert? Feld <i>Gepinnter Hostkey</i> leeren und erneut deployen.</td></tr>
  <tr><td>Sophos: Zertifikat noch in Verwendung</td><td>→ <a data-help="sophos#fehler">Sophos – Fehlerbilder</a></td></tr>
  <tr><td>Browser meldet falsches Zertifikat</td><td>Ist das Ziel <i>aktuell</i>? Deckt das Zertifikat den Hostnamen ab (<a data-help="wildcard">Wildcards</a>)? Wurde die richtige CA (Produktion) verwendet?</td></tr>
  <tr><td>Keine Mails</td><td>SMTP-Einstellungen mit <i>Testmail</i> prüfen; Spam-Ordner.</td></tr>
  <tr><td>Update oder Backup schlägt fehl</td><td>→ <a data-help="update#fehler">System &amp; Updates – Fehlerbilder</a></td></tr>
  <tr><td>Pull-Agent meldet sich nicht</td><td>Geplante Aufgabe auf dem Server prüfen, Log unter <code>C:\\ProgramData\\CertManager</code>, Erreichbarkeit der öffentlichen URL.</td></tr>
</table>`,
},
];
