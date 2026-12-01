# Blog-Teaser für nurrobin.de

**Titel:** NurProxy 0.7: Subdomain mit HTTPS, ohne vier Stellen anzufassen

**Teaser (für die Übersicht):**

Ein neuer Dienst hieß bei mir lange: bei Cloudflare den DNS-Eintrag anlegen, per SSH auf den richtigen Server, nginx-Config schreiben, Zertifikat holen. Vier Stellen für eine Subdomain. NurProxy macht daraus ein Formular, und mit 0.7 sieht man im Dashboard auch endlich, was das System die ganze Zeit schon wusste.

**Text:**

Folgendes: Ich habe Dienste auf mehreren Servern laufen. Jedes Mal, wenn einer dazukommt, braucht er eine Subdomain, ein Zertifikat und einen Eintrag im Reverse Proxy auf der richtigen Maschine. Das ist nicht schwer, aber es sind vier Stellen, und an jeder kann ich mich vertippen.

NurProxy ist mein Werkzeug dafür. Ich trage Subdomain, Server und Port ein. Den DNS-Eintrag bei Cloudflare, das Let's-Encrypt-Zertifikat und die Proxy-Config auf dem Server erledigt es selbst. Auf jedem Server läuft dafür ein kleiner Agent, das Dashboard läuft an einer Stelle und behält das DNS-Token für sich. Läuft auf dem Server schon ein nginx oder Apache, verwaltet der Agent den mit und lässt meine alten vHosts in Ruhe. Bei mir sind das drei Server und 46 Domains.

Mit 0.7 gibt es eine eigene Seite für Zertifikate, ein Aktivitätsprotokoll, das man lesen kann, Zugriffsschutz pro Domain und Meldungen an ntfy, Discord oder Slack, wenn ein Backend nicht mehr antwortet. Dazu sei gesagt: Es kann bisher nur Cloudflare als DNS-Provider, und wer hinter CGNAT sitzt, muss auf den Tunnel in 0.8 warten.

[OFFEN: Robin, hier fehlt deine eigene Stelle: was dich an der alten Routine am meisten genervt hat oder der Moment, in dem du angefangen hast. Ohne dein Diktat schreibe ich das nicht.]

Der Code liegt auf GitHub unter MIT: https://github.com/NurRobin/NurProxy. Wer es erst ausprobieren will, ohne ein Token herzugeben: `make dev-sandbox` startet alles lokal im Testmodus.

[Link zum ausführlichen Artikel: […]]
