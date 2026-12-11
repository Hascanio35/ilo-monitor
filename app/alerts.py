"""Valutazione degli avvisi e invio delle email.

Due sorgenti, indipendenti fra loro:

  - le voci del log iLO, filtrate per gravita' e per categoria;
  - lo stato dei componenti (temperature, dischi, alimentatori,
    ventole, raggiungibilita'), che viene confrontato con l'ultima
    lettura in modo da avvisare al cambiamento e non a ogni raccolta.

L'invio e' immediato: l'email parte al termine della raccolta del
server che ha generato l'evento.
"""

from datetime import datetime, timedelta, timezone

import pymysql

try:
    from app.mailer import MailError, relay_active, send_mail
except ImportError:  # esecuzione diretta dalla cartella app/
    from mailer import MailError, relay_active, send_mail


ORDINE_GRAVITA = {"informational": 0, "warning": 1, "critical": 2}

# Parole che ricondurre una voce di log a una categoria. L'ordine
# conta: la prima categoria che trova corrispondenza vince, quindi le
# piu' specifiche stanno prima.
CATEGORIE = [
    ("storage", (
        "drive", "disk", "logical", "array", "raid", "smart storage",
        "controller", "ssd", "hdd", "backplane", "cache module",
    )),
    ("fans", ("fan", "ventola", "ventilation")),
    ("thermal", (
        "temperature", "thermal", "overheat", "inlet", "ambient",
        "cooling",
    )),
    ("power", (
        "power supply", "psu", "power", "voltage", "battery",
        "redundancy", "watt",
    )),
    ("memory", ("dimm", "memory", "ecc", "correctable")),
    ("cpu", ("processor", "cpu", "socket")),
    ("network", (
        "nic", "network", "ethernet", "link down", "link up", "port",
    )),
]


def now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def categoria_evento(message, message_id=None):
    """Categoria di una voce di log, 'other' se nessuna corrisponde."""
    testo = f"{message or ''} {message_id or ''}".lower()
    for nome, parole in CATEGORIE:
        if any(parola in testo for parola in parole):
            return nome
    return "other"


def gravita_sufficiente(severity, minima):
    """Vero se la gravita' dell'evento raggiunge la soglia impostata."""
    livello = ORDINE_GRAVITA.get(str(severity or "").strip().lower(), 0)
    soglia = ORDINE_GRAVITA.get(str(minima or "critical").strip().lower(), 2)
    return livello >= soglia


def regola_per_server(cur, server_id):
    """Regola di avviso del server, creata con i valori predefiniti
    se non esiste ancora."""
    cur.execute(
        "SELECT * FROM server_alerts WHERE server_id=%s", (server_id,)
    )
    riga = cur.fetchone()
    if riga:
        return riga

    cur.execute(
        "INSERT IGNORE INTO server_alerts (server_id) VALUES (%s)",
        (server_id,),
    )
    cur.execute(
        "SELECT * FROM server_alerts WHERE server_id=%s", (server_id,)
    )
    return cur.fetchone()


def categoria_attiva(regola, categoria):
    return bool(regola.get(f"cat_{categoria}", 0))


def leggi_impostazioni(cur):
    cur.execute("SELECT setting_key, setting_value FROM settings")
    return {r["setting_key"]: r["setting_value"] for r in cur.fetchall()}


# ================================================================
# CAMBIAMENTI DI STATO DEI COMPONENTI
# ================================================================


def stato_precedente(cur, server_id, kind, item_key):
    cur.execute(
        "SELECT state FROM alert_state "
        "WHERE server_id=%s AND kind=%s AND item_key=%s",
        (server_id, kind, item_key),
    )
    riga = cur.fetchone()
    return riga["state"] if riga else None


def salva_stato(cur, server_id, kind, item_key, state):
    cur.execute(
        """
        INSERT INTO alert_state (server_id, kind, item_key, state, updated_at)
        VALUES (%s,%s,%s,%s,%s)
        ON DUPLICATE KEY UPDATE state=VALUES(state),
                                updated_at=VALUES(updated_at)
        """,
        (server_id, kind, item_key, state, now()),
    )


def stato_sano(valore):
    return str(valore or "").strip().lower() in ("ok", "enabled", "")


# Stati Redfish in cui il componente c'e' ma la sua lettura non e'
# disponibile: per esempio UnavailableOffline mentre il server si riavvia.
SENZA_LETTURA = {
    "unavailableoffline", "standbyoffline", "starting", "intest",
    "updating", "deferring", "quiesced",
}


def da_saltare(componente):
    """Vero per un alloggiamento vuoto o per un componente senza lettura.

    Un alloggiamento vuoto non e' un guasto. Un componente in uno degli
    stati SENZA_LETTURA e senza valore di salute non si valuta: si tiene
    lo stato precedente, cosi' un riavvio non manda ne' l'avviso ne' il
    «tornato a OK». Se invece l'iLO da' una salute, si valuta come sempre.
    """
    stato = str(componente.get("state") or "").strip().lower()
    if stato == "absent":
        return True
    return stato in SENZA_LETTURA and not componente.get("health")


def controlla_componenti(cur, server_id, regola, soglie):
    """Confronta lo stato attuale dei componenti con quello noto.

    Restituisce l'elenco degli avvisi da mandare. Il primo passaggio
    su un server registra soltanto lo stato, senza inviare nulla:
    altrimenti all'attivazione arriverebbe un'email per ogni
    componente gia' in allarme da tempo.
    """
    avvisi = []
    primo_giro = not stato_precedente(cur, server_id, "meta", "inizializzato")

    def confronta(kind, chiave, stato, descrizione, categoria):
        precedente = stato_precedente(cur, server_id, kind, chiave)
        salva_stato(cur, server_id, kind, chiave, stato)
        if primo_giro or precedente == stato:
            return
        if stato_sano(stato) and precedente is not None:
            avvisi.append({
                "categoria": categoria,
                "gravita": "Informational",
                "titolo": f"{descrizione}: tornato a {stato}",
            })
        elif not stato_sano(stato):
            avvisi.append({
                "categoria": categoria,
                "gravita": "Critical",
                "titolo": f"{descrizione}: {stato}",
            })

    # ---- dischi ----
    if regola["alert_drives"]:
        cur.execute(
            """
            SELECT d.* FROM physical_drives d
            JOIN (
                SELECT COALESCE(source, 'ilo') AS src, MAX(collected_at) AS ultimo
                FROM physical_drives WHERE server_id=%s
                GROUP BY COALESCE(source, 'ilo')
            ) u ON u.src = COALESCE(d.source, 'ilo') AND u.ultimo = d.collected_at
            WHERE d.server_id=%s
              AND (COALESCE(d.source, 'ilo') = 'ilo'
                   OR d.collected_at >= UTC_TIMESTAMP() - INTERVAL 2 DAY)
            ORDER BY COALESCE(d.source, 'ilo')
            """,
            (server_id, server_id),
        )
        # Lo stesso disco puo' arrivare dall'iLO e da Windows: si valuta una volta.
        visti_sn = set()
        for disco in cur.fetchall():
            sn = str(disco.get("serial_number") or "").strip().upper()
            if sn:
                if sn in visti_sn:
                    continue
                visti_sn.add(sn)
            chiave = str(disco["drive_id"])
            etichetta = disco.get("bay") or chiave
            stato = str(disco.get("health") or "sconosciuto")
            if disco.get("failure_predicted"):
                stato = "guasto previsto"
            vita = disco.get("media_life_left_percent")
            if vita is not None and float(vita) <= 10:
                stato = f"vita residua {int(float(vita))}%"
            errori = disco.get("uncorrected_errors")
            if errori and stato_sano(stato):
                stato = f"errori non corretti: {int(errori)}"
            confronta(
                "drive", chiave, stato,
                f"Disco {etichetta} ({disco.get('model') or '—'})",
                "storage",
            )

    # ---- alimentatori e ventole ----
    if regola["alert_psu_fans"]:
        cur.execute(
            """
            SELECT p.* FROM power_supplies p
            JOIN (SELECT MAX(collected_at) AS ultimo FROM power_supplies
                   WHERE server_id=%s) u ON u.ultimo=p.collected_at
            WHERE p.server_id=%s
            """,
            (server_id, server_id),
        )
        for psu in cur.fetchall():
            if da_saltare(psu):
                continue
            confronta(
                "psu", str(psu["psu_id"]),
                str(psu.get("health") or "sconosciuto"),
                f"Alimentatore {psu['psu_id']}", "power",
            )

        cur.execute(
            """
            SELECT f.* FROM fans f
            JOIN (SELECT MAX(collected_at) AS ultimo FROM fans
                   WHERE server_id=%s) u ON u.ultimo=f.collected_at
            WHERE f.server_id=%s
            """,
            (server_id, server_id),
        )
        for fan in cur.fetchall():
            if da_saltare(fan):
                continue
            confronta(
                "fan", str(fan["fan_id"]),
                str(fan.get("health") or "sconosciuto"),
                f"Ventola {fan.get('fan_name') or fan['fan_id']}", "fans",
            )

    # ---- temperature ----
    if regola["alert_temperature"]:
        critica = float(soglie.get("temp_critical_c", 70) or 70)
        cur.execute(
            """
            SELECT t.* FROM thermal_sensors t
            JOIN (SELECT MAX(collected_at) AS ultimo FROM thermal_sensors
                   WHERE server_id=%s) u ON u.ultimo=t.collected_at
            WHERE t.server_id=%s AND t.temperature_c IS NOT NULL
            """,
            (server_id, server_id),
        )
        for sensore in cur.fetchall():
            valore = float(sensore["temperature_c"])
            # La soglia dell'iLO, quando c'e', e' piu' attendibile
            # della nostra impostazione generale.
            limite = sensore.get("critical_threshold") or critica
            limite = float(limite) if limite else critica
            oltre = valore >= limite
            confronta(
                "temp", str(sensore["sensor_name"]),
                f"{int(valore)} °C oltre soglia" if oltre else "nella norma",
                f"Sensore {sensore['sensor_name']}", "thermal",
            )

    salva_stato(cur, server_id, "meta", "inizializzato", "si")
    return avvisi


def controlla_raggiungibilita(cur, server, regola):
    """Avvisa quando un server smette di rispondere, e quando torna.

    Un solo giro fallito (un timeout isolato dell'iLO) non basta: il primo
    errore si annota come «primo errore» senza avvisi, e il critico parte
    solo se anche il giro successivo fallisce. Se invece il server torna a
    rispondere dopo un solo errore, non si manda niente.
    """
    if not regola["alert_unreachable"]:
        return []

    server_id = server["id"]
    errore = server.get("last_collect_status") == "ERROR"
    precedente = stato_precedente(cur, server_id, "reach", "server")

    if errore:
        if precedente in ("primo errore", "non raggiungibile"):
            stato = "non raggiungibile"
        else:
            stato = "primo errore"
    else:
        stato = "raggiungibile"
    salva_stato(cur, server_id, "reach", "server", stato)

    if stato == "non raggiungibile" and precedente == "primo errore":
        return [{
            "categoria": "other",
            "gravita": "Critical",
            "titolo": "Il server non risponde alla raccolta",
            "dettaglio": server.get("last_error") or "",
        }]
    if stato == "raggiungibile" and precedente == "non raggiungibile":
        return [{
            "categoria": "other",
            "gravita": "Informational",
            "titolo": "Il server risponde di nuovo",
        }]
    return []


# ================================================================
# OROLOGIO DELLA SCHEDA DI GESTIONE
# ================================================================

# «iLO time update failed. Unable to contact NTP server.» ha il codice
# 35.296 nell'IEL di iLO 5 e di iLO 6 (classe 35, stesso codice). iLO 4
# non riporta il codice: lo si riconosce dal testo, che e' lo stesso.
CODICI_NTP = ("35.296",)
TESTI_NTP = ("unable to contact ntp server", "time update failed")


def evento_ntp(message, message_id=None):
    """Vero per una voce di log di sincronizzazione dell'ora fallita."""
    if str(message_id or "").strip() in CODICI_NTP:
        return True
    testo = str(message or "").lower()
    return any(t in testo for t in TESTI_NTP)


def _intero(valore, predefinito):
    try:
        return int(float(valore))
    except (TypeError, ValueError):
        return predefinito


def _istante(valore):
    """Istante UTC senza fuso da un DATETIME o da un testo ISO 8601."""
    if isinstance(valore, datetime):
        return valore
    testo = str(valore or "").strip().strip('"')
    if not testo or testo.lower() == "null":
        return None
    if testo.endswith(("Z", "z")):
        testo = testo[:-1] + "+00:00"
    try:
        t = datetime.fromisoformat(testo)
    except ValueError:
        return None
    if t.tzinfo is not None:
        t = t.astimezone(timezone.utc).replace(tzinfo=None)
    return t


def _quando(t):
    return t.strftime("%d/%m/%Y %H:%M") + " UTC"


def _durata(secondi):
    s = abs(int(secondi))
    if s >= 3600:
        minuti = s % 3600 // 60
        return f"{s // 3600} h" + (f" {minuti} min" if minuti else "")
    if s >= 60:
        return f"{s // 60} min" + (f" {s % 60} s" if s % 60 else "")
    return f"{s} s"


def errori_ntp(cur, server_id, adesso):
    """Sincronizzazioni fallite degli ultimi tre giorni, fino ad `adesso`.

    L'iLO non scrive una voce per ogni tentativo: le ripetizioni dello
    stesso evento finiscono nella stessa voce, con il numero di volte
    (Oem.Hpe.Count; su iLO 4 Number) e l'ultima occorrenza (Updated).
    Per questo l'ultima volta e' Updated, non la data di creazione.
    """
    cur.execute(
        """
        SELECT event_created, message_id, message,
               JSON_UNQUOTE(COALESCE(
                   JSON_EXTRACT(raw_json, '$.Oem.Hpe.Updated'),
                   JSON_EXTRACT(raw_json, '$.Oem.Hp.Updated'))) AS aggiornato,
               COALESCE(
                   JSON_EXTRACT(raw_json, '$.Oem.Hpe.Count'),
                   JSON_EXTRACT(raw_json, '$.Oem.Hp.Count'),
                   JSON_EXTRACT(raw_json, '$.Number')) AS volte
        FROM ilo_events
        WHERE server_id=%s
          AND event_created > %s - INTERVAL 3 DAY
          AND event_created <= %s
          AND (message_id IN ('35.296')
               OR message LIKE '%%NTP server%%'
               OR message LIKE '%%time update failed%%')
        """,
        (server_id, adesso, adesso),
    )
    voci = []
    for riga in cur.fetchall():
        if not evento_ntp(riga.get("message"), riga.get("message_id")):
            continue
        primo = riga["event_created"]
        ultimo = max(_istante(riga.get("aggiornato")) or primo, primo)
        volte = max(_intero(riga.get("volte"), 1), 1)
        if ultimo > adesso:
            # Prova all'indietro (o orologio dell'iLO avanti): la voce a
            # quell'ora stava ancora crescendo, le volte si riducono in
            # proporzione.
            durata = (ultimo - primo).total_seconds()
            if durata > 0:
                volte = max(1, round(
                    volte * (adesso - primo).total_seconds() / durata))
            ultimo = adesso
        voci.append({
            "primo": primo,
            "ultimo": ultimo,
            "volte": volte,
            "messaggio": riga.get("message") or "",
        })
    return voci


def controlla_ntp(cur, server_id, impostazioni, adesso):
    """Sincronizzazione NTP dell'iLO: allarme quando fallisce di continuo.

    Stati in alert_state (kind 'ntp', item 'sincronizzazione'):
      ok           -> nessun errore nel periodo di quiete;
      primo errore -> un solo errore visto: niente avviso (un pacchetto
                      perso non e' un guasto);
      fallita      -> almeno due errori nel periodo: avviso.
    Si torna a ok, con un avviso informativo, quando per tutto il periodo
    di quiete non arrivano piu' errori. L'iLO non registra le
    sincronizzazioni riuscite, quindi la chiusura si basa sul silenzio.
    Il periodo vale almeno due giri di lettura dei registri, che si
    rileggono con l'inventario e non a ogni raccolta.
    """
    quiete = max(
        _intero(impostazioni.get("ntp_quiet_minutes"), 180),
        2 * _intero(impostazioni.get("inventory_interval_minutes"), 60),
    )
    inizio = adesso - timedelta(minutes=quiete)

    voci = errori_ntp(cur, server_id, adesso)
    ultima = max(voci, key=lambda v: v["ultimo"]) if voci else None
    ultimo = ultima["ultimo"] if ultima else None

    # Errori nel periodo: tutte le volte di una voce nata nel periodo; per
    # una voce nata prima e aggiornata nel periodo, la quota delle sue
    # volte che cade nel periodo (ripetizioni supposte regolari), e
    # comunque almeno l'ultima.
    nel_periodo = 0
    for v in voci:
        if v["ultimo"] < inizio:
            continue
        if v["primo"] >= inizio:
            nel_periodo += v["volte"]
            continue
        durata = (v["ultimo"] - v["primo"]).total_seconds()
        dentro = (v["ultimo"] - inizio).total_seconds()
        nel_periodo += max(1, round(v["volte"] * dentro / durata)) \
            if durata > 0 else 1

    precedente = stato_precedente(cur, server_id, "ntp", "sincronizzazione")
    ultimo_noto = _istante(
        stato_precedente(cur, server_id, "ntp", "ultimo errore"))
    nuovo = ultimo is not None and (ultimo_noto is None or ultimo > ultimo_noto)

    if ultimo is None or ultimo < inizio:
        stato = "ok"
    elif nel_periodo >= 2 or (nuovo and precedente in ("primo errore",
                                                       "fallita")):
        stato = "fallita"
    elif nuovo:
        stato = "primo errore"
    else:
        stato = precedente or "primo errore"

    salva_stato(cur, server_id, "ntp", "sincronizzazione", stato)
    if ultimo is not None:
        salva_stato(cur, server_id, "ntp", "ultimo errore",
                    ultimo.strftime("%Y-%m-%dT%H:%M:%S"))

    if stato == "fallita" and precedente != "fallita":
        return [{
            "categoria": "clock",
            "gravita": "Warning",
            "titolo": "L'iLO non riesce a sincronizzare l'ora (NTP)",
            "dettaglio": (
                f"{ultima['messaggio']} Circa {nel_periodo} errori "
                f"nelle ultime {_durata(quiete * 60)}, l'ultimo il "
                f"{_quando(ultimo)}. Controllare che il server NTP "
                f"configurato nell'iLO sia raggiungibile (UDP 123)."
            ),
        }]
    if stato == "ok" and precedente == "fallita":
        return [{
            "categoria": "clock",
            "gravita": "Informational",
            "titolo": "L'iLO non segnala piu' errori di sincronizzazione "
                      "dell'ora",
            "dettaglio": (
                f"Nessun errore NTP da {_durata(quiete * 60)}"
                + (f" (ultimo il {_quando(ultimo)})." if ultimo else ".")
            ),
        }]
    return []


def controlla_scarto(cur, server, impostazioni, adesso):
    """Orologio della scheda troppo lontano da quello del pannello.

    Lo scarto lo misura il collector (servers.clock_drift_s). Le schede
    che non danno l'ora (iLO 2 e 3, alcune BMC) non hanno misure e qui
    non succede niente; una misura vecchia di oltre tre ore non cambia lo
    stato. Per non oscillare intorno alla soglia, si torna a «allineato»
    solo sotto meta' soglia.
    """
    scarto = server.get("clock_drift_s")
    misurato = server.get("clock_checked_at")
    if scarto is None or misurato is None:
        return []
    if adesso - misurato > timedelta(hours=3):
        return []

    massimo = max(_intero(impostazioni.get("clock_drift_max_seconds"), 180), 1)
    precedente = stato_precedente(cur, server["id"], "ntp", "scarto")
    if abs(scarto) > massimo:
        stato = "fuori soglia"
    elif precedente == "fuori soglia" and abs(scarto) > massimo / 2:
        stato = "fuori soglia"
    else:
        stato = "ok"
    salva_stato(cur, server["id"], "ntp", "scarto", stato)

    verso = "avanti" if scarto > 0 else "indietro"
    if stato == "fuori soglia" and precedente != "fuori soglia":
        return [{
            "categoria": "clock",
            "gravita": "Warning",
            "titolo": f"Orologio dell'iLO {verso} di {_durata(scarto)}",
            "dettaglio": (
                f"Scarto {scarto:+d} s rispetto al pannello (soglia "
                f"{massimo} s), misurato il {_quando(misurato)}."
            ),
        }]
    if stato == "ok" and precedente == "fuori soglia":
        return [{
            "categoria": "clock",
            "gravita": "Informational",
            "titolo": "Orologio dell'iLO di nuovo allineato",
            "dettaglio": f"Scarto {scarto:+d} s rispetto al pannello.",
        }]
    return []


def controlla_orologio(cur, server, regola, impostazioni, adesso=None):
    """Sincronizzazione NTP fallita e scarto dell'orologio della scheda.

    Indipendente dai filtri sugli eventi di log: la sincronizzazione
    fallita e' un evento di livello Warning e di categoria «Altro», che
    con le regole predefinite (solo Critical, «Altro» spento) non
    farebbe mai partire niente.
    """
    if not regola.get("alert_clock", 1):
        return []
    adesso = adesso or now()
    return (
        controlla_ntp(cur, server["id"], impostazioni, adesso)
        + controlla_scarto(cur, server, impostazioni, adesso)
    )


# ================================================================
# EVENTI DI LOG
# ================================================================


def eventi_da_segnalare(cur, server_id, regola, limite):
    """Voci di log nuove che superano i filtri impostati."""
    da_quando = regola.get("last_alert_at")

    if da_quando is None:
        # Prima attivazione: segniamo il momento e non mandiamo nulla,
        # per non spedire un'email per ogni voce gia' in archivio.
        cur.execute(
            "UPDATE server_alerts SET last_alert_at=%s WHERE server_id=%s",
            (now(), server_id),
        )
        return []

    cur.execute(
        """
        SELECT * FROM ilo_events
        WHERE server_id=%s
          AND event_created > %s
          AND event_created > NOW() - INTERVAL 2 DAY
        ORDER BY event_created
        LIMIT %s
        """,
        (server_id, da_quando, limite * 5),
    )

    selezionati = []
    for evento in cur.fetchall():
        if not gravita_sufficiente(evento.get("severity"), regola["min_severity"]):
            continue
        # Le sincronizzazioni NTP fallite hanno il loro controllo (vedi
        # controlla_orologio): qui darebbero un'email per ogni voce.
        if regola.get("alert_clock", 1) and evento_ntp(
            evento.get("message"), evento.get("message_id")
        ):
            continue
        categoria = categoria_evento(
            evento.get("message"), evento.get("message_id")
        )
        if not categoria_attiva(regola, categoria):
            continue
        selezionati.append({
            "categoria": categoria,
            "gravita": evento.get("severity") or "Informational",
            "titolo": evento.get("message") or "(nessun messaggio)",
            "dettaglio": evento.get("message_id") or "",
            "quando": evento.get("event_created"),
        })

    cur.execute(
        "UPDATE server_alerts SET last_alert_at=%s WHERE server_id=%s",
        (now(), server_id),
    )
    return selezionati


# ================================================================
# COMPOSIZIONE E INVIO
# ================================================================

ETICHETTE = {
    "storage": "Storage", "fans": "Ventole", "thermal": "Temperature",
    "power": "Alimentazione", "memory": "Memoria", "cpu": "Processori",
    "network": "Rete", "clock": "Orologio", "other": "Altro",
}


def componi(server, avvisi):
    critici = [a for a in avvisi if str(a["gravita"]).lower() == "critical"]
    gravita = "CRITICO" if critici else "AVVISO"

    oggetto = (
        f"[iLO {gravita}] {server['name']} - "
        + (avvisi[0]["titolo"][:70] if len(avvisi) == 1
           else f"{len(avvisi)} segnalazioni")
    )

    righe = [
        f"Server   : {server['name']} ({server['ilo_ip']})",
        f"Modello  : {server.get('model') or '—'}",
        f"Rilevato : {now().strftime('%d/%m/%Y %H:%M')} UTC",
        "",
        "-" * 58,
    ]
    for a in avvisi:
        righe.append(f"[{a['gravita']}] {ETICHETTE.get(a['categoria'], a['categoria'])}")
        righe.append(f"  {a['titolo']}")
        if a.get("dettaglio"):
            righe.append(f"  {a['dettaglio']}")
        if a.get("quando"):
            righe.append(f"  {a['quando']}")
        righe.append("")
    righe.append("-" * 58)
    righe.append("Messaggio generato da iLO Monitor.")

    return oggetto, "\n".join(righe)


def valuta_e_invia(db, server, verbose=True):
    """Punto di ingresso: chiamato dal collector a fine raccolta.

    Restituisce il numero di avvisi inviati. Non solleva eccezioni:
    un problema di posta non deve far fallire una raccolta riuscita.
    """
    def log(msg):
        if verbose:
            print(msg)

    try:
        # Il collector usa cursori a tupla; qui leggiamo per nome di
        # colonna, quindi ne apriamo uno a dizionario esplicitamente.
        with db.cursor(pymysql.cursors.DictCursor) as cur:
            impostazioni = leggi_impostazioni(cur)
            # Con l'invio delegato a un portale decide il portale se
            # spedire: qui si valuta sempre.
            if not relay_active() and \
                    str(impostazioni.get("smtp_enabled") or "0") in ("0", "", "false"):
                return 0

            regola = regola_per_server(cur, server["id"])
            if not regola or not regola["enabled"]:
                return 0

            try:
                limite = int(impostazioni.get("alert_max_per_run") or 10)
            except (TypeError, ValueError):
                limite = 10

            avvisi = []
            avvisi += controlla_raggiungibilita(cur, server, regola)
            if server.get("last_collect_status") != "ERROR":
                avvisi += controlla_componenti(
                    cur, server["id"], regola, impostazioni
                )
                avvisi += eventi_da_segnalare(
                    cur, server["id"], regola, limite
                )
                avvisi += controlla_orologio(
                    cur, server, regola, impostazioni
                )

            if not avvisi:
                db.commit()
                return 0

            troncati = 0
            if len(avvisi) > limite:
                troncati = len(avvisi) - limite
                avvisi = avvisi[:limite]

            oggetto, corpo = componi(server, avvisi)
            if troncati:
                corpo += (
                    f"\n\nAltre {troncati} segnalazioni non incluse: "
                    f"consulta la pagina Eventi."
                )

            try:
                destinatari = send_mail(impostazioni, oggetto, corpo)
                cur.execute(
                    """
                    INSERT INTO alert_log
                    (server_id, sent_at, subject, recipients, body, status)
                    VALUES (%s,%s,%s,%s,%s,'SENT')
                    """,
                    (server["id"], now(), oggetto[:255],
                     ", ".join(destinatari)[:255], corpo),
                )
                log(f"    avviso inviato: {len(avvisi)} segnalazioni")
            except MailError as exc:
                cur.execute(
                    """
                    INSERT INTO alert_log
                    (server_id, sent_at, subject, recipients, body,
                     status, error_message)
                    VALUES (%s,%s,%s,%s,%s,'ERROR',%s)
                    """,
                    (server["id"], now(), oggetto[:255],
                     impostazioni.get("smtp_to", "")[:255], corpo, str(exc)),
                )
                log(f"    invio avviso non riuscito: {exc}")

        db.commit()
        return len(avvisi)

    except Exception as exc:
        try:
            db.rollback()
        except Exception:
            pass
        log(f"    valutazione avvisi non riuscita: {exc}")
        return 0
