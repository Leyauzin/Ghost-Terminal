# ghost_terminal.py
from ghost_chat import GhostChatServer, connect_to, save_history, load_history, GhostChatSession
from ui.ui_tools import UIWrapper
import datetime, threading, socket, subprocess, platform, time, base64, os, getpass
from PySide6.QtCore import QObject, QTimer, Signal, Slot
import sys
import os


def resource_path(relative_path):
    if hasattr(sys, '_MEIPASS'):
        return os.path.join(sys._MEIPASS, relative_path)
    return os.path.join(os.path.dirname(__file__), relative_path)

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.primitives.asymmetric import rsa, ed25519, ec
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.backends import default_backend
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

_scan_cancel   = threading.Event()
_session_logs  = []
_refresh_timer = None

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 135: "MSRPC",
    139: "NETBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MYSQL", 3389: "RDP", 5432: "PGSQL", 6379: "REDIS",
    8080: "HTTP-ALT", 8443: "HTTPS-ALT", 9200: "ELASTIC",
}

def ts():
    return datetime.datetime.now().strftime("%H:%M:%S")

def log(msg: str):
    _session_logs.append(f"  {ts()}  {msg}")


class _UiDispatch(QObject):
    invoke = Signal(object)

    def __init__(self):
        super().__init__()
        self.invoke.connect(self._run)

    @Slot(object)
    def _run(self, callback):
        try:
            callback()
        except RuntimeError:
            # Ignore updates targeting widgets destroyed after navigation.
            pass


def _get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

def _guess_prefix(local_ip: str) -> str:
    parts = local_ip.split(".")
    return ".".join(parts[:3]) if len(parts) == 4 else "192.168.1"


def _probe_host(ip: str) -> tuple[bool, float]:
    """Retourne (alive, latency_ms)."""
    start = time.time()
    for port in [80, 443, 22, 445, 3389, 8080]:
        if _scan_cancel.is_set():
            return False, 0.0
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.25)
            if s.connect_ex((ip, port)) == 0:
                s.close()
                return True, round((time.time() - start) * 1000, 1)
            s.close()
        except Exception:
            pass
    # Fallback ICMP ping
    try:
        flag = ["-n", "1", "-w", "300"] if platform.system() == "Windows" else ["-c", "1", "-W", "1"]
        r = subprocess.run(["ping"] + flag + [ip], capture_output=True, timeout=1.5)
        if r.returncode == 0:
            return True, round((time.time() - start) * 1000, 1)
    except Exception:
        pass
    return False, 0.0


def _scan_ports(ip: str) -> list[str]:
    results = []
    for port, svc in COMMON_PORTS.items():
        if _scan_cancel.is_set():
            break
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.2)
            if s.connect_ex((ip, port)) == 0:
                results.append(f"{port}/{svc}")
            s.close()
        except Exception:
            pass
    return results


def _crypto_encrypt(algo: str, key_hex: str, plaintext: str) -> tuple[bool, str]:
    try:
        data = plaintext.encode()
        if key_hex.strip():
            key = bytes.fromhex(key_hex.strip())
        else:
            key = os.urandom(32)

        if algo == "AES-256-GCM":
            if len(key) != 32:
                return False, "Clé AES doit être 32 bytes (64 hex chars)"
            nonce = os.urandom(12)
            ct = AESGCM(key).encrypt(nonce, data, None)
            payload = base64.b64encode(nonce + ct).decode()
            return True, f"KEY:{key.hex()}\n{payload}"

        elif algo == "ChaCha20-Poly1305":
            if len(key) != 32:
                return False, "Clé ChaCha20 doit être 32 bytes (64 hex chars)"
            nonce = os.urandom(12)
            ct = ChaCha20Poly1305(key).encrypt(nonce, data, None)
            payload = base64.b64encode(nonce + ct).decode()
            return True, f"KEY:{key.hex()}\n{payload}"

        return False, "Algorithme non reconnu"
    except Exception as e:
        return False, str(e)


def _crypto_decrypt(algo: str, key_hex: str, ciphertext_b64: str) -> tuple[bool, str]:
    try:
        # Strip KEY: line if present
        lines = ciphertext_b64.strip().splitlines()
        b64_line = next((l for l in lines if not l.startswith("KEY:")), "")
        raw = base64.b64decode(b64_line)
        key = bytes.fromhex(key_hex.strip())

        if algo == "AES-256-GCM":
            nonce, ct = raw[:12], raw[12:]
            pt = AESGCM(key).decrypt(nonce, ct, None)
            return True, pt.decode()

        elif algo == "ChaCha20-Poly1305":
            nonce, ct = raw[:12], raw[12:]
            pt = ChaCha20Poly1305(key).decrypt(nonce, ct, None)
            return True, pt.decode()

        return False, "Algorithme non reconnu"
    except Exception as e:
        return False, f"Échec déchiffrement : {e}"


def _keygen(algo: str, passphrase: str) -> tuple[bool, str]:
    try:
        pw = passphrase.encode() if passphrase.strip() else None
        enc = (serialization.BestAvailableEncryption(pw)
               if pw else serialization.NoEncryption())

        if algo == "RSA-4096":
            key = rsa.generate_private_key(65537, 4096, default_backend())
        elif algo == "RSA-2048":
            key = rsa.generate_private_key(65537, 2048, default_backend())
        elif algo == "Ed25519":
            key = ed25519.Ed25519PrivateKey.generate()
        elif algo == "ECDSA-P384":
            key = ec.generate_private_key(ec.SECP384R1(), default_backend())
        elif algo == "X25519":
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
            key = X25519PrivateKey.generate()
        else:
            return False, "Algorithme inconnu"

        priv_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            enc
        ).decode()
        pub_pem = key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()
        return True, f"=== CLEF PRIVÉE ===\n{priv_pem}\n=== CLEF PUBLIQUE ===\n{pub_pem}"
    except Exception as e:
        return False, str(e)


def main():
    global _refresh_timer

    _render_chat_ref = [None]
    _chat_server_ref = [None]
    _chat_session_ref = [None]
    _chat_history = []

    local_ip  = _get_local_ip()
    hostname  = socket.gethostname()
    try:
        user = getpass.getuser().upper()
    except Exception:
        user = "UNKNOWN"

    ui = UIWrapper(
        title="GHOST_TERMINAL  v2.4.1  [CLASSIFIED]",
        width=1280, height=780, padding=0
    )
    ui_dispatch = _UiDispatch()
    ui.load_style(resource_path("style/style.qss"))
    ui.set_min_size(1000, 650)
    ui.center()


    top = ui.sidebar("up", size=36, align="right", cross_align="center")
    top.set_margins(left=20, right=20).set_spacing(24)
    top.add_label(f"HOST: {hostname}",  name="top-host")
    top.add_label(f"IP: {local_ip}",    name="top-ip")
    top.add_label(f"USER: {user}",      name="top-user")
    top.add_label("● SYSTÈME ACTIF",    name="top-status")


    sb = ui.sidebar("left", size=230, align="top")
    sb.set_spacing(4).set_margins(top=24, left=16, right=16, bottom=16)

    sb.add_label("  ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗", name="logo-1")
    sb.add_label(" ██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝", name="logo-2")
    sb.add_label(" ██║  ███╗███████║██║   ██║███████╗   ██║",    name="logo-3")
    sb.add_label(" ██║   ██║██╔══██║██║   ██║╚════██║   ██║",    name="logo-4")
    sb.add_label(" ╚██████╔╝██║  ██║╚██████╔╝███████║   ██║",    name="logo-5")
    sb.add_label("  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝",   name="logo-6")

    sb.add_spacing(8)
    sb.add_label("[ ACCÈS NIVEAU 5 — AUTORISÉ ]", name="access-badge")
    sb.add_spacing(16)
    sb.add_separator()
    sb.add_spacing(12)


    content = ui.add_column(name="main-content")
    content.set_margins(top=24, left=32, right=32, bottom=24)
    content.set_spacing(14)

    # ── Helpers de navigation ────────────────────────────────────────────── #

    def _stop_all():
        global _refresh_timer
        _scan_cancel.set()
        if _refresh_timer:
            _refresh_timer.stop()
            _refresh_timer = None

    def _switch(builder):
        _stop_all()
        _scan_cancel.clear()
        _render_chat_ref[0] = None  # ← reset
        content.clear()
        builder()

    def nav(label, builder, name):
        sb.add_button(f"▸  {label}", lambda checked=False, b=builder: _switch(b), name=name, gap=2)

    # 3. Navigation
    nav("GHOST_CHAT", lambda: build_chat(), "nav-chat")
    nav("SYS_MONITOR",  lambda: build_sysmon(),  "nav-sys")
    nav("NET_SCANNER",  lambda: build_netscan(), "nav-net")
    nav("CRYPTO_TOOLS", lambda: build_crypto(),  "nav-crypto")
    nav("SYSTEM_LOGS",  lambda: build_logs(),    "nav-logs")

    sb.add_spacer(1)
    sb.add_separator()
    sb.add_spacing(8)
    sb.add_label(f"[ {user} @ {hostname} ]", name="session-id")
    sb.add_button("▸  TERMINATE", lambda: (_stop_all(), ui.window.close()), name="btn-kill")

    def build_sysmon():
        global _refresh_timer
        log("[SYSMON] Moniteur système ouvert")

        content.add_label("■ MONITEUR SYSTÈME", name="page-title")
        content.add_spacing(4)

        # ── Cartes stats ─────────────────────────────────────────────────── #

        cards_row = content.add_row([1, 1, 1, 1])
        cards_row.set_spacing(12)

        def stat_card(parent, lbl, val, unit, cname):
            col = parent.add_column(name=cname)
            col.set_margins(top=14, left=14, right=14, bottom=14).set_spacing(6)
            col.add_label(lbl,             name=f"{cname}-lbl")
            col.add_label(f"{val}{unit}",  name=f"{cname}-val")
            col.end()

        def get_sys_stats():
            if not HAS_PSUTIL:
                return "N/A", "N/A", "N/A/N/A", "N/A"
            cpu  = psutil.cpu_percent(interval=None)
            mem  = psutil.virtual_memory()
            net  = psutil.net_io_counters()
            tx   = round(net.bytes_sent / 1_048_576, 1)
            rx   = round(net.bytes_recv / 1_048_576, 1)
            proc = len(psutil.pids())
            return cpu, mem.percent, f"{tx}/{rx}", proc

        cpu, ram, net_io, procs = get_sys_stats()
        stat_card(cards_row, "CPU LOAD",   cpu,    "%",    "card-cpu")
        stat_card(cards_row, "RAM USAGE",  ram,    "%",    "card-ram")
        stat_card(cards_row, "NET MB↑/↓", net_io, " MB",  "card-net")
        stat_card(cards_row, "PROCESSES",  procs,  "",     "card-proc")


        content.add_spacing(8)
        content.add_label("■ PROCESSUS ACTIFS  [top 60 CPU]", name="section-title")

        scroll = content.add_scroll()
        proc_table = scroll.add_table(["PID", "NOM", "USER", "CPU%", "MEM MB", "STATUT"])

        def load_procs():
            proc_table.setRowCount(0)
            if not HAS_PSUTIL:
                scroll.add_table_row(proc_table, ["—", "pip install psutil", "—", "—", "—", "—"])
                return
            rows = []
            for p in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_info", "status"]):
                try:
                    inf = p.info
                    mem_mb = round(inf["memory_info"].rss / 1_048_576, 1) if inf["memory_info"] else 0
                    uname  = (inf["username"] or "?").split("\\")[-1]
                    rows.append((str(inf["pid"]), inf["name"] or "?", uname,
                                 str(inf["cpu_percent"]), str(mem_mb), inf["status"] or "?"))
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            rows.sort(key=lambda r: float(r[3]) if r[3] not in ("?", "") else 0, reverse=True)
            for r in rows[:60]:
                scroll.add_table_row(proc_table, list(r))

        load_procs()


        content.add_spacing(8)
        btn_row = content.add_row()
        btn_row.add_spacer(1)

        refresh_count = [0]

        def do_refresh():
            refresh_count[0] += 1
            log(f"[SYSMON] Refresh #{refresh_count[0]}")
            cpu, ram, net_io, procs = get_sys_stats()
            for cname, val, unit in [
                ("card-cpu",  cpu,    "%"),
                ("card-ram",  ram,    "%"),
                ("card-net",  net_io, " MB"),
                ("card-proc", procs,  ""),
            ]:
                w = cards_row.get(f"{cname}-val")
                if w:
                    w.setText(f"{val}{unit}")
            load_procs()
            ui.notify(f"[{ts()}] Stats mises à jour", "info")

        btn_row.add_button("⟳  REFRESH", do_refresh, name="btn-refresh")

        # Auto-refresh 5 s
        _refresh_timer = QTimer()
        _refresh_timer.timeout.connect(do_refresh)
        _refresh_timer.start(5000)
        log("[SYSMON] Auto-refresh 5s activé")

    def build_netscan():
        log("[NETSCAN] Scanner réseau ouvert")
        content.add_label("■ SCANNER RÉSEAU", name="page-title")
        content.add_spacing(4)

        prefix = _guess_prefix(local_ip)

        ctrl_row = content.add_row([1, 0, 0])
        ctrl_row.set_spacing(10)
        ctrl_row.add_input(f"Préfixe réseau  ex: {prefix}", name="scan-range")

        # Compteurs
        counts = {"scanned": 0, "alive": 0, "ports": 0}

        content.add_spacing(6)
        content.add_label("■ HÔTES DÉCOUVERTS", name="section-title")

        scroll   = content.add_scroll()
        res_tbl  = scroll.add_table(["IP", "HOSTNAME", "LATENCE", "PORTS OUVERTS", "SERVICES"])

        content.add_spacing(8)
        stats_row = content.add_row([1, 1, 1])
        stats_row.set_spacing(10)
        for lbl, sname in [("HÔTES SCANNÉS", "stat-scanned"),
                            ("HÔTES ACTIFS",  "stat-alive"),
                            ("PORTS OUVERTS", "stat-ports")]:
            col = stats_row.add_column()
            col.set_margins(8, 8, 8, 8)
            col.add_label(lbl)
            col.add_label("0", name=sname)
            col.end()

        def update_counters():
            for key, sname in [("scanned", "stat-scanned"),
                                ("alive",   "stat-alive"),
                                ("ports",   "stat-ports")]:
                w = content.get(sname)
                if w:
                    w.setText(str(counts[key]))

        def do_scan():
            _scan_cancel.clear()
            rng_w = content.get("scan-range")
            base  = rng_w.text().strip() if rng_w else prefix
            if not base:
                base = prefix

            res_tbl.setRowCount(0)
            counts["scanned"] = counts["alive"] = counts["ports"] = 0
            log(f"[NETSCAN] Scan lancé — {base}.1-254")
            ui.notify(f"[{ts()}] Scan {base}.0/24 en cours...", "info")

            def worker():
                from concurrent.futures import ThreadPoolExecutor, as_completed

                def scan_one(ip):
                    alive, lat = _probe_host(ip)
                    return ip, alive, lat

                ips = [f"{base}.{i}" for i in range(1, 255)]
                with ThreadPoolExecutor(max_workers=64) as ex:
                    futs = {ex.submit(scan_one, ip): ip for ip in ips}
                    for fut in as_completed(futs):
                        if _scan_cancel.is_set():
                            break
                        ip, alive, lat = fut.result()
                        counts["scanned"] += 1
                        QTimer.singleShot(0, update_counters)

                        if alive:
                            counts["alive"] += 1
                            ports = _scan_ports(ip)
                            counts["ports"] += len(ports)
                            try:
                                hn = socket.gethostbyaddr(ip)[0]
                            except Exception:
                                hn = "—"
                            svcs     = ", ".join(p.split("/")[1] for p in ports) if ports else "—"
                            port_str = ", ".join(p.split("/")[0] for p in ports) if ports else "—"
                            row_data = [ip, hn, f"{lat}ms", port_str, svcs]
                            log(f"[NETSCAN] Hôte actif : {ip} ({hn}) — {len(ports)} ports")

                            def add_row(r=row_data):
                                if not _scan_cancel.is_set():
                                    scroll.add_table_row(res_tbl, r)
                                    update_counters()
                            QTimer.singleShot(0, add_row)

                def finish():
                    if not _scan_cancel.is_set():
                        update_counters()
                        log(f"[NETSCAN] Terminé — {counts['alive']} hôtes, {counts['ports']} ports")
                        ui.notify(
                            f"[{ts()}] Scan terminé — {counts['alive']} hôtes actifs, "
                            f"{counts['ports']} ports ouverts", "success"
                        )
                QTimer.singleShot(0, finish)

            threading.Thread(target=worker, daemon=True).start()

        def do_stop():
            _scan_cancel.set()
            log("[NETSCAN] Scan interrompu par l'utilisateur")
            ui.notify(f"[{ts()}] Scan interrompu", "warning")

        ctrl_row.add_button("▸ LANCER SCAN", do_scan, name="btn-scan")
        ctrl_row.add_button("■ STOP",         do_stop, name="btn-stop")
        ctrl_row.end()

    def build_crypto():
        log("[CRYPTO] Outils cryptographiques ouverts")
        content.add_label("■ OUTILS CRYPTOGRAPHIQUES", name="page-title")
        content.add_spacing(4)

        if not HAS_CRYPTO:
            content.add_spacing(20)
            content.add_label("⚠  Bibliothèque 'cryptography' non installée", name="section-title")
            content.add_spacing(8)
            content.add_label("  pip install cryptography")
            return

        tabs = content.add_tabs(["CHIFFRER", "DÉCHIFFRER", "KEYGEN"])

        enc_tab = tabs["CHIFFRER"]
        dec_tab = tabs["DÉCHIFFRER"]
        key_tab = tabs["KEYGEN"]

        enc_tab \
            .set_margins(16, 16, 16, 16).set_spacing(10) \
            .add_label("Algorithme") \
            .add_dropdown(["AES-256-GCM", "ChaCha20-Poly1305"], name="enc-algo") \
            .add_label("Clé hex 32 bytes  (vide = génération auto)") \
            .add_input("Clé hex…", name="enc-key") \
            .add_label("Texte clair") \
            .add_input("Texte à chiffrer…", name="enc-input") \
            .add_label("Résultat  (base64)") \
            .add_input("", name="enc-output")

        enc_out_w = enc_tab.get("enc-output")
        if enc_out_w:
            enc_out_w.setReadOnly(True)

        def do_encrypt():
            algo  = enc_tab.get("enc-algo").currentText()
            key   = enc_tab.get("enc-key").text()
            plain = enc_tab.get("enc-input").text()
            if not plain:
                ui.notify("Texte vide", "warning")
                return
            ok, result = _crypto_encrypt(algo, key, plain)
            enc_tab.get("enc-output").setText(result if ok else "ERREUR: " + result)
            if ok:
                # Affiche la clé utilisée dans le champ clé
                if not key and "KEY:" in result:
                    enc_tab.get("enc-key").setText(result.split("\n")[0].replace("KEY:", ""))
                    enc_tab.get("enc-output").setText(result.split("\n")[1])
                log(f"[CRYPTO] Chiffrement {algo} — OK — {len(plain)} chars")
                ui.notify(f"[{ts()}] Chiffrement {algo} réussi", "success")
            else:
                ui.notify(result, "error")

        enc_tab.add_spacing(6) \
               .add_row() \
               .add_spacer(1) \
               .add_button("▸ CHIFFRER", do_encrypt, name="btn-enc")

        dec_tab \
            .set_margins(16, 16, 16, 16).set_spacing(10) \
            .add_label("Algorithme") \
            .add_dropdown(["AES-256-GCM", "ChaCha20-Poly1305"], name="dec-algo") \
            .add_label("Clé hex 32 bytes") \
            .add_input("Clé hex…", name="dec-key") \
            .add_label("Texte chiffré (base64)") \
            .add_input("Ciphertext base64…", name="dec-input") \
            .add_label("Texte déchiffré") \
            .add_input("", name="dec-output")

        dec_out_w = dec_tab.get("dec-output")
        if dec_out_w:
            dec_out_w.setReadOnly(True)

        def do_decrypt():
            algo   = dec_tab.get("dec-algo").currentText()
            key    = dec_tab.get("dec-key").text()
            cipher = dec_tab.get("dec-input").text()
            if not cipher or not key:
                ui.notify("Clé et ciphertext requis", "warning")
                return
            ok, result = _crypto_decrypt(algo, key, cipher)
            dec_tab.get("dec-output").setText(result)
            if ok:
                log(f"[CRYPTO] Déchiffrement {algo} — OK")
                ui.notify(f"[{ts()}] Déchiffrement réussi", "success")
            else:
                ui.notify(result, "error")

        dec_tab.add_spacing(6) \
               .add_row() \
               .add_spacer(1) \
               .add_button("▸ DÉCHIFFRER", do_decrypt, name="btn-dec")

        key_tab \
            .set_margins(16, 16, 16, 16).set_spacing(10) \
            .add_label("Algorithme") \
            .add_dropdown(["RSA-4096", "RSA-2048", "Ed25519", "ECDSA-P384", "X25519"],
                          name="kg-algo") \
            .add_label("Passphrase pour chiffrer la clé privée (optionnel)") \
            .add_input("Passphrase…", name="kg-pass") \
            .add_label("Résultat PEM") \
            .add_input("", name="kg-output")

        kg_out_w = key_tab.get("kg-output")
        if kg_out_w:
            kg_out_w.setReadOnly(True)
            kg_out_w.setMinimumHeight(180)

        kg_status = [False]

        def do_keygen():
            algo = key_tab.get("kg-algo").currentText()
            pw   = key_tab.get("kg-pass").text()
            key_tab.get("kg-output").setText(f"[{ts()}] Génération {algo} en cours…")
            log(f"[CRYPTO] Keygen {algo} lancé")
            ui.notify(f"[{ts()}] Génération {algo}…", "info")

            def worker():
                ok, result = _keygen(algo, pw)
                def done():
                    key_tab.get("kg-output").setText(result)
                    if ok:
                        log(f"[CRYPTO] Keygen {algo} — OK")
                        ui.notify(f"[{ts()}] Paire {algo} générée", "success")
                    else:
                        ui.notify(result, "error")
                QTimer.singleShot(0, done)

            threading.Thread(target=worker, daemon=True).start()

        key_tab.add_spacing(6) \
               .add_row() \
               .add_spacer(1) \
               .add_button("▸ GÉNÉRER", do_keygen, name="btn-kg")

    def build_logs():
        log("[LOGS] Journal de session ouvert")
        content.add_label("■ JOURNAUX DE SESSION", name="page-title")
        content.add_spacing(4)

        # Filtre + niveaux
        filter_row = content.add_row([1, 0, 0])
        filter_row.set_spacing(8)
        filter_row.add_input("Filtrer…", name="log-filter")
        filter_row.add_dropdown(
            ["TOUS", "SYSMON", "NETSCAN", "CRYPTO", "WARN"],
            name="log-level"
        )

        content.add_spacing(4)
        content.add_label(f"■ {len(_session_logs)} ÉVÉNEMENT(S) — SESSION EN COURS",
                          name="section-title")
        content.add_spacing(4)

        scroll = content.add_scroll()
        scroll.set_spacing(2)

        def render_logs(filter_text="", level="TOUS"):
            scroll.clear()
            entries = list(reversed(_session_logs))  # les plus récents en premier
            for entry in entries:
                if filter_text and filter_text.lower() not in entry.lower():
                    continue
                if level != "TOUS" and f"[{level}]" not in entry:
                    continue
                scroll.add_label(entry)
            if not entries:
                scroll.add_label("  — Aucun événement enregistré pour cette session —")

        render_logs()

        def on_filter():
            fw = content.get("log-filter")
            lw = content.get("log-level")
            f  = fw.currentText()  if hasattr(fw, "currentText") else (fw.text() if fw else "")
            l  = lw.currentText()  if lw else "TOUS"
            render_logs(f, l)

        filter_row \
            .add_button("⟳ ACTUALISER", lambda: (
                content.clear(), build_logs()
            ), name="btn-reload-logs") \
            .end()

        content.add_spacing(8)
        content.add_row() \
            .add_spacer(1) \
            .add_button(
                "▸ EFFACER LES TRACES",
                lambda: (_session_logs.clear(),
                         log("[LOGS] Journal effacé"),
                         content.clear(),
                         build_logs(),
                         ui.notify(f"[{ts()}] Journal vidé", "warning")),
                name="btn-clear-logs"
            )

    def build_chat():
        import ghost_chat as gc
        log("[CHAT] Module Ghost Chat ouvert")
        content.add_label("■ GHOST CHAT  —  E2E CHIFFRÉ", name="page-title")
        content.add_spacing(4)

        tabs = content.add_tabs(["CONNEXION", "CHAT", "HISTORIQUE", "PARAMÈTRES"])
        conn_tab = tabs["CONNEXION"]
        chat_tab = tabs["CHAT"]
        hist_tab = tabs["HISTORIQUE"]
        param_tab = tabs["PARAMÈTRES"]

        conn_tab.set_margins(16, 16, 16, 16).set_spacing(14)

        info_row = conn_tab.add_row([1, 1])
        info_row.set_spacing(12)
        info_row.add_column().set_margins(10, 10, 10, 10) \
            .add_label("VOTRE IP LOCALE") \
            .add_label(local_ip, name="conn-local-ip").end()
        info_row.add_column().set_margins(10, 10, 10, 10) \
            .add_label("FINGERPRINT SESSION") \
            .add_label("— en attente —", name="conn-fp").end()

        conn_tab.add_separator()
        conn_tab.add_label("MODE SERVEUR", name="conn-server-title")
        srv_row = conn_tab.add_row([1, 0, 0])
        srv_row.set_spacing(10)
        srv_row.add_input("Port d'écoute  ex: 9999", name="srv-port")

        conn_tab.add_separator()
        conn_tab.add_label("MODE CLIENT", name="conn-client-title")
        cli_row = conn_tab.add_row([2, 1, 0])
        cli_row.set_spacing(10)
        cli_row.add_input(f"IP du pair  ex: {local_ip}", name="cli-host")
        cli_row.add_input("Port  ex: 9999", name="cli-port")

        conn_tab.add_separator()
        pseudo_row = conn_tab.add_row([1, 0])
        pseudo_row.set_spacing(10)
        pseudo_row.add_input("Votre pseudo", name="chat-pseudo")

        conn_tab.add_spacing(6)
        conn_tab.add_label("— Déconnecté —", name="conn-status")

        def get_pseudo():
            w = conn_tab.get("chat-pseudo")
            return w.text().strip() if w and w.text().strip() else "GHOST"

        def _render_chat():
            msg_scroll.clear()
            if not _chat_history:
                msg_scroll.add_label("  — Aucun message —")
            else:
                for entry in _chat_history:
                    prefix = "▸" if entry.get("mine") else "◂"
                    icon = "✓" if entry.get("verified", True) else "⚠"
                    msg_scroll.add_label(
                        f"  {prefix} [{entry['ts']}] {entry['pseudo']} [{icon}] :  {entry['text']}"
                    )

            # Force le repaint du scroll area
            inner = msg_scroll._layout.parentWidget()
            if inner:
                inner.adjustSize()
                inner.update()
                scroll_area = inner.parent()
                if scroll_area:
                    scroll_area.update()
                    scroll_area.repaint()

        _render_chat_ref[0] = _render_chat

        def on_message(pseudo, text, verified):
            icon = "✓" if verified else "⚠"
            def apply_message():
                _chat_history.append({"pseudo": pseudo, "text": text,
                                      "ts": ts(), "verified": verified, "mine": False})
                render_chat = _render_chat_ref[0]
                if render_chat:
                    render_chat()
                log(f"[CHAT] Message reçu de {pseudo} [{icon}]")
                if _get_persist():
                    _autosave()
            ui_dispatch.invoke.emit(apply_message)

        def on_status(msg):
            def apply_status():
                w = conn_tab.get("conn-status")
                if w:
                    w.setText(msg)
                sess = _chat_session_ref[0]
                if sess and sess.fingerprint:
                    fw = conn_tab.get("conn-fp")
                    if fw:
                        fw.setText(sess.fingerprint)
                log(msg)
            ui_dispatch.invoke.emit(apply_status)

        def on_disconnect():
            def apply_disconnect():
                _chat_session_ref[0] = None
                w = conn_tab.get("conn-status")
                if w:
                    w.setText("— Déconnecté —")
                log("[CHAT] Session fermée")
                ui.notify(f"[{ts()}] Pair déconnecté", "warning")
            ui_dispatch.invoke.emit(apply_disconnect)

        def do_listen():
            pw = conn_tab.get("srv-port")
            port_str = pw.text().strip() if pw else ""
            if not port_str.isdigit():
                ui.notify("Port invalide", "warning");
                return
            pseudo = get_pseudo()
            if _chat_server_ref[0]:
                _chat_server_ref[0].stop()
            server = gc.GhostChatServer(
                int(port_str), pseudo, on_message, on_status, on_disconnect
            )
            _chat_server_ref[0] = server

            def poll_session():
                srv = _chat_server_ref[0]
                if srv:
                    sess = srv.get_session()
                    if sess:
                        _chat_session_ref[0] = sess
                        fw = conn_tab.get("conn-fp")
                        if fw and sess.fingerprint:
                            fw.setText(sess.fingerprint)
                    else:
                        QTimer.singleShot(300, poll_session)

            server.start()
            QTimer.singleShot(300, poll_session)
            log(f"[CHAT] Serveur démarré sur port {port_str}")
            ui.notify(f"[{ts()}] En écoute sur :{port_str}", "info")

        def do_connect():
            hw = conn_tab.get("cli-host")
            pw = conn_tab.get("cli-port")
            host = hw.text().strip() if hw else ""
            port_str = pw.text().strip() if pw else ""
            if not host or not port_str.isdigit():
                ui.notify("Host/port invalides", "warning");
                return
            sess = gc.connect_to(
                host, int(port_str), get_pseudo(),
                on_message, on_status, on_disconnect
            )
            if sess:
                _chat_session_ref[0] = sess
                ui.notify(f"[{ts()}] Connexion établie", "success")

        def do_disconnect():
            if _chat_session_ref[0]:
                _chat_session_ref[0].close()
                _chat_session_ref[0] = None
            if _chat_server_ref[0]:
                _chat_server_ref[0].stop()
                _chat_server_ref[0] = None
            on_disconnect()
            ui.notify(f"[{ts()}] Déconnecté", "info")

        srv_row.add_button("◉ ÉCOUTER", do_listen, name="btn-listen").end()
        cli_row.add_button("▸ CONNECTER", do_connect, name="btn-connect").end()
        pseudo_row.add_button("✕ DÉCONNECTER", do_disconnect, name="btn-disconnect").end()

        chat_tab.set_margins(16, 16, 16, 16).set_spacing(10)
        chat_tab.add_label("■ MESSAGES", name="section-title")
        chat_tab.add_spacing(4)

        msg_scroll = chat_tab.add_scroll(stretch=1)

        chat_tab.add_spacing(6)
        send_row = chat_tab.add_row([1, 0])
        send_row.set_spacing(8)
        send_row.add_input("Message…", name="chat-input")

        def do_send():
            sess = _chat_session_ref[0]
            if not sess or not sess.is_ready:
                ui.notify("Pas de session active", "warning");
                return
            iw = chat_tab.get("chat-input")
            text = iw.text().strip() if iw else ""
            if not text: return
            if sess.send(text):
                _chat_history.append({"pseudo": get_pseudo(), "text": text,
                                      "ts": ts(), "verified": True, "mine": True})
                _render_chat()
                iw.clear()
                if _get_persist(): _autosave()
            else:
                ui.notify("Envoi échoué", "error")

        iw = chat_tab.get("chat-input")
        if iw:
            iw.returnPressed.connect(do_send)

        send_row.add_button("▸ ENVOYER", do_send, name="btn-send").end()
        _render_chat()

        hist_tab.set_margins(16, 16, 16, 16).set_spacing(10)
        hist_tab.add_label("■ HISTORIQUE CHIFFRÉ", name="section-title")
        hist_tab.add_spacing(4)

        hist_ctrl = hist_tab.add_row([2, 1, 0, 0])
        hist_ctrl.set_spacing(8)
        hist_ctrl.add_input("Fichier  ex: session.ghc", name="hist-path")
        hist_ctrl.add_input("Mot de passe", name="hist-pw")

        def do_save():
            pw = hist_tab.get("hist-pw").text().strip()
            path = hist_tab.get("hist-path").text().strip() or "session.ghc"
            if not pw:
                ui.notify("Mot de passe requis", "warning");
                return
            if not _chat_history:
                ui.notify("Aucun message", "warning");
                return
            gc.save_history(path, pw, _chat_history)
            log(f"[CHAT] Historique sauvegardé → {path}")
            ui.notify(f"[{ts()}] Sauvegardé", "success")

        def do_load():
            pw = hist_tab.get("hist-pw").text().strip()
            path = hist_tab.get("hist-path").text().strip() or "session.ghc"
            if not pw:
                ui.notify("Mot de passe requis", "warning");
                return
            try:
                loaded = gc.load_history(path, pw)
                _chat_history.clear()
                _chat_history.extend(loaded)
                _render_chat()
                log(f"[CHAT] {len(loaded)} messages chargés")
                ui.notify(f"[{ts()}] {len(loaded)} messages chargés", "success")
            except Exception as e:
                ui.notify(f"Échec : {e}", "error")

        def do_clear():
            _chat_history.clear()
            _render_chat()
            log("[CHAT] Historique effacé")
            ui.notify(f"[{ts()}] Historique effacé", "warning")

        hist_ctrl.add_button("💾 SAUVER", do_save, name="btn-save").end()
        hist_tab.add_spacing(8)
        hist_scroll = hist_tab.add_scroll(stretch=1)
        for entry in _chat_history:
            prefix = "▸" if entry.get("mine") else "◂"
            hist_scroll.add_label(f"  {prefix} [{entry['ts']}] {entry['pseudo']} : {entry['text']}")
        hist_tab.add_spacing(8).add_row() \
            .add_button("📂 CHARGER", do_load, name="btn-load") \
            .add_spacer(1) \
            .add_button("▸ EFFACER HISTORIQUE", do_clear, name="btn-clear-hist")

        param_tab.set_margins(16, 16, 16, 16).set_spacing(12)
        param_tab.add_label("■ PARAMÈTRES", name="section-title").add_spacing(8)
        param_tab.add_checkbox("Sauvegarde automatique après chaque message",
                               name="persist-auto")
        param_tab.add_spacing(4)
        param_tab.add_label("Fichier auto-save  (mot de passe dans l'onglet Historique)")
        param_tab.add_input("session.ghc", name="persist-path")
        param_tab.add_spacing(16).add_separator().add_spacing(12)
        param_tab.add_label("PROTOCOLE", name="conn-server-title")
        for line in [
            "  Échange de clés  : X25519 (ECDH)",
            "  Dérivation       : HKDF-SHA256",
            "  Chiffrement      : AES-256-GCM",
            "  Signatures       : Ed25519",
            "  Persistance      : AES-256-GCM + PBKDF2 (390k iter)",
            "  Transport        : TCP direct — aucun serveur intermédiaire",
        ]:
            param_tab.add_label(line)

        def _get_persist():
            w = param_tab.get("persist-auto")
            return bool(w and w.isChecked())

        def _autosave():
            pw_w = hist_tab.get("hist-pw")
            path_w = param_tab.get("persist-path")
            pw = pw_w.text().strip() if pw_w else ""
            path = path_w.text().strip() if path_w else "session.ghc"
            if pw:
                gc.save_history(path, pw, _chat_history)


    log(f"[INIT] Ghost Terminal démarré — {user}@{hostname} ({local_ip})")
    build_sysmon()
    ui.run()




if __name__ == "__main__":
    main()
