from PySide6.QtCore import QTimer

def build_chat(
    content, ui, log, ts,
    _chat_server_ref, _chat_session_ref,
    _chat_history, local_ip
):

    log("[CHAT] Module Ghost Chat ouvert")
    content.add_label("■ GHOST CHAT  —  E2E CHIFFRÉ", name="page-title")
    content.add_spacing(4)

    # ── Onglets : Connexion / Chat / Historique / Persistance ────────────── #

    tabs = content.add_tabs(["CONNEXION", "CHAT", "HISTORIQUE", "PARAMÈTRES"])

    conn_tab = tabs["CONNEXION"]
    chat_tab = tabs["CHAT"]
    hist_tab = tabs["HISTORIQUE"]
    param_tab = tabs["PARAMÈTRES"]

    conn_tab.set_margins(16, 16, 16, 16).set_spacing(14)

    # Infos locales
    info_row = conn_tab.add_row([1, 1])
    info_row.set_spacing(12)
    info_row.add_column() \
        .set_margins(10, 10, 10, 10) \
        .add_label("VOTRE IP LOCALE", name="conn-ip-lbl") \
        .add_label(local_ip, name="conn-local-ip") \
        .end()
    info_row.add_column() \
        .set_margins(10, 10, 10, 10) \
        .add_label("FINGERPRINT", name="conn-fp-lbl") \
        .add_label("— en attente de connexion —", name="conn-fp") \
        .end()

    conn_tab.add_separator()

    # Mode serveur
    conn_tab.add_label("MODE SERVEUR : attendre une connexion entrante",
                       name="conn-server-title")
    srv_row = conn_tab.add_row([1, 0, 0])
    srv_row.set_spacing(10)
    srv_row.add_input("Port d'écoute  ex: 9999", name="srv-port")

    # Mode client
    conn_tab.add_separator()
    conn_tab.add_label("MODE CLIENT : se connecter à un pair",
                       name="conn-client-title")
    cli_row = conn_tab.add_row([2, 1, 0])
    cli_row.set_spacing(10)
    cli_row.add_input(f"IP du pair  ex: {local_ip}", name="cli-host")
    cli_row.add_input("Port  ex: 9999", name="cli-port")

    # Pseudo commun
    conn_tab.add_separator()
    pseudo_row = conn_tab.add_row([1, 0])
    pseudo_row.set_spacing(10)
    pseudo_row.add_input("Votre pseudo", name="chat-pseudo")

    # Statut connexion
    conn_tab.add_spacing(6)
    conn_tab.add_label("— Déconnecté —", name="conn-status")

    # ── Callbacks de session ─────────────────────────────────────────────── #

    def get_pseudo() -> str:
        w = conn_tab.get("chat-pseudo")
        return w.text().strip() if w and w.text().strip() else "GHOST"

    def on_message(pseudo, text, verified):
        icon = "✓" if verified else "⚠"
        _chat_history.append({"pseudo": pseudo, "text": text,
                              "ts": ts(), "verified": verified, "mine": False})
        if _render_chat_ref[0]:  # ← via la ref
            QTimer.singleShot(0, _render_chat_ref[0])  # ← pas _render_chat direct
        log(f"[CHAT] Message reçu de {pseudo} [{icon}]")
        if _get_persist():
            _autosave()

    def on_status(msg: str):
        w = conn_tab.get("conn-status")
        if w:
            w.setText(msg)
        log(msg)

        # Mise à jour fingerprint
        sess = _chat_session_ref[0]
        if sess and sess.fingerprint:
            fw = conn_tab.get("conn-fp")
            if fw:
                fw.setText(sess.fingerprint)

    def on_disconnect():
        w = conn_tab.get("conn-status")
        if w:
            w.setText("— Déconnecté —")
        _chat_session_ref[0] = None
        log("[CHAT] Session fermée")
        ui.notify(f"[{ts()}] Pair déconnecté", "warning")

    # ── Bouton ÉCOUTER ───────────────────────────────────────────────────── #

    def do_listen():
        pw = conn_tab.get("srv-port")
        port_str = pw.text().strip() if pw else ""
        if not port_str.isdigit():
            ui.notify("Port invalide", "warning")
            return
        port   = int(port_str)
        pseudo = get_pseudo()

        if _chat_server_ref[0]:
            _chat_server_ref[0].stop()

        server = __import__("ghost_chat").GhostChatServer(
            port, pseudo, on_message, on_status, on_disconnect
        )
        _chat_server_ref[0] = server

        def on_accept_wrapper(msg):
            on_status(msg)
            # Récupère la session dès qu'elle est créée
            from PySide6.QtCore import QTimer
            def check():
                srv = _chat_server_ref[0]
                if srv:
                    sess = srv.get_session()
                    if sess:
                        _chat_session_ref[0] = sess
                    else:
                        QTimer.singleShot(200, check)
            QTimer.singleShot(200, check)

        server._on_status = on_accept_wrapper
        server.start()
        log(f"[CHAT] Serveur démarré sur port {port}")
        ui.notify(f"[{ts()}] En écoute sur :{port}", "info")

    srv_row.add_button("◉ ÉCOUTER", do_listen, name="btn-listen")
    srv_row.end()

    # ── Bouton CONNECTER ─────────────────────────────────────────────────── #

    def do_connect():
        hw = conn_tab.get("cli-host")
        pw = conn_tab.get("cli-port")
        host     = hw.text().strip() if hw else ""
        port_str = pw.text().strip() if pw else ""
        if not host or not port_str.isdigit():
            ui.notify("Host/port invalides", "warning")
            return
        pseudo = get_pseudo()
        log(f"[CHAT] Connexion vers {host}:{port_str}")
        import ghost_chat
        sess = ghost_chat.connect_to(
            host, int(port_str), pseudo,
            on_message, on_status, on_disconnect
        )
        if sess:
            _chat_session_ref[0] = sess
            ui.notify(f"[{ts()}] Connexion établie", "success")

    cli_row.add_button("▸ CONNECTER", do_connect, name="btn-connect")
    cli_row.end()

    # ── Bouton DÉCONNECTER ───────────────────────────────────────────────── #

    def do_disconnect():
        if _chat_session_ref[0]:
            _chat_session_ref[0].close()
            _chat_session_ref[0] = None
        if _chat_server_ref[0]:
            _chat_server_ref[0].stop()
            _chat_server_ref[0] = None
        on_disconnect()
        ui.notify(f"[{ts()}] Déconnecté", "info")

    pseudo_row.add_button("✕ DÉCONNECTER", do_disconnect, name="btn-disconnect")
    pseudo_row.end()

    chat_tab.set_margins(16, 16, 16, 16).set_spacing(10)

    chat_tab.add_label("■ MESSAGES CHIFFRÉS", name="section-title")
    chat_tab.add_spacing(4)

    msg_scroll = chat_tab.add_scroll(stretch=1)

    chat_tab.add_spacing(6)
    send_row = chat_tab.add_row([1, 0])
    send_row.set_spacing(8)
    send_row.add_input("Message chiffré…", name="chat-input")

    def do_send():
        sess = _chat_session_ref[0]
        if not sess or not sess.is_ready:
            ui.notify("Pas de session active : connectez-vous d'abord", "warning")
            return
        iw = chat_tab.get("chat-input")
        if not iw:
            return
        text = iw.text().strip()
        if not text:
            return
        pseudo = get_pseudo()
        if sess.send(text):
            entry = {"pseudo": pseudo, "text": text, "ts": ts(),
                     "verified": True, "mine": True}
            _chat_history.append(entry)
            _render_chat()
            iw.clear()
            log(f"[CHAT] Message envoyé ({len(text)} chars)")
            if _get_persist():
                _autosave()
        else:
            ui.notify("Envoi échoué", "error")

    # Enter pour envoyer
    iw = chat_tab.get("chat-input")
    if iw:
        iw.returnPressed.connect(do_send)

    send_row.add_button("▸ ENVOYER", do_send, name="btn-send")
    send_row.end()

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
        inner = msg_scroll._layout.parentWidget()
        if inner:
            inner.adjustSize()
            inner.update()
            scroll_area = inner.parent()
            if scroll_area:
                scroll_area.update()
                scroll_area.repaint()

    _render_chat_ref[0] = _render_chat

    hist_tab.set_margins(16, 16, 16, 16).set_spacing(10)
    hist_tab.add_label("■ HISTORIQUE CHIFFRÉ", name="section-title")
    hist_tab.add_spacing(4)

    hist_row = hist_tab.add_row([2, 1, 0, 0])
    hist_row.set_spacing(8)
    hist_row.add_input("Chemin fichier  ex: session.ghc", name="hist-path")
    hist_row.add_input("Mot de passe", name="hist-pw")

    def do_save():
        import ghost_chat as gc
        pw  = hist_tab.get("hist-pw")
        ph  = hist_tab.get("hist-path")
        password = pw.text().strip() if pw else ""
        path     = ph.text().strip() if ph else "session.ghc"
        if not password:
            ui.notify("Mot de passe requis", "warning")
            return
        if not _chat_history:
            ui.notify("Aucun message à sauvegarder", "warning")
            return
        gc.save_history(path, password, _chat_history)
        log(f"[CHAT] Historique sauvegardé → {path}")
        ui.notify(f"[{ts()}] Historique chiffré sauvegardé", "success")

    def do_load():
        import ghost_chat as gc
        pw  = hist_tab.get("hist-pw")
        ph  = hist_tab.get("hist-path")
        password = pw.text().strip() if pw else ""
        path     = ph.text().strip() if ph else "session.ghc"
        if not password:
            ui.notify("Mot de passe requis", "warning")
            return
        try:
            loaded = gc.load_history(path, password)
            _chat_history.clear()
            _chat_history.extend(loaded)
            _render_chat()
            log(f"[CHAT] {len(loaded)} messages chargés depuis {path}")
            ui.notify(f"[{ts()}] {len(loaded)} messages chargés", "success")
        except Exception as e:
            ui.notify(f"Échec chargement : {e}", "error")

    hist_row.add_button("💾 SAUVER",  do_save, name="btn-save-hist")
    hist_row.add_button("📂 CHARGER", do_load, name="btn-load-hist")
    hist_row.end()

    hist_tab.add_spacing(8)
    hist_tab.add_label(f"Session en cours : {len(_chat_history)} message(s)",
                       name="hist-count")

    hist_scroll = hist_tab.add_scroll(stretch=1)
    for entry in _chat_history:
        prefix = "▸" if entry.get("mine") else "◂"
        hist_scroll.add_label(
            f"  {prefix} [{entry['ts']}] {entry['pseudo']} : {entry['text']}"
        )

    def do_clear_hist():
        _chat_history.clear()
        _render_chat()
        w = hist_tab.get("hist-count")
        if w:
            w.setText("Session en cours : 0 message(s)")
        log("[CHAT] Historique effacé")
        ui.notify(f"[{ts()}] Historique effacé", "warning")

    hist_tab.add_spacing(8) \
            .add_row() \
            .add_spacer(1) \
            .add_button("▸ EFFACER HISTORIQUE", do_clear_hist, name="btn-clear-hist")

    param_tab.set_margins(16, 16, 16, 16).set_spacing(12)
    param_tab.add_label("■ PARAMÈTRES", name="section-title")
    param_tab.add_spacing(8)

    param_tab.add_checkbox(
        "Sauvegarde automatique après chaque message",
        name="persist-auto"
    )
    param_tab.add_spacing(4)
    param_tab.add_label("Fichier auto-save  (nécessite un mot de passe dans l'onglet Historique)")
    param_tab.add_input("session.ghc", name="persist-path")

    param_tab.add_spacing(16)
    param_tab.add_separator()
    param_tab.add_spacing(12)
    param_tab.add_label("PROTOCOLE  (lecture seule)", name="conn-server-title")
    param_tab.add_spacing(4)
    for line in [
        "  Échange de clés  : X25519 (ECDH)",
        "  Dérivation clé   : HKDF-SHA256",
        "  Chiffrement      : AES-256-GCM",
        "  Signatures       : Ed25519",
        "  Persistance      : AES-256-GCM + PBKDF2-HMAC-SHA256 (390 000 itérations)",
        "  Transport        : TCP direct (pas de serveur intermédiaire)",
    ]:
        param_tab.add_label(line)

    def _get_persist() -> bool:
        w = param_tab.get("persist-auto")
        return bool(w and w.isChecked())

    def _autosave():
        import ghost_chat as gc
        pw_w   = hist_tab.get("hist-pw")
        path_w = param_tab.get("persist-path")
        password = pw_w.text().strip()   if pw_w   else ""
        path     = path_w.text().strip() if path_w else "session.ghc"
        if password:
            gc.save_history(path, password, _chat_history)