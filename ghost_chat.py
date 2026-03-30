"""
ghost_chat.py Module de communication chiffrée bout-en-bout
─────────────────────────────────────────────────────────────
Protocole :
  1. Handshake ECDH (X25519) → clé partagée éphémère
  2. HKDF-SHA256 → dérivation AES-256-GCM key + nonce_base
  3. Chaque message : AES-256-GCM(payload) + signature Ed25519
  4. Persistance optionnelle : historique chiffré AES-256-GCM
     avec clé dérivée via PBKDF2-HMAC-SHA256

Format d'un paquet TCP :
  [4 bytes big-endian : longueur] [JSON bytes]

Format JSON d'un message :
  {
    "type"  : "handshake" | "message" | "bye",
    "pubkey": "<hex>",          # type=handshake uniquement
    "sig_pub": "<hex>",         # type=handshake : clé pub Ed25519
    "ct"    : "<base64>",       # type=message : ciphertext AES-GCM
    "nonce" : "<hex>",          # type=message
    "sig"   : "<hex>",          # type=message : signature Ed25519 sur ct
    "ts"    : "<iso timestamp>" # type=message
  }
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import socket
import struct
import threading
from typing import Callable

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature


# ── Types ─────────────────────────────────────────────────────────────────── #

MessageCallback = Callable[[str, str, bool], None]   # (pseudo, texte, verified)
StatusCallback  = Callable[[str], None]              # (status_text)


# ── Utilitaires bas niveau ────────────────────────────────────────────────── #

def _send_packet(sock: socket.socket, data: dict) -> None:
    raw = json.dumps(data).encode()
    sock.sendall(struct.pack(">I", len(raw)) + raw)


def _recv_packet(sock: socket.socket) -> dict:
    header = _recv_exact(sock, 4)
    length = struct.unpack(">I", header)[0]
    if length > 10 * 1024 * 1024:  # 10 MB max
        raise ValueError("Paquet trop grand")
    raw = _recv_exact(sock, length)
    return json.loads(raw.decode())


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionResetError("Connexion fermée")
        buf += chunk
    return buf


def _ts() -> str:
    return datetime.datetime.now().strftime("%H:%M:%S")


# ── Persistence ───────────────────────────────────────────────────────────── #

def _derive_file_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390_000,
    )
    return kdf.derive(password.encode())


def save_history(path: str, password: str, messages: list[dict]) -> None:
    """Chiffre et sauvegarde l'historique sur disque."""
    salt  = os.urandom(16)
    key   = _derive_file_key(password, salt)
    nonce = os.urandom(12)
    raw   = json.dumps(messages, ensure_ascii=False).encode()
    ct    = AESGCM(key).encrypt(nonce, raw, None)
    with open(path, "wb") as f:
        f.write(salt + nonce + ct)


def load_history(path: str, password: str) -> list[dict]:
    """Déchiffre et charge l'historique depuis le disque."""
    with open(path, "rb") as f:
        blob = f.read()
    salt, nonce, ct = blob[:16], blob[16:28], blob[28:]
    key = _derive_file_key(password, salt)
    raw = AESGCM(key).decrypt(nonce, ct, None)
    return json.loads(raw.decode())


# ── Session de chat chiffrée ──────────────────────────────────────────────── #

class GhostChatSession:
    """
    Gère une session de chat E2E chiffrée sur un socket TCP déjà connecté.
    Thread-safe — réception dans un thread dédié.
    """

    def __init__(
        self,
        sock: socket.socket,
        pseudo: str,
        on_message: MessageCallback,
        on_status: StatusCallback,
        on_disconnect: Callable[[], None],
    ):
        self._sock           = sock
        self._pseudo         = pseudo
        self._on_message     = on_message
        self._on_status      = on_status
        self._on_disconnect  = on_disconnect

        self._shared_key: bytes | None     = None
        self._peer_sig_pub: Ed25519PublicKey | None = None
        self._ready          = threading.Event()
        self._closed         = False
        self._msg_counter    = 0           # nonce séquentiel pour éviter les replays
        self._lock           = threading.Lock()

        # Clés éphémères X25519
        self._x_priv = X25519PrivateKey.generate()
        self._x_pub  = self._x_priv.public_key()

        # Clés de signature Ed25519
        self._ed_priv = Ed25519PrivateKey.generate()
        self._ed_pub  = self._ed_priv.public_key()

    # ── Démarrage ────────────────────────────────────────────────────────── #

    def start_as_server(self) -> None:
        """Initiateur = serveur : envoie sa pub en premier."""
        threading.Thread(target=self._handshake_server, daemon=True).start()

    def start_as_client(self) -> None:
        """Connecteur = client : attend la pub du serveur."""
        threading.Thread(target=self._handshake_client, daemon=True).start()

    # ── Handshake ────────────────────────────────────────────────────────── #

    def _pub_bytes(self) -> str:
        return self._x_pub.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw
        ).hex()

    def _ed_pub_bytes(self) -> str:
        return self._ed_pub.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw
        ).hex()

    def _derive_shared(self, peer_x_pub_hex: str) -> None:
        peer_pub  = X25519PublicKey.from_public_bytes(bytes.fromhex(peer_x_pub_hex))
        raw_shared = self._x_priv.exchange(peer_pub)
        self._shared_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"ghost-chat-v1",
        ).derive(raw_shared)

    def _handshake_server(self) -> None:
        try:
            _send_packet(self._sock, {
                "type":    "handshake",
                "pubkey":  self._pub_bytes(),
                "sig_pub": self._ed_pub_bytes(),
                "pseudo":  self._pseudo,
            })
            pkt = _recv_packet(self._sock)
            if pkt.get("type") != "handshake":
                raise ValueError("Handshake invalide")
            self._derive_shared(pkt["pubkey"])
            self._peer_sig_pub = Ed25519PublicKey.from_public_bytes(
                bytes.fromhex(pkt["sig_pub"])
            )
            peer_pseudo = pkt.get("pseudo", "???")
            fp = self._fingerprint()
            self._on_status(
                f"[{_ts()}] ✓ Handshake OK avec {peer_pseudo} — "
                f"Fingerprint: {fp}"
            )
            self._ready.set()
            self._recv_loop()
        except Exception as e:
            self._on_status(f"[{_ts()}] ✗ Handshake échoué : {e}")
            self._close()

    def _handshake_client(self) -> None:
        try:
            pkt = _recv_packet(self._sock)
            if pkt.get("type") != "handshake":
                raise ValueError("Handshake invalide")
            peer_pseudo = pkt.get("pseudo", "???")
            self._derive_shared(pkt["pubkey"])
            self._peer_sig_pub = Ed25519PublicKey.from_public_bytes(
                bytes.fromhex(pkt["sig_pub"])
            )
            _send_packet(self._sock, {
                "type":    "handshake",
                "pubkey":  self._pub_bytes(),
                "sig_pub": self._ed_pub_bytes(),
                "pseudo":  self._pseudo,
            })
            fp = self._fingerprint()
            self._on_status(
                f"[{_ts()}] ✓ Connecté à {peer_pseudo} — "
                f"Fingerprint: {fp}"
            )
            self._ready.set()
            self._recv_loop()
        except Exception as e:
            self._on_status(f"[{_ts()}] ✗ Handshake échoué : {e}")
            self._close()

    def _fingerprint(self) -> str:
        """Fingerprint visuel de la clé partagée (à comparer vocalement)."""
        h = hashlib.sha256(self._shared_key).hexdigest()
        return " ".join(h[i:i+4].upper() for i in range(0, 16, 4))

    # ── Envoi ─────────────────────────────────────────────────────────────── #

    def send(self, text: str) -> bool:
        if not self._ready.is_set() or self._closed:
            return False
        with self._lock:
            self._msg_counter += 1
            nonce = os.urandom(12)
            payload = json.dumps({
                "text":    text,
                "pseudo":  self._pseudo,
                "counter": self._msg_counter,
            }).encode()
            ct  = AESGCM(self._shared_key).encrypt(nonce, payload, None)
            sig = self._ed_priv.sign(ct)
            try:
                _send_packet(self._sock, {
                    "type":  "message",
                    "ct":    base64.b64encode(ct).decode(),
                    "nonce": nonce.hex(),
                    "sig":   sig.hex(),
                    "ts":    _ts(),
                })
                return True
            except Exception:
                self._close()
                return False

    # ── Réception ─────────────────────────────────────────────────────────── #

    def _recv_loop(self) -> None:
        while not self._closed:
            try:
                pkt = _recv_packet(self._sock)
            except Exception:
                break

            if pkt.get("type") == "bye":
                self._on_status(f"[{_ts()}] Pair déconnecté")
                break

            if pkt.get("type") == "message":
                self._handle_message(pkt)

        self._close()

    def _handle_message(self, pkt: dict) -> None:
        try:
            ct    = base64.b64decode(pkt["ct"])
            nonce = bytes.fromhex(pkt["nonce"])
            sig   = bytes.fromhex(pkt["sig"])

            # Vérification signature
            verified = True
            try:
                self._peer_sig_pub.verify(sig, ct)
            except InvalidSignature:
                verified = False

            # Déchiffrement
            plain = AESGCM(self._shared_key).decrypt(nonce, ct, None)
            data  = json.loads(plain.decode())
            self._on_message(data.get("pseudo", "?"), data["text"], verified)

        except Exception as e:
            self._on_status(f"[{_ts()}] ✗ Message corrompu : {e}")

    # ── Fermeture ─────────────────────────────────────────────────────────── #

    def close(self) -> None:
        if not self._closed:
            try:
                _send_packet(self._sock, {"type": "bye"})
            except Exception:
                pass
            self._close()

    def _close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._sock.close()
        except Exception:
            pass
        self._on_disconnect()

    # ── Infos ─────────────────────────────────────────────────────────────── #

    @property
    def is_ready(self) -> bool:
        return self._ready.is_set() and not self._closed

    @property
    def fingerprint(self) -> str | None:
        if self._shared_key:
            return self._fingerprint()
        return None


# ── Serveur d'écoute ─────────────────────────────────────────────────────── #

class GhostChatServer:
    """
    Écoute sur un port TCP et accepte une connexion entrante.
    Appelle on_session(GhostChatSession) quand un client se connecte.
    """

    def __init__(
        self,
        port: int,
        pseudo: str,
        on_message: MessageCallback,
        on_status: StatusCallback,
        on_disconnect: Callable[[], None],
    ):
        self._port          = port
        self._pseudo        = pseudo
        self._on_message    = on_message
        self._on_status     = on_status
        self._on_disconnect = on_disconnect
        self._server_sock: socket.socket | None = None
        self._session: GhostChatSession | None  = None
        self._stop_event    = threading.Event()

    def start(self) -> None:
        threading.Thread(target=self._listen, daemon=True).start()

    def _listen(self) -> None:
        try:
            if socket.has_ipv6:
                self._server_sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                self._server_sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            else:
                self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._server_sock.bind(("", self._port))
            self._server_sock.listen(1)
            self._server_sock.settimeout(1.0)
            self._on_status(f"[{_ts()}] ◉ En écoute sur le port {self._port}…")

            while not self._stop_event.is_set():
                try:
                    conn, addr = self._server_sock.accept()
                    self._on_status(f"[{_ts()}] ← Connexion de {addr[0]}:{addr[1]}")
                    self._session = GhostChatSession(
                        conn, self._pseudo,
                        self._on_message, self._on_status, self._on_disconnect
                    )
                    self._session.start_as_server()
                    break
                except socket.timeout:
                    continue
        except Exception as e:
            self._on_status(f"[{_ts()}] ✗ Erreur serveur : {e}")
        finally:
            if self._server_sock:
                self._server_sock.close()

    def stop(self) -> None:
        self._stop_event.set()
        if self._session:
            self._session.close()

    def get_session(self) -> GhostChatSession | None:
        return self._session


# ── Client ────────────────────────────────────────────────────────────────── #

def connect_to(
    host: str,
    port: int,
    pseudo: str,
    on_message: MessageCallback,
    on_status: StatusCallback,
    on_disconnect: Callable[[], None],
) -> GhostChatSession | None:
    """Connexion sortante — retourne la session ou None si échec."""
    try:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(5.0)
        if family == socket.AF_INET6:
            sock.connect((host, port, 0, 0))
        else:
            sock.connect((host, port))
        sock.settimeout(None)
        on_status(f"[{_ts()}] → Connecté à {host}:{port}")
        session = GhostChatSession(
            sock, pseudo, on_message, on_status, on_disconnect
        )
        session.start_as_client()
        return session
    except Exception as e:
        on_status(f"[{_ts()}] ✗ Connexion échouée : {e}")
        return None