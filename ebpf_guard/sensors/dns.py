"""Aprende que nombre corresponde a cada IP leyendo las respuestas DNS que pasan por la red.

Cubre el host y los contenedores, use cada programa la biblioteca que use. No ve DNS cifrado
(DoH/DoT). El nombre es una pista para la persona, no una prueba: quien controla un servidor
DNS puede responder lo que quiera.
"""
import ctypes as ct
import select
import socket
import struct
import threading
import time
from collections import OrderedDict

from ..enrichment import normalize_ip

_ETH_P_ALL = 0x0003
_SO_ATTACH_FILTER = 26
MAX_NAMES = 8192
MAX_PENDING = 2048
NAME_TTL = 3600.0
QUERY_TTL = 30.0

# Filtro del kernel: solo UDP con puerto 53 en origen o destino. El resto del trafico no llega a Python.
_FILTER = [
    (0x30, 0, 0, 0), (0x54, 0, 0, 0xF0), (0x15, 0, 9, 0x40),       # version == 4
    (0x30, 0, 0, 9), (0x15, 0, 14, 17),                            # protocolo UDP
    (0x28, 0, 0, 6), (0x45, 12, 0, 0x1FFF),                        # sin fragmentos sueltos
    (0xB1, 0, 0, 0), (0x48, 0, 0, 0), (0x15, 10, 0, 53),           # puerto de origen
    (0x48, 0, 0, 2), (0x15, 8, 7, 53),                             # puerto de destino
    (0x15, 0, 6, 0x60), (0x30, 0, 0, 6), (0x15, 0, 4, 17),         # version == 6, UDP
    (0x28, 0, 0, 40), (0x15, 3, 0, 53), (0x28, 0, 0, 42), (0x15, 1, 0, 53),
    (0x06, 0, 0, 0), (0x06, 0, 0, 0xFFFF),
]


def _read_name(msg: bytes, pos: int) -> tuple[str, int]:
    """Lee un nombre DNS, con compresion. Los saltos estan limitados: el mensaje puede ser malicioso."""
    labels: list[str] = []
    end = -1
    for _ in range(128):
        size = msg[pos]
        if size == 0:
            return ".".join(labels).lower(), (pos + 1 if end < 0 else end)
        if size & 0xC0 == 0xC0:
            if end < 0:
                end = pos + 2
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
            continue
        if size & 0xC0:
            break
        raw = msg[pos + 1:pos + 1 + size]
        labels.append("".join(chr(c) if 33 <= c < 127 else "?" for c in raw))
        pos += 1 + size
    raise ValueError("nombre DNS invalido")


def parse_dns(msg: bytes) -> tuple[int, bool, str, list[str]]:
    """Devuelve (id, es_respuesta, nombre_preguntado, ips). Lanza ValueError si no es valido."""
    try:
        qid, flags, qd, an = struct.unpack_from("!HHHH", msg, 0)
        if qd != 1:
            raise ValueError("se esperaba una pregunta")
        name, pos = _read_name(msg, 12)
        pos += 4
        ips = []
        if flags & 0x8000:
            for _ in range(min(an, 64)):
                _, pos = _read_name(msg, pos)
                rtype, _, _, size = struct.unpack_from("!HHIH", msg, pos)
                pos += 10
                data = msg[pos:pos + size]
                if len(data) != size:
                    raise ValueError("mensaje DNS cortado")
                pos += size
                if rtype == 1 and len(data) == 4:
                    ips.append(socket.inet_ntop(socket.AF_INET, data))
                elif rtype == 28 and len(data) == 16:
                    ips.append(normalize_ip(socket.inet_ntop(socket.AF_INET6, data)))
        return qid, bool(flags & 0x8000), name, ips
    except (IndexError, struct.error) as exc:
        raise ValueError("mensaje DNS cortado") from exc


class DnsWatcher:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._names: OrderedDict[str, dict[str, float]] = OrderedDict()
        self._pending: OrderedDict[tuple, float] = OrderedDict()
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.error = ""

    @property
    def active(self) -> bool:
        return self._sock is not None

    def start(self) -> bool:
        if self._sock is not None:
            return True
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(_ETH_P_ALL))
        except (OSError, AttributeError) as exc:
            self.error = f"Sin nombres de dominio (requiere root): {exc}"
            return False
        code = ct.create_string_buffer(b"".join(struct.pack("HBBI", *i) for i in _FILTER))
        sock.setsockopt(socket.SOL_SOCKET, _SO_ATTACH_FILTER, struct.pack("HL", len(_FILTER), ct.addressof(code)))
        sock.setblocking(False)
        self._stop.clear()
        self.error = ""
        self._sock = sock
        self._thread = threading.Thread(target=self._loop, args=(sock,), daemon=True, name="ebpf-guard-dns")
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1.5)
            self._thread = None
        with self._lock:
            if self._sock is not None:
                self._sock.close()
                self._sock = None

    def _loop(self, sock: socket.socket) -> None:
        while not self._stop.is_set():
            ready, _, _ = select.select([sock], [], [], 0.5)
            if ready:
                with self._lock:
                    self._drain()

    def _drain(self) -> None:
        for _ in range(500):
            if self._sock is None:
                return
            try:
                packet = self._sock.recv(65535)
            except OSError:
                return
            self._handle_packet(packet)

    def _handle_packet(self, pkt: bytes) -> None:
        try:
            if pkt[0] >> 4 == 4:
                head, src, dst = (pkt[0] & 15) * 4, pkt[12:16], pkt[16:20]
            else:
                head, src, dst = 40, pkt[8:24], pkt[24:40]
            sport, dport = struct.unpack_from("!HH", pkt, head)
            qid, is_reply, name, ips = parse_dns(pkt[head + 8:])
        except (IndexError, ValueError, struct.error):
            return
        t = time.monotonic()
        if not is_reply and dport == 53:
            self._pending[(src, sport, dst, qid, name)] = t
            while len(self._pending) > MAX_PENDING:
                self._pending.popitem(last=False)
        elif is_reply and sport == 53:
            # Solo se cree una respuesta si antes se vio su pregunta. No se borra: el mismo
            # paquete se ve varias veces al cruzar el puente de Docker.
            asked = self._pending.get((dst, dport, src, qid, name))
            if asked is not None and t - asked < QUERY_TTL:
                self.remember(name, ips)

    def remember(self, name: str, ips: list[str]) -> None:
        t = time.monotonic()
        for ip in ips:
            names = self._names.setdefault(ip, {})
            names.pop(name, None)
            names[name] = t
            while len(names) > 8:
                names.pop(next(iter(names)))
            self._names.move_to_end(ip)
        while len(self._names) > MAX_NAMES:
            self._names.popitem(last=False)

    def lookup(self, ip: str) -> list[str]:
        """Nombres recientes de una IP, el ultimo primero (varias webs pueden compartir IP)."""
        with self._lock:
            # La respuesta DNS llego al kernel antes que la conexion: vaciar aqui evita perder la carrera.
            self._drain()
            limit = time.monotonic() - NAME_TTL
            return [n for n, seen in reversed(self._names.get(ip, {}).items()) if seen >= limit]
