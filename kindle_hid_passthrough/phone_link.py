#!/usr/bin/env python3
"""Phone link: a GATT client pipe on localhost (docs/phone-link.md).

A local program names a GATT service and two of its characteristics. The
daemon finds a peripheral advertising that service, connects, secures the
link, then relays bytes between the TCP socket and the characteristics. It
never looks inside them: message formats belong to the client and the
peripheral.

The server outlives HIDHost rebuilds, so it reaches the radio through a
callable that returns the current host, or None while Bluetooth is down.
"""

import asyncio
import json
import os
import re
import struct
import time
from dataclasses import dataclass
from typing import Callable, Optional

from bumble.core import UUID, AdvertisingData
from bumble.device import Peer
from bumble.gatt import Characteristic
from bumble.hci import HCI_COMMAND_DISALLOWED_ERROR, HCI_Error, OwnAddressType

from config import config, normalize_addr
from logging_utils import errstr, log

__all__ = ['PhoneLinkServer', 'PeerRegistry', 'LinkError', 'Handshake',
           'parse_handshake', 'encode_frame', 'read_frame']

VERSION = 1
HANDSHAKE_TIMEOUT = 5.0
HANDSHAKE_LIMIT = 1024
DEFAULT_TIMEOUT = 20.0
MAX_TIMEOUT = 120.0
ATT_MTU = 517
MAX_ATT_VALUE = 512
WRITE_TIMEOUT = 15.0
END_TIMEOUT = 5.0
CLIENT_POLL = 0.2    # how often to check, while opening, that the client is still there
SCAN_START_RETRIES = 3
SCAN_START_RETRY_DELAY = 0.5

FRAME_WRITE = 0x01   # client -> daemon
FRAME_DATA = 0x01    # daemon -> client
FRAME_EVENT = 0x02   # daemon -> client
_HEADER = struct.Struct('>BH')

# What a timeout means depends on how far the connection got.
_TIMEOUT_ERRORS = {
    'scan': 'not_found',
    'connect': 'connect_failed',
    'secure': 'pairing_failed',
    'discover': 'connect_failed',
}

_UUID_RE = re.compile(
    r'^([0-9a-fA-F]{4}|[0-9a-fA-F]{8}'
    r'|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$')
_ADDR_RE = re.compile(r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$')

_SERVICE_LISTS = (
    AdvertisingData.COMPLETE_LIST_OF_16_BIT_SERVICE_CLASS_UUIDS,
    AdvertisingData.INCOMPLETE_LIST_OF_16_BIT_SERVICE_CLASS_UUIDS,
    AdvertisingData.COMPLETE_LIST_OF_32_BIT_SERVICE_CLASS_UUIDS,
    AdvertisingData.INCOMPLETE_LIST_OF_32_BIT_SERVICE_CLASS_UUIDS,
    AdvertisingData.COMPLETE_LIST_OF_128_BIT_SERVICE_CLASS_UUIDS,
    AdvertisingData.INCOMPLETE_LIST_OF_128_BIT_SERVICE_CLASS_UUIDS,
)


class LinkError(Exception):
    """A failure reported to the client with one of the contract's codes."""

    def __init__(self, code: str, message: str = ''):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


class _Ended(Exception):
    """The session ended for a reason that is not the client's fault."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# ==================== WIRE FORMAT ====================

@dataclass(frozen=True)
class Handshake:
    service: str
    write: str
    notify: str
    pair: bool = False
    peer: Optional[str] = None
    timeout: float = DEFAULT_TIMEOUT


def _is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def parse_handshake(line: bytes) -> Handshake:
    """Validate the client's handshake line, raising bad_handshake."""
    def bad(message):
        return LinkError('bad_handshake', message)

    try:
        req = json.loads(line.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        raise bad('handshake is not a line of JSON')
    if not isinstance(req, dict):
        raise bad('handshake must be a JSON object')
    if type(req.get('v')) is not int or req['v'] != VERSION:
        raise bad(f'unsupported version {req.get("v")!r}, expected {VERSION}')

    uuids = {}
    for field in ('service', 'write', 'notify'):
        value = req.get(field)
        if not isinstance(value, str) or not _UUID_RE.match(value):
            raise bad(f'{field} must be a 16-bit, 32-bit or 128-bit UUID string')
        uuids[field] = value

    pair = req.get('pair', False)
    if not isinstance(pair, bool):
        raise bad('pair must be true or false')

    peer = req.get('peer')
    if peer is not None:
        if not isinstance(peer, str) or not _ADDR_RE.match(peer):
            raise bad('peer must be an address like AA:BB:CC:DD:EE:FF')
        peer = normalize_addr(peer)

    timeout = req.get('timeout', DEFAULT_TIMEOUT)
    if not _is_number(timeout) or not 0 < timeout <= MAX_TIMEOUT:
        raise bad(f'timeout must be a number of seconds, above 0 and at most {MAX_TIMEOUT:g}')

    return Handshake(pair=pair, peer=peer, timeout=float(timeout), **uuids)


def encode_frame(ftype: int, payload: bytes) -> bytes:
    return _HEADER.pack(ftype, len(payload)) + payload


def encode_event(**fields) -> bytes:
    return encode_frame(FRAME_EVENT, json.dumps(fields).encode('utf-8'))


async def read_frame(reader) -> Optional[tuple]:
    """Next (type, payload) from the client, or None at a clean end of stream."""
    try:
        header = await reader.readexactly(_HEADER.size)
    except asyncio.IncompleteReadError as e:
        if not e.partial:
            return None
        raise LinkError('bad_frame', 'stream ended inside a frame header')
    ftype, length = _HEADER.unpack(header)
    try:
        payload = await reader.readexactly(length)
    except asyncio.IncompleteReadError:
        raise LinkError('bad_frame', 'stream ended inside a frame')
    return ftype, payload


def advertises_service(advertisement, uuid) -> bool:
    for kind in _SERVICE_LISTS:
        for listed in advertisement.data.get_all(kind):
            if uuid in (listed if isinstance(listed, list) else [listed]):
                return True
    return False


# ==================== PEERS ====================

class PeerRegistry:
    """Identity addresses of peripherals bonded through the phone link.

    Their bonds share the daemon's key store with HID devices, and the HID
    code treats bonded addresses as devices it may serve. This list is how
    it tells them apart. It is also the set a client may connect to without
    pairing.
    """

    def __init__(self, path: str):
        self.path = path

    def load(self) -> set:
        try:
            with open(self.path) as f:
                data = json.load(f)
        except (OSError, ValueError):
            return set()
        if not isinstance(data, list):
            return set()
        return {normalize_addr(a) for a in data if isinstance(a, str)}

    def __contains__(self, address: str) -> bool:
        return normalize_addr(address) in self.load()

    def add(self, address: str):
        peers = self.load()
        address = normalize_addr(address)
        if address in peers:
            return
        peers.add(address)
        self._save(peers)

    def remove(self, address: str) -> bool:
        """Forget a peer. True if it was listed."""
        peers = self.load()
        address = normalize_addr(address)
        if address not in peers:
            return False
        peers.discard(address)
        self._save(peers)
        return True

    def _save(self, peers: set):
        tmp = self.path + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(sorted(peers), f)
        os.replace(tmp, self.path)


# ==================== BLE SIDE ====================

class BleLink:
    """One GATT client connection to the peripheral a handshake asks for."""

    def __init__(self, host, handshake: Handshake, registry: PeerRegistry,
                 on_data: Callable[[bytes], None]):
        self.host = host
        self.handshake = handshake
        self.registry = registry
        self.on_data = on_data
        self.service_uuid = UUID(handshake.service)
        self.write_uuid = UUID(handshake.write)
        self.notify_uuid = UUID(handshake.notify)

        self.stage = 'scan'
        self.connection = None
        self.peer = None
        self.write_char = None
        self.paired = False
        self.mtu = 23
        self.disconnected = asyncio.Event()
        self.disconnect_reason = None

    @property
    def identity(self) -> Optional[str]:
        if self.connection is None:
            return None
        return normalize_addr(str(self.connection.peer_address))

    @property
    def max_write(self) -> int:
        return min(self.mtu - 3, MAX_ATT_VALUE)

    async def open(self, deadline: float):
        device = self.host.device
        async with self.host.exclusive_radio():
            advertisement = await self._find(device, deadline)
            self.stage = 'connect'
            try:
                self.connection = await device.connect(
                    advertisement.address,
                    own_address_type=OwnAddressType.PUBLIC,
                    timeout=max(1.0, deadline - time.monotonic()))
            except asyncio.CancelledError:
                raise
            except Exception as e:
                raise LinkError('connect_failed', errstr(e))
        self.connection.on('disconnection', self._on_disconnection)
        log.info(f"[Link] Connected to {self.identity}")

        self.stage = 'secure'
        await self._secure(device)

        self.stage = 'discover'
        await self._discover()

    async def _find(self, device, deadline: float):
        """Scan until a peripheral the handshake allows advertises the service."""
        handshake = self.handshake
        bonded = self.registry.load()
        found = asyncio.get_running_loop().create_future()

        def on_advertisement(advertisement):
            if found.done() or not advertisement.is_connectable:
                return
            if not advertises_service(advertisement, self.service_uuid):
                return
            identity = self._identity_of(device, advertisement.address, bonded)
            if handshake.peer and identity != handshake.peer:
                return
            if not handshake.pair and identity not in bonded:
                return
            found.set_result(advertisement)

        device.on('advertisement', on_advertisement)
        scanning = False
        try:
            for attempt in range(SCAN_START_RETRIES + 1):
                try:
                    await device.start_scanning(
                        legacy=True,
                        scan_interval=config.ble_scan_interval_ms,
                        scan_window=config.ble_scan_window_ms,
                        own_address_type=OwnAddressType.PUBLIC,
                        filter_duplicates=True,
                    )
                    break
                except HCI_Error as e:
                    # Some controllers are still leaving the initiating state
                    # from the BLE HID connect window this request just cut short.
                    if (e.error_code != HCI_COMMAND_DISALLOWED_ERROR
                            or attempt == SCAN_START_RETRIES):
                        raise
                    await asyncio.sleep(SCAN_START_RETRY_DELAY)
            scanning = True
            remaining = deadline - time.monotonic()
            try:
                return await asyncio.wait_for(found, timeout=max(0.0, remaining))
            except asyncio.TimeoutError:
                which = 'a bonded peripheral' if not handshake.pair else 'a peripheral'
                raise LinkError('not_found', f'no {which} advertising {handshake.service} '
                                             f'within {handshake.timeout:g} s')
        finally:
            device.remove_listener('advertisement', on_advertisement)
            if scanning:
                try:
                    await device.stop_scanning(legacy=True)
                except Exception:
                    pass

    @staticmethod
    def _identity_of(device, address, bonded: set) -> str:
        """The address an advertiser is bonded under, resolving rotating ones."""
        normalized = normalize_addr(str(address))
        if normalized in bonded:
            return normalized
        resolver = getattr(device, 'address_resolver', None)
        if resolver is not None:
            try:
                resolved = resolver.resolve(address)
            except Exception:
                resolved = None
            if resolved is not None:
                return normalize_addr(str(resolved))
        return normalized

    async def _secure(self, device):
        """Encrypt with the stored bond, or pair when the handshake allows it."""
        connection = self.connection
        keys = None
        if device.keystore is not None:
            keys = await device.keystore.get(str(connection.peer_address))
        if keys is not None:
            try:
                await connection.encrypt()
                return
            except asyncio.CancelledError:
                raise
            except Exception as e:
                if not self.handshake.pair:
                    raise LinkError('pairing_failed', f'stored bond rejected: {errstr(e)}')
                log.info(f"[Link] Stored bond rejected ({errstr(e)}), pairing again")
        elif not self.handshake.pair:
            raise LinkError('pairing_failed', 'no bond with this peripheral')

        log.info(f"[Link] Pairing with {self.identity}")
        try:
            await connection.pair()
            if not connection.is_encrypted:
                await connection.encrypt()
        except asyncio.CancelledError:
            raise
        except Exception as e:
            raise LinkError('pairing_failed', errstr(e))
        self.paired = True
        # Pairing replaced the rotating address with the identity one.
        self.registry.add(self.identity)
        log.success(f"[Link] Bonded with {self.identity}")
        # Teach the resolver the new key, or the next scan cannot recognise
        # this peripheral behind its next rotating address.
        try:
            await self.host.refresh_resolving_list()
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.warning(f"[Link] Resolving list refresh failed: {errstr(e)}")

    async def _discover(self):
        self.peer = Peer(self.connection)
        try:
            self.mtu = await self.peer.request_mtu(ATT_MTU)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.warning(f"[Link] MTU exchange failed, staying at {self.mtu}: {errstr(e)}")

        services = await self.peer.discover_service(self.service_uuid)
        if not services:
            raise LinkError('service_missing', f'peripheral has no service {self.handshake.service}')
        service = services[0]
        await service.discover_characteristics()

        props = Characteristic.Properties
        write = next((c for c in service.characteristics if c.uuid == self.write_uuid), None)
        notify = next((c for c in service.characteristics if c.uuid == self.notify_uuid), None)
        if write is None or not write.properties & props.WRITE:
            raise LinkError('characteristic_missing',
                            f'no {self.handshake.write} with Write in the service')
        if notify is None or not notify.properties & (props.NOTIFY | props.INDICATE):
            raise LinkError('characteristic_missing',
                            f'no {self.handshake.notify} with Notify or Indicate in the service')
        self.write_char = write
        await self.peer.subscribe(notify, self._on_value, prefer_notify=True)

    def _on_value(self, value):
        self.on_data(bytes(value))

    def _on_disconnection(self, reason):
        self.disconnect_reason = reason
        self.disconnected.set()

    async def write(self, payload: bytes):
        if self.disconnected.is_set():
            raise _Ended('peer_disconnected')
        try:
            await asyncio.wait_for(
                self.peer.write_value(self.write_char, payload, with_response=True),
                timeout=WRITE_TIMEOUT)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            if self.disconnected.is_set():
                raise _Ended('peer_disconnected')
            raise LinkError('write_failed', errstr(e))

    async def close(self):
        connection = self.connection
        if connection is None or self.disconnected.is_set():
            return
        try:
            await asyncio.wait_for(connection.disconnect(), timeout=2.0)
        except Exception as e:
            log.debug(f"[Link] Disconnect: {errstr(e)}")


# ==================== LOCAL SIDE ====================

class _Session:
    def __init__(self, task, handshake: Handshake):
        self.task = task
        self.handshake = handshake
        self.link: Optional[BleLink] = None
        self.host = None
        self.replied = False
        self.ended = asyncio.Event()
        self.end_reason = None

    def end(self, reason: str):
        if self.end_reason is None:
            self.end_reason = reason
        self.ended.set()

    def state_dict(self) -> dict:
        identity = self.link.identity if self.link else None
        return {
            "address": identity,
            "protocol": "phone_link",
            "name": "Phone link",
            "hid_ready": False,
            "service": self.handshake.service,
            "state": "open" if self.replied else "connecting",
        }


class PhoneLinkServer:
    """The TCP side: one client session at a time, each mapped to one BleLink."""

    def __init__(self, port: int, get_host: Callable, registry: PeerRegistry):
        self.port = port
        self._get_host = get_host
        self.registry = registry
        self._server = None
        self._session: Optional[_Session] = None

    async def start(self):
        self._server = await asyncio.start_server(
            self._serve_client, '127.0.0.1', self.port, limit=HANDSHAKE_LIMIT)
        log.info(f"[Link] Phone link listening on 127.0.0.1:{self.port}")

    async def close(self):
        await self.end_all('shutdown')
        if self._server:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=END_TIMEOUT)
            except Exception:
                pass
            self._server = None

    async def end_all(self, reason: str):
        """End the active session, telling the client why, and wait for it."""
        session = self._session
        if session is None:
            return
        session.end(reason)
        await asyncio.wait({session.task}, timeout=END_TIMEOUT)

    def state_list(self) -> list:
        return [self._session.state_dict()] if self._session else []

    async def wait_idle(self, grace: float, limit: float) -> bool:
        """Before the radio goes: let a session that is open, or that starts
        within `grace` seconds, run to its end. Returns True once idle, or
        False if a session is still open after `limit` seconds."""
        loop = asyncio.get_running_loop()
        start = loop.time()
        while True:
            elapsed = loop.time() - start
            session = self._session
            if session is not None:
                if elapsed >= limit:
                    return False
                await asyncio.wait({session.task}, timeout=limit - elapsed)
            elif elapsed >= grace:
                return True
            else:
                await asyncio.sleep(min(0.1, grace - elapsed))

    async def _until_ended(self, session: _Session, coro):
        """Run coro unless the session is ended first, which raises _Ended."""
        work = asyncio.ensure_future(coro)
        ended = asyncio.ensure_future(session.ended.wait())
        try:
            await asyncio.wait({work, ended}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            ended.cancel()
        if work.done():
            return work.result()
        work.cancel()
        await asyncio.gather(work, return_exceptions=True)
        raise _Ended(session.end_reason)

    @staticmethod
    async def _watch_client(session: _Session, reader):
        """End the session once the client has closed its side."""
        while not reader.at_eof():
            await asyncio.sleep(CLIENT_POLL)
        session.end('client_closed')

    def _set_active(self, session: _Session, active: bool):
        host = session.host
        if host is not None:
            host.set_phone_link_active(active)

    async def _serve_client(self, reader, writer):
        session = None
        try:
            handshake = await self._read_handshake(reader)
            if self._session is not None:
                raise LinkError('busy', 'another phone link session is active')
            host = self._get_host()
            if host is None:
                raise LinkError('unavailable', 'Bluetooth is not running')

            session = _Session(asyncio.current_task(), handshake)
            session.host = host
            self._session = session
            self._set_active(session, True)

            pending = []
            session.link = BleLink(host, handshake, self.registry, pending.append)
            log.info(f"[Link] Session for {handshake.service} "
                     f"(pair={handshake.pair}, timeout={handshake.timeout:g}s)")
            # Nothing reads the socket while opening, so watch for the client
            # leaving: else its session holds the radio until the timeout.
            watch = asyncio.ensure_future(self._watch_client(session, reader))
            try:
                await self._until_ended(session, self._open(session.link, handshake))
            finally:
                watch.cancel()

            link = session.link
            await self._send(writer, (json.dumps({
                "ok": True, "v": VERSION, "peer": link.identity, "paired": link.paired,
                "mtu": link.mtu, "max_write": link.max_write,
            }) + '\n').encode('utf-8'))
            session.replied = True
            log.success(f"[Link] Open to {link.identity}, MTU {link.mtu}")

            # Notifications that arrived before the reply go out after it.
            for value in pending:
                writer.write(encode_frame(FRAME_DATA, value))
            link.on_data = lambda value: writer.write(encode_frame(FRAME_DATA, value))

            await self._until_ended(session, self._pump(link, reader))
            log.info("[Link] Client closed the session")

        except LinkError as e:
            log.warning(f"[Link] {e.code}: {e.message}")
            if session is None or not session.replied:
                await self._send_error(writer, e.code, e.message)
            else:
                await self._send(writer, encode_event(event='error', error=e.code, message=e.message))
        except _Ended as e:
            log.info(f"[Link] Session ended: {e.reason}")
            if session is None or not session.replied:
                await self._send_error(writer, 'unavailable', f'session ended: {e.reason}')
            else:
                await self._send(writer, encode_event(event='closed', reason=e.reason))
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.error(f"[Link] Session failed: {errstr(e)}")
            if session is None or not session.replied:
                await self._send_error(writer, 'internal', errstr(e))
            else:
                await self._send(writer, encode_event(event='error', error='internal', message=errstr(e)))
        finally:
            if session is not None:
                if session.link is not None:
                    await session.link.close()
                if self._session is session:
                    self._session = None
                self._set_active(session, False)
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
            except Exception:
                pass

    @staticmethod
    async def _read_handshake(reader) -> Handshake:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=HANDSHAKE_TIMEOUT)
        except asyncio.TimeoutError:
            raise LinkError('bad_handshake', f'no handshake within {HANDSHAKE_TIMEOUT:g} s')
        except ValueError:
            raise LinkError('bad_handshake', f'handshake longer than {HANDSHAKE_LIMIT} bytes')
        if not line.endswith(b'\n'):
            raise LinkError('bad_handshake', 'connection closed before the handshake line ended')
        return parse_handshake(line)

    @staticmethod
    async def _open(link: BleLink, handshake: Handshake):
        deadline = time.monotonic() + handshake.timeout
        try:
            await asyncio.wait_for(link.open(deadline), timeout=handshake.timeout)
        except asyncio.TimeoutError:
            raise LinkError(_TIMEOUT_ERRORS[link.stage],
                            f'timed out after {handshake.timeout:g} s during {link.stage}')

    @staticmethod
    async def _pump(link: BleLink, reader):
        """Turn client frames into writes until the client or the peer goes."""
        peer_gone = asyncio.ensure_future(link.disconnected.wait())
        try:
            while True:
                read = asyncio.ensure_future(read_frame(reader))
                await asyncio.wait({read, peer_gone}, return_when=asyncio.FIRST_COMPLETED)
                if not read.done():
                    read.cancel()
                    await asyncio.gather(read, return_exceptions=True)
                    raise _Ended('peer_disconnected')
                frame = read.result()
                if frame is None:
                    return
                ftype, payload = frame
                if ftype != FRAME_WRITE:
                    raise LinkError('bad_frame', f'unknown frame type 0x{ftype:02X}')
                if not 1 <= len(payload) <= link.max_write:
                    raise LinkError('bad_frame', f'payload of {len(payload)} bytes, '
                                                 f'allowed 1 to {link.max_write}')
                await link.write(payload)
        finally:
            peer_gone.cancel()

    @staticmethod
    async def _send(writer, data: bytes):
        try:
            writer.write(data)
            await asyncio.wait_for(writer.drain(), timeout=2.0)
        except Exception:
            pass

    async def _send_error(self, writer, code: str, message: str):
        await self._send(writer, (json.dumps(
            {"ok": False, "error": code, "message": message}) + '\n').encode('utf-8'))
