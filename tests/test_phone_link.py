"""Phone link (docs/phone-link.md): wire format, peer registry, and the TCP
session against a fake BLE link. Needs bumble; run with pytest."""

import asyncio
import json
import sys
import time
import types
from pathlib import Path

import pytest

pytest.importorskip('bumble')
sys.path.insert(0, str(Path(__file__).parent.parent / 'kindle_hid_passthrough'))

from bumble.core import UUID, AdvertisingData

import ble
import phone_link
from host import HIDHost
from phone_link import FRAME_DATA, FRAME_EVENT, FRAME_WRITE, LinkError, PeerRegistry, PhoneLinkServer, encode_frame, parse_handshake, read_frame

SERVICE = "d9abbe42-d24a-4cd7-9405-20cf4a89e102"
WRITE = "38b30876-2bfa-44c6-a1fe-2fc97fd66bbd"
NOTIFY = "3f49760c-18c6-4266-938e-619d1effe8d8"
PHONE = "6C:AC:C2:BA:A2:34"


def handshake_line(**overrides):
    req = {"v": 1, "service": SERVICE, "write": WRITE, "notify": NOTIFY}
    req.update(overrides)
    return (json.dumps(req) + "\n").encode()


# ==================== WIRE FORMAT ====================

def test_handshake_defaults_and_normalised_peer():
    hs = parse_handshake(handshake_line(peer="6c:ac:c2:ba:a2:34"))
    assert (hs.service, hs.write, hs.notify) == (SERVICE, WRITE, NOTIFY)
    assert hs.pair is False
    assert hs.peer == PHONE
    assert hs.timeout == phone_link.DEFAULT_TIMEOUT


@pytest.mark.parametrize("line", [
    b"not json\n",
    b"[1, 2]\n",
    handshake_line(v=2),
    handshake_line(v=True),            # True == 1 in Python, but is not the integer 1
    handshake_line(service="180"),
    handshake_line(write=42),
    handshake_line(pair="yes"),
    handshake_line(peer="AA:BB:CC"),
    handshake_line(timeout=0),
    handshake_line(timeout=phone_link.MAX_TIMEOUT + 1),
    handshake_line(timeout=True),
])
def test_handshake_rejects(line):
    with pytest.raises(LinkError) as e:
        parse_handshake(line)
    assert e.value.code == "bad_handshake"


def test_handshake_accepts_short_uuids():
    hs = parse_handshake(handshake_line(service="180F", write="2A19", notify="0000180f"))
    assert hs.service == "180F"


def reader_with(data: bytes, eof=True):
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    if eof:
        reader.feed_eof()
    return reader


def test_frames_round_trip_then_clean_end():
    async def run():
        reader = reader_with(encode_frame(FRAME_WRITE, b"hello") + encode_frame(FRAME_EVENT, b""))
        assert await read_frame(reader) == (FRAME_WRITE, b"hello")
        assert await read_frame(reader) == (FRAME_EVENT, b"")
        assert await read_frame(reader) is None
    asyncio.run(run())


@pytest.mark.parametrize("data", [b"\x01\x00", encode_frame(FRAME_WRITE, b"hello")[:-1]])
def test_truncated_frame_is_bad_frame(data):
    async def run():
        with pytest.raises(LinkError) as e:
            await read_frame(reader_with(data))
        assert e.value.code == "bad_frame"
    asyncio.run(run())


def test_advertisement_must_list_the_service():
    def adv(kind, value):
        return types.SimpleNamespace(data=AdvertisingData([(kind, value)]))
    uuid = UUID(SERVICE)
    assert phone_link.advertises_service(
        adv(AdvertisingData.COMPLETE_LIST_OF_128_BIT_SERVICE_CLASS_UUIDS, bytes(uuid)), uuid)
    assert phone_link.advertises_service(
        adv(AdvertisingData.INCOMPLETE_LIST_OF_16_BIT_SERVICE_CLASS_UUIDS, bytes(UUID("180F"))),
        UUID("0000180f-0000-1000-8000-00805f9b34fb"))
    assert not phone_link.advertises_service(
        adv(AdvertisingData.COMPLETE_LIST_OF_16_BIT_SERVICE_CLASS_UUIDS, bytes(UUID("180F"))), uuid)


def test_rotating_address_resolves_to_its_bond():
    resolver = types.SimpleNamespace(resolve=lambda address: PHONE + "/P")
    device = types.SimpleNamespace(address_resolver=resolver)
    assert phone_link.BleLink._identity_of(device, "6C:5B:4F:E3:F3:17", set()) == PHONE
    unresolvable = types.SimpleNamespace(address_resolver=None)
    assert phone_link.BleLink._identity_of(unresolvable, "6C:5B:4F:E3:F3:17", set()) == "6C:5B:4F:E3:F3:17"


# ==================== PEERS ====================

def test_registry_adds_once_and_survives_garbage(tmp_path):
    path = tmp_path / "peers.json"
    registry = PeerRegistry(str(path))
    assert registry.load() == set()
    registry.add(PHONE + "/P")
    registry.add(PHONE.lower())
    assert json.loads(path.read_text()) == [PHONE]
    assert PHONE.lower() in registry
    path.write_text("{not json")
    assert registry.load() == set()


def test_registry_remove(tmp_path):
    registry = PeerRegistry(str(tmp_path / "peers.json"))
    registry.add(PHONE)
    registry.add("11:22:33:44:55:66")
    assert registry.remove(PHONE.lower()) is True
    assert registry.load() == {"11:22:33:44:55:66"}
    assert registry.remove(PHONE) is False


# ==================== PEER REMOVAL (controller) ====================

class _RemovalHost:
    def __init__(self):
        self.refreshed = 0

    async def refresh_resolving_list(self):
        self.refreshed += 1


class _RemovalLink:
    def __init__(self, registry, active=None):
        self.registry = registry
        self.active = active
        self.ended = []

    def state_list(self):
        return [{"address": self.active}] if self.active else []

    async def end_all(self, reason):
        self.ended.append(reason)
        self.active = None


def _removal_setup(monkeypatch, tmp_path, active=None, host=True):
    from config import config
    import controller as controller_mod
    keys = tmp_path / "pairing_keys.json"
    keys.write_text(json.dumps({"__DEFAULT__": {PHONE + "/P": {"ltk": "x"},
                                                "AA:AA:AA:AA:AA:AA": {"ltk": "y"}}}))
    monkeypatch.setattr(config, 'pairing_keys_file', str(keys))
    registry = PeerRegistry(str(tmp_path / "peers.json"))
    registry.add(PHONE)
    radio = _RemovalHost() if host else None
    daemon = types.SimpleNamespace(phone_link=_RemovalLink(registry, active),
                                   phone_link_host=lambda: radio)
    return controller_mod.DaemonController(daemon), daemon, radio, keys


def test_remove_peer_drops_bond_registry_and_session(monkeypatch, tmp_path):
    ctl, daemon, radio, keys = _removal_setup(monkeypatch, tmp_path, active=PHONE)
    assert ctl.phone_link_peers() == {"enabled": True, "available": True, "peers": [PHONE]}

    result = asyncio.run(ctl._do_phone_link_remove(PHONE))
    assert result == {"removed": True, "keys_removed": True}
    assert daemon.phone_link.ended == ['removed']
    assert daemon.phone_link.registry.load() == set()
    assert list(json.loads(keys.read_text())["__DEFAULT__"]) == ["AA:AA:AA:AA:AA:AA"]
    assert radio.refreshed == 1


def test_remove_unknown_peer_and_other_session_untouched(monkeypatch, tmp_path):
    ctl, daemon, radio, _ = _removal_setup(monkeypatch, tmp_path, active="11:22:33:44:55:66")
    assert asyncio.run(ctl._do_phone_link_remove("AA:AA:AA:AA:AA:AA")) == \
        {"removed": False, "error": "not_found"}
    assert asyncio.run(ctl._do_phone_link_remove(PHONE))["removed"] is True
    assert daemon.phone_link.ended == []


def test_remove_peer_while_bluetooth_down(monkeypatch, tmp_path):
    ctl, daemon, _, _ = _removal_setup(monkeypatch, tmp_path, host=False)
    assert ctl.phone_link_peers()["available"] is False
    assert asyncio.run(ctl._do_phone_link_remove(PHONE))["removed"] is True


def test_peers_when_phone_link_disabled():
    import controller as controller_mod
    daemon = types.SimpleNamespace(phone_link=None, phone_link_host=lambda: None)
    ctl = controller_mod.DaemonController(daemon)
    assert ctl.phone_link_peers() == {"enabled": False, "available": False, "peers": []}
    assert ctl.request_phone_link_remove(PHONE) == {"removed": False, "error": "phone_link_disabled"}


# ==================== SESSIONS ====================

class FakeLink:
    """Stands in for BleLink; `open_hook` decides how opening goes."""
    open_hook = None
    last = None

    def __init__(self, host, handshake, registry, on_data):
        self.host = host
        self.handshake = handshake
        self.on_data = on_data
        self.stage = 'scan'
        self.mtu = 517
        self.paired = False
        self.identity = None
        self.disconnected = asyncio.Event()
        self.writes = []
        self.closed = False
        FakeLink.last = self

    @property
    def max_write(self):
        return min(self.mtu - 3, 512)

    async def open(self, deadline):
        self.identity = PHONE
        if FakeLink.open_hook:
            await FakeLink.open_hook(self)

    async def write(self, payload):
        self.writes.append(payload)

    async def close(self):
        self.closed = True


class FakeHost:
    def __init__(self):
        self.active = []

    def set_phone_link_active(self, active):
        self.active.append(active)


@pytest.fixture
def server(monkeypatch, tmp_path):
    monkeypatch.setattr(phone_link, 'BleLink', FakeLink)
    FakeLink.open_hook = None
    FakeLink.last = None
    state = types.SimpleNamespace(host=FakeHost())

    def make():
        srv = PhoneLinkServer(0, lambda: state.host, PeerRegistry(str(tmp_path / "peers.json")))
        return srv
    state.make = make
    return state


async def start(srv):
    await srv.start()
    srv.port = srv._server.sockets[0].getsockname()[1]
    return srv


async def connect(srv, line=None):
    reader, writer = await asyncio.open_connection('127.0.0.1', srv.port)
    writer.write(line if line is not None else handshake_line())
    await writer.drain()
    reply = json.loads(await asyncio.wait_for(reader.readline(), 2))
    return reader, writer, reply


async def next_frame(reader):
    return await asyncio.wait_for(read_frame(reader), 2)


async def until(check, timeout=2.0):
    end = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < end, "condition never became true"
        await asyncio.sleep(0.01)


def test_session_relays_both_ways(server):
    async def before_reply(link):
        link.on_data(b"early")   # a notification racing the handshake reply

    async def run():
        FakeLink.open_hook = before_reply
        srv = await start(server.make())
        reader, writer, reply = await connect(srv)
        assert reply == {"ok": True, "v": 1, "peer": PHONE, "paired": False,
                         "mtu": 517, "max_write": 512}
        assert await next_frame(reader) == (FRAME_DATA, b"early")
        assert srv.state_list()[0]["state"] == "open"
        assert srv.state_list()[0]["address"] == PHONE

        writer.write(encode_frame(FRAME_WRITE, b"ping"))
        await writer.drain()
        await until(lambda: FakeLink.last.writes == [b"ping"])

        FakeLink.last.on_data(b"pong")
        assert await next_frame(reader) == (FRAME_DATA, b"pong")

        writer.close()
        await until(lambda: FakeLink.last.closed and not srv.state_list())
        assert server.host.active == [True, False]
        await srv.close()
    asyncio.run(run())


def test_second_client_is_busy(server):
    async def run():
        srv = await start(server.make())
        _, first, reply = await connect(srv)
        assert reply["ok"]
        _, _, second = await connect(srv)
        assert (second["ok"], second["error"]) == (False, "busy")
        first.close()
        await srv.close()
    asyncio.run(run())


def test_unavailable_without_bluetooth(server):
    async def run():
        server.host = None
        srv = await start(server.make())
        _, _, reply = await connect(srv)
        assert reply["error"] == "unavailable"
        await srv.close()
    asyncio.run(run())


def test_bad_handshake_is_answered(server):
    async def run():
        srv = await start(server.make())
        _, _, reply = await connect(srv, b"hello\n")
        assert reply["error"] == "bad_handshake"
        await srv.close()
    asyncio.run(run())


def test_link_error_while_opening_is_answered(server):
    async def missing(link):
        raise LinkError('service_missing', 'no such service')

    async def run():
        FakeLink.open_hook = missing
        srv = await start(server.make())
        _, _, reply = await connect(srv)
        assert (reply["error"], reply["message"]) == ("service_missing", "no such service")
        assert FakeLink.last.closed
        await srv.close()
    asyncio.run(run())


def test_timeout_maps_to_the_stage_reached(server):
    async def hang_while_connecting(link):
        link.stage = 'connect'
        await asyncio.sleep(10)

    async def run():
        FakeLink.open_hook = hang_while_connecting
        srv = await start(server.make())
        _, _, reply = await connect(srv, handshake_line(timeout=0.2))
        assert reply["error"] == "connect_failed"
        await srv.close()
    asyncio.run(run())


def test_oversized_write_is_bad_frame(server):
    async def run():
        srv = await start(server.make())
        reader, writer, _ = await connect(srv)
        writer.write(encode_frame(FRAME_WRITE, b"x" * 513))
        await writer.drain()
        ftype, payload = await next_frame(reader)
        assert ftype == FRAME_EVENT
        assert json.loads(payload)["error"] == "bad_frame"
        assert FakeLink.last.writes == []
        await srv.close()
    asyncio.run(run())


def test_peer_disconnect_is_reported(server):
    async def run():
        srv = await start(server.make())
        reader, writer, _ = await connect(srv)  # keep writer: collecting it closes the socket
        FakeLink.last.disconnected.set()
        ftype, payload = await next_frame(reader)
        assert (ftype, json.loads(payload)) == (FRAME_EVENT, {"event": "closed", "reason": "peer_disconnected"})
        assert await next_frame(reader) is None
        await srv.close()
    asyncio.run(run())


def test_suspend_ends_the_session_with_its_reason(server):
    async def run():
        srv = await start(server.make())
        reader, writer, _ = await connect(srv)  # keep writer: collecting it closes the socket
        await srv.end_all('suspend')
        ftype, payload = await next_frame(reader)
        assert json.loads(payload) == {"event": "closed", "reason": "suspend"}
        assert FakeLink.last.closed and not srv.state_list()
        await srv.close()
    asyncio.run(run())


def test_suspend_while_connecting_answers_unavailable(server):
    async def hang(link):
        await asyncio.sleep(10)

    async def run():
        FakeLink.open_hook = hang
        srv = await start(server.make())
        reader, writer = await asyncio.open_connection('127.0.0.1', srv.port)
        writer.write(handshake_line())
        await until(lambda: srv.state_list())
        assert srv.state_list()[0]["state"] == "connecting"
        await srv.end_all('suspend')
        reply = json.loads(await asyncio.wait_for(reader.readline(), 2))
        assert reply["error"] == "unavailable"
        await srv.close()
    asyncio.run(run())


def test_wait_idle_without_a_session_returns_after_the_grace(server):
    async def run():
        srv = await start(server.make())
        started = time.monotonic()
        assert await srv.wait_idle(grace=0.2, limit=2.0) is True
        assert 0.2 <= time.monotonic() - started < 1.0
        await srv.close()
    asyncio.run(run())


def test_wait_idle_waits_for_a_session_that_starts_in_the_grace(server):
    async def run():
        srv = await start(server.make())
        waiting = asyncio.ensure_future(srv.wait_idle(grace=1.0, limit=5.0))
        await asyncio.sleep(0.1)
        reader, writer, reply = await connect(srv)   # the push on sleep
        assert reply["ok"]
        await asyncio.sleep(0.3)
        assert not waiting.done()                    # still open: hold BT
        writer.close()                               # push done
        assert await asyncio.wait_for(waiting, 2) is True
        assert not srv.state_list()
        await srv.close()
    asyncio.run(run())


def test_wait_idle_gives_up_at_the_limit(server):
    async def hang(link):
        await asyncio.sleep(10)

    async def run():
        FakeLink.open_hook = hang
        srv = await start(server.make())
        reader, writer = await asyncio.open_connection('127.0.0.1', srv.port)
        writer.write(handshake_line())
        await until(lambda: srv.state_list())
        started = time.monotonic()
        assert await srv.wait_idle(grace=0.1, limit=0.5) is False
        assert 0.5 <= time.monotonic() - started < 1.5
        await srv.close()
    asyncio.run(run())


def test_client_leaving_while_connecting_frees_the_session(server):
    # KOReader cancels a push still connecting when the Kindle goes to sleep.
    # Its session must not hold the radio, or the push on sleep gets busy.
    async def slow_connect(link):
        await asyncio.sleep(10)

    async def run():
        FakeLink.open_hook = slow_connect
        srv = await start(server.make())
        reader, writer = await asyncio.open_connection('127.0.0.1', srv.port)
        writer.write(handshake_line())
        await writer.drain()
        await until(lambda: srv.state_list())
        writer.close()
        started = time.monotonic()
        assert await srv.wait_idle(grace=0.1, limit=3.0) is True
        assert time.monotonic() - started < 1.0
        assert FakeLink.last.closed
        await srv.close()
    asyncio.run(run())


# ==================== RADIO SHARING ====================

def test_exclusive_radio_flags_the_wait_and_clears_it():
    async def run():
        host = types.SimpleNamespace(_radio_lock=asyncio.Lock(), _radio_wanted=asyncio.Event())
        await host._radio_lock.acquire()          # an HID loop holds the radio
        inside = asyncio.Event()

        async def phone_link():
            async with HIDHost.exclusive_radio(host):
                inside.set()
                assert not host._radio_wanted.is_set()

        task = asyncio.create_task(phone_link())
        await until(host._radio_wanted.is_set)
        host._radio_lock.release()
        await asyncio.wait_for(inside.wait(), 2)
        await task
        assert not host._radio_wanted.is_set() and not host._radio_lock.locked()
    asyncio.run(run())


class InitiatingDevice:
    def __init__(self):
        self.address_resolver = None
        self.commands = []

    def on(self, *a):
        pass

    def remove_listener(self, *a):
        pass

    async def send_command(self, command, check_result=False):
        self.commands.append(type(command).__name__)
        return None   # accepted: the controller is now initiating


def test_ble_hid_connect_window_yields_to_the_phone_link():
    async def run():
        host = ble.BLEMixin()
        host.device = InitiatingDevice()
        host._radio_lock = asyncio.Lock()
        host._radio_wanted = asyncio.Event()
        asyncio.get_running_loop().call_later(0.1, host._radio_wanted.set)
        started = time.monotonic()
        assert await host._ble_initiate(window=30.0) is None
        assert time.monotonic() - started < 3.0
        assert host.device.commands[-1] == 'HCI_LE_Create_Connection_Cancel_Command'
        assert not host._radio_lock.locked()
    asyncio.run(run())
