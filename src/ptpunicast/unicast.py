"""PTP unicast negotiation with toy signalling packets.

A slave asks for a unicast grant: domain, clock identity and port, sequence
number, log interval and requested lease.  The master walks five ordered
stages -- parse, identity, interval, lease, verdict -- and refuses at the
first stage that does not hold.  Only the verdict stage touches the shared
lease book, so every refusal leaves it byte for byte unchanged.

A port may hold one lease at a time.  A new request must carry a sequence
number strictly greater than the last accepted one for that port, must ask
for a lease inside the policy window, and must arrive no earlier than the
previous lease expiry.  The granted record binds the domain, the port
identity, the sequence, the interval, the lease and the grant time.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid unicast grant"

VERSION = 2
MESSAGE = 0x0C
DOMAIN_MAX = 127
CLOCK_LEN = 8
PACKET_LEN = 25
INTERVAL_MIN = -7
INTERVAL_MAX = 7
INTERVAL_OFFSET = 8
LEASE_MIN = 1
MAGIC = b"PTPU"
STAGES = ["parse", "identity", "interval", "lease", "verdict"]


def parameters():
    """Wire constants, policy defaults and stage names."""
    return {
        "version": VERSION,
        "message": MESSAGE,
        "domain_max": DOMAIN_MAX,
        "clock_len": CLOCK_LEN,
        "packet_len": PACKET_LEN,
        "interval_min": INTERVAL_MIN,
        "interval_max": INTERVAL_MAX,
        "interval_offset": INTERVAL_OFFSET,
        "lease_min": LEASE_MIN,
        "magic": MAGIC,
        "stages": list(STAGES),
    }


def default_policy():
    """One master's admission policy."""
    return {
        "domain": 44,
        "min_interval": -3,
        "max_interval": 3,
        "max_lease": 240,
    }


def port_identity(clock_id, port):
    """Ten byte identity: eight clock bytes plus the port number."""
    if not isinstance(clock_id, (bytes, bytearray)) or len(clock_id) != CLOCK_LEN:
        raise ValueError(ERROR)
    if not isinstance(port, int) or isinstance(port, bool):
        raise ValueError(ERROR)
    if not 1 <= port <= 0xFFFF:
        raise ValueError(ERROR)
    return bytes(clock_id) + port.to_bytes(2, "big")


def build_request(clock_id, port, domain, sequence, interval, lease):
    """Wire form of one unicast request."""
    if not isinstance(sequence, int) or not 1 <= sequence <= 0xFFFFFFFF:
        raise ValueError(ERROR)
    if not isinstance(interval, int) or not INTERVAL_MIN <= interval <= INTERVAL_MAX:
        raise ValueError(ERROR)
    if not isinstance(lease, int) or not 0 <= lease <= 0xFFFF:
        raise ValueError(ERROR)
    identity = port_identity(clock_id, port)
    return (
        MAGIC
        + bytes([VERSION, MESSAGE, domain, 0])
        + identity[:CLOCK_LEN]
        + identity[CLOCK_LEN:]
        + sequence.to_bytes(4, "big")
        + bytes([interval + INTERVAL_OFFSET])
        + lease.to_bytes(2, "big")
    )


def parse_request(blob):
    """Strict decode of one request.

    The parse stage only vets the wire envelope: exact length, magic, version,
    message type, flags and the domain range.  The log interval is decoded
    (byte minus the offset) but its window is judged by the interval stage.
    """
    if not isinstance(blob, (bytes, bytearray)):
        raise ValueError(ERROR)
    raw = bytes(blob)
    if len(raw) != PACKET_LEN or raw[:4] != MAGIC:
        raise ValueError(ERROR)
    version = raw[4]
    message = raw[5]
    if version != VERSION:
        raise ValueError(ERROR)
    if message != MESSAGE:
        raise ValueError(ERROR)
    if raw[7] != 0:
        raise ValueError(ERROR)
    domain = raw[6]
    if not 0 <= domain <= DOMAIN_MAX:
        raise ValueError(ERROR)
    return {
        "version": version,
        "message": message,
        "domain": domain,
        "clock_id": raw[8:16],
        "port": int.from_bytes(raw[16:18], "big"),
        "sequence": int.from_bytes(raw[18:22], "big"),
        "interval": raw[22] - INTERVAL_OFFSET,
        "lease": int.from_bytes(raw[23:25], "big"),
    }


def grant_record(request, now):
    """Granted record: expiry plus the identifier binding every term."""
    identity = bytes(request["clock_id"]) + int(request["port"]).to_bytes(2, "big")
    body = (
        b"grant|"
        + bytes([request["domain"]])
        + identity
        + int(request["sequence"]).to_bytes(4, "big")
        + bytes([int(request["interval"]) + INTERVAL_OFFSET])
        + int(request["lease"]).to_bytes(2, "big")
        + int(now).to_bytes(8, "big")
    )
    return {
        "identity": identity,
        "domain": request["domain"],
        "sequence": request["sequence"],
        "interval": request["interval"],
        "lease": request["lease"],
        "expires": now + request["lease"],
        "grant_id": hashlib.sha256(body).digest()[:8],
    }


def new_state():
    """Empty lease book: last sequence and expiry per port identity."""
    return {"last_sequence": {}, "expiry": {}, "count": 0}


def open_lease(state, blob, policy, now):
    """Run every stage in order; commit the lease book only at the verdict."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "bad_packet",
        "stages": ["parse"],
        "grant": None,
        "identity": None,
        "digest": None,
    }
    if not isinstance(state, dict) or not isinstance(state.get("last_sequence"), dict):
        raise ValueError(ERROR)
    if not isinstance(policy, dict):
        raise ValueError(ERROR)
    for key in ("domain", "min_interval", "max_interval", "max_lease"):
        if key not in policy:
            raise ValueError(ERROR)
    if not isinstance(now, int) or isinstance(now, bool) or now < 0:
        raise ValueError(ERROR)
    try:
        request = parse_request(blob)
    except ValueError:
        return result

    result["stage"] = "identity"
    if request["domain"] != policy["domain"]:
        result["stages"] = STAGES[:2]
        result["reason"] = "bad_domain"
        return result
    if request["clock_id"] == bytes(CLOCK_LEN):
        result["stages"] = STAGES[:2]
        result["reason"] = "bad_identity"
        return result
    if not 1 <= request["port"] <= 0xFFFF:
        result["stages"] = STAGES[:2]
        result["reason"] = "bad_identity"
        return result
    identity = port_identity(request["clock_id"], request["port"])
    result["identity"] = identity

    result["stage"] = "interval"
    interval = request["interval"]
    if not INTERVAL_MIN <= interval <= INTERVAL_MAX:
        result["stages"] = STAGES[:3]
        result["reason"] = "bad_interval"
        return result
    if not policy["min_interval"] <= interval <= policy["max_interval"]:
        result["stages"] = STAGES[:3]
        result["reason"] = "bad_interval"
        return result

    result["stage"] = "lease"
    last = state["last_sequence"].get(identity, 0)
    if request["sequence"] <= last:
        result["stages"] = STAGES[:4]
        result["reason"] = "stale_sequence"
        return result
    if not LEASE_MIN <= request["lease"] <= policy["max_lease"]:
        result["stages"] = STAGES[:4]
        result["reason"] = "bad_lease"
        return result
    if now < state["expiry"].get(identity, 0):
        result["stages"] = STAGES[:4]
        result["reason"] = "lease_conflict"
        return result

    grant = grant_record(request, now)
    state["last_sequence"][identity] = request["sequence"]
    state["expiry"][identity] = grant["expires"]
    state["count"] = state.get("count", 0) + 1
    result["state"] = "accepted"
    result["stage"] = "verdict"
    result["stages"] = list(STAGES)
    result["grant"] = grant
    result["digest"] = hashlib.sha256(grant["grant_id"] + identity + bytes([request["domain"]])).digest()
    return result