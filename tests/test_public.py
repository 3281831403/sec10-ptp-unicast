"""Public smoke tests for the PTP unicast lease desk."""

from __future__ import annotations

import pytest

from ptpunicast import (
    CLOCK_LEN,
    DOMAIN_MAX,
    INTERVAL_MAX,
    INTERVAL_MIN,
    LEASE_MIN,
    PACKET_LEN,
    STAGES,
    VERSION,
    build_request,
    default_policy,
    grant_record,
    new_state,
    open_lease,
    parameters,
    parse_request,
    port_identity,
)

CLOCK = bytes(range(0x11, 0x19))
PORT = 5000


def request(sequence=7, interval=0, lease=60, domain=44, clock=CLOCK, port=PORT):
    return build_request(clock, port, domain, sequence, interval, lease)


def test_wire_layout_and_parse() -> None:
    wire = request()
    assert parameters()["packet_len"] == PACKET_LEN == 25
    assert parameters()["stages"] == STAGES
    assert len(wire) == PACKET_LEN
    decoded = parse_request(wire)
    assert decoded["version"] == VERSION == 2
    assert decoded["domain"] == 44
    assert decoded["clock_id"] == CLOCK and decoded["port"] == PORT
    assert decoded["sequence"] == 7 and decoded["interval"] == 0
    assert decoded["lease"] == 60
    for interval in (-3, 0, 3):
        assert parse_request(request(interval=interval))["interval"] == interval

    for broken in (
        wire[:4] + b"\x01" + wire[5:],
        wire[:4] + b"\x03" + wire[5:],
        wire[:5] + b"\x0b" + wire[6:],
        wire[:7] + b"\x01" + wire[8:],
        wire + b"\x00",
        wire[:24],
        b"XXXX" + wire[4:],
    ):
        with pytest.raises(ValueError):
            parse_request(broken)


def test_identity_and_domain_policy() -> None:
    identity = port_identity(CLOCK, PORT)
    assert len(identity) == CLOCK_LEN + 2 == 10
    assert identity[:8] == CLOCK and identity[8:] == PORT.to_bytes(2, "big")
    with pytest.raises(ValueError):
        port_identity(CLOCK, 0)
    with pytest.raises(ValueError):
        port_identity(CLOCK[:7], PORT)
    policy = default_policy()
    assert policy["domain"] == 44 and policy["max_lease"] == 240
    assert parameters()["domain_max"] == DOMAIN_MAX == 127

    zero_clock = request(clock=bytes(8))
    refused = open_lease(new_state(), zero_clock, policy, 0)
    assert (refused["stage"], refused["reason"]) == ("identity", "bad_identity")
    assert refused["stages"] == STAGES[:2] and refused["grant"] is None

    zero_port = request()[:16] + b"\x00\x00" + request()[18:]
    refused = open_lease(new_state(), zero_port, policy, 0)
    assert (refused["stage"], refused["reason"]) == ("identity", "bad_identity")

    wrong_domain = request(domain=0)
    refused = open_lease(new_state(), wrong_domain, policy, 0)
    assert (refused["stage"], refused["reason"]) == ("identity", "bad_domain")

    assert open_lease(new_state(), request(domain=44), policy, 0)["state"] == "accepted"


def test_interval_window() -> None:
    policy = default_policy()
    assert (INTERVAL_MIN, INTERVAL_MAX) == (-7, 7)
    assert (policy["min_interval"], policy["max_interval"]) == (-3, 3)
    for interval in (-7, -5, -4, 4, 5, 7):
        refused = open_lease(new_state(), request(interval=interval), policy, 100)
        assert (refused["stage"], refused["reason"]) == ("interval", "bad_interval")
        assert refused["stages"] == STAGES[:3]
    for interval in (-3, -1, 0, 2, 3):
        assert open_lease(new_state(), request(interval=interval), policy, 100)["state"] == "accepted"


def test_sequence_and_lease_window() -> None:
    policy = default_policy()
    state = new_state()
    assert open_lease(state, request(sequence=5, lease=60), policy, 0)["state"] == "accepted"
    for sequence in (5, 4, 1):
        refused = open_lease(state, request(sequence=sequence, lease=60), policy, 0)
        assert (refused["stage"], refused["reason"]) == ("lease", "stale_sequence")
        assert refused["stages"] == STAGES[:4]
    for lease in (0, 241, 1000):
        refused = open_lease(state, request(sequence=6, lease=lease), policy, 60)
        assert (refused["stage"], refused["reason"]) == ("lease", "bad_lease")
    accepted = open_lease(state, request(sequence=6, lease=240), policy, 60)
    assert accepted["state"] == "accepted"
    assert accepted["grant"]["expires"] == 300 and state["count"] == 2


def test_grant_binding_and_rollback() -> None:
    policy = default_policy()
    state = new_state()
    first = open_lease(state, request(sequence=3, interval=-1, lease=90), policy, 1000)
    assert first["state"] == "accepted" and first["stage"] == "verdict"
    grant = first["grant"]
    assert grant["expires"] == 1090 and grant["lease"] == 90
    assert grant["sequence"] == 3 and grant["interval"] == -1
    assert len(grant["grant_id"]) == 8 and len(first["digest"]) == 32
    assert state["last_sequence"][port_identity(CLOCK, PORT)] == 3
    assert state["expiry"][port_identity(CLOCK, PORT)] == 1090

    refused = open_lease(state, request(sequence=4, lease=500), policy, 1090)
    assert (refused["stage"], refused["reason"]) == ("lease", "bad_lease")
    assert state["last_sequence"][port_identity(CLOCK, PORT)] == 3
    assert state["count"] == 1

    accepted = open_lease(state, request(sequence=4, lease=30), policy, 1090)
    assert accepted["state"] == "accepted" and state["count"] == 2

    one = grant_record(parse_request(request(sequence=9, interval=-3)), 500)
    two = grant_record(parse_request(request(sequence=9, interval=3)), 500)
    assert one["grant_id"] != two["grant_id"]
    assert grant_record(parse_request(request(sequence=9)), 500)["grant_id"] != one["grant_id"]
    assert LEASE_MIN == 1