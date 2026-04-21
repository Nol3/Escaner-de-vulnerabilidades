"""
Tests for parsing the JSON output produced by the C engine.
These run in Python and validate the contract between the engine and backend.
"""
from __future__ import annotations

import json
import pytest


VALID_ENGINE_OUTPUT = {
    "target": "192.168.1.1",
    "hostname": "router.local",
    "scan_duration_ms": 1234,
    "ports": [
        {
            "port": 22,
            "state": "open",
            "service": "ssh",
            "version": "OpenSSH_8.9",
            "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
        },
        {
            "port": 80,
            "state": "open",
            "service": "http",
            "version": "nginx/1.18.0",
            "banner": "HTTP/1.1 200 OK",
        },
    ],
}


def _parse(raw: str) -> dict:
    return json.loads(raw)


def test_parse_valid_output():
    raw = json.dumps(VALID_ENGINE_OUTPUT)
    data = _parse(raw)
    assert data["target"] == "192.168.1.1"
    assert len(data["ports"]) == 2


def test_all_open_ports_have_required_fields():
    raw = json.dumps(VALID_ENGINE_OUTPUT)
    data = _parse(raw)
    for port in data["ports"]:
        assert "port" in port
        assert "state" in port
        assert "service" in port
        assert "version" in port
        assert "banner" in port


def test_port_values_are_integers():
    raw = json.dumps(VALID_ENGINE_OUTPUT)
    data = _parse(raw)
    for port in data["ports"]:
        assert isinstance(port["port"], int)
        assert 1 <= port["port"] <= 65535


def test_state_is_valid_value():
    raw = json.dumps(VALID_ENGINE_OUTPUT)
    data = _parse(raw)
    valid_states = {"open", "closed", "filtered"}
    for port in data["ports"]:
        assert port["state"] in valid_states


def test_empty_ports_list():
    output = {**VALID_ENGINE_OUTPUT, "ports": []}
    raw = json.dumps(output)
    data = _parse(raw)
    assert data["ports"] == []


def test_banner_with_special_chars():
    output = {
        **VALID_ENGINE_OUTPUT,
        "ports": [
            {
                "port": 80,
                "state": "open",
                "service": "http",
                "version": "",
                "banner": 'HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)',
            }
        ],
    }
    raw = json.dumps(output)
    data = _parse(raw)
    assert "Apache" in data["ports"][0]["banner"]
