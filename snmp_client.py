"""Minimal SNMPv2c client (GET / GETNEXT walk), pure stdlib.

Only what the traffic monitor needs: read interface counters from
network devices, servers, storage and PCs that expose SNMP.
Read-only by design: there is no SET implementation here.
"""
import socket
import random

# BER tags
INTEGER = 0x02
OCTET_STRING = 0x04
NULL = 0x05
OID_TAG = 0x06
SEQUENCE = 0x30
GET_REQUEST = 0xA0
GET_NEXT_REQUEST = 0xA1
GET_RESPONSE = 0xA2
COUNTER32 = 0x41
GAUGE32 = 0x42
TIMETICKS = 0x43
COUNTER64 = 0x46
NO_SUCH_OBJECT = 0x80
NO_SUCH_INSTANCE = 0x81
END_OF_MIB = 0x82


def _encode_length(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, value):
    return bytes([tag]) + _encode_length(len(value)) + value


def _encode_integer(n):
    if n == 0:
        b = b"\x00"
    else:
        b = n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True)
    return _tlv(INTEGER, b)


def _encode_oid(oid):
    parts = [int(p) for p in oid.strip(".").split(".")]
    out = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return _tlv(OID_TAG, out)


def _decode_length(data, pos):
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    n = first & 0x7F
    return int.from_bytes(data[pos:pos + n], "big"), pos + n


def _decode_tlv(data, pos):
    tag = data[pos]
    length, pos = _decode_length(data, pos + 1)
    return tag, data[pos:pos + length], pos + length


def _decode_oid(raw):
    parts = [raw[0] // 40, raw[0] % 40]
    val = 0
    for byte in raw[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def _decode_value(tag, raw):
    if tag in (INTEGER, COUNTER32, GAUGE32, TIMETICKS, COUNTER64):
        return int.from_bytes(raw, "big", signed=(tag == INTEGER))
    if tag == OCTET_STRING:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.hex()
    if tag == OID_TAG:
        return _decode_oid(raw)
    if tag in (NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB, NULL):
        return None
    return raw.hex()


class SNMPError(Exception):
    pass


class SNMPv2c:
    def __init__(self, host, community, port=161, timeout=3.0, retries=1):
        self.host = host
        self.community = community
        self.port = port
        self.timeout = timeout
        self.retries = retries

    def _request(self, pdu_tag, oids):
        request_id = random.randint(1, 2**31 - 1)
        varbinds = b"".join(
            _tlv(SEQUENCE, _encode_oid(oid) + _tlv(NULL, b"")) for oid in oids
        )
        pdu = _tlv(pdu_tag, _encode_integer(request_id)
                   + _encode_integer(0) + _encode_integer(0)
                   + _tlv(SEQUENCE, varbinds))
        message = _tlv(SEQUENCE, _encode_integer(1)  # version: v2c = 1
                       + _tlv(OCTET_STRING, self.community.encode()) + pdu)

        last_err = None
        for _ in range(self.retries + 1):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(self.timeout)
                    sock.sendto(message, (self.host, self.port))
                    data, _ = sock.recvfrom(65535)
                break
            except OSError as exc:
                last_err = exc
        else:
            raise SNMPError(f"{self.host}: no response ({last_err})")

        # Parse: SEQUENCE { version, community, response-pdu }
        _, body, _ = _decode_tlv(data, 0)
        pos = 0
        _, _, pos = _decode_tlv(body, pos)          # version
        _, _, pos = _decode_tlv(body, pos)          # community
        pdu_tag_r, pdu_body, _ = _decode_tlv(body, pos)
        if pdu_tag_r != GET_RESPONSE:
            raise SNMPError(f"{self.host}: unexpected PDU {pdu_tag_r:#x}")
        pos = 0
        _, _, pos = _decode_tlv(pdu_body, pos)      # request-id
        _, err_raw, pos = _decode_tlv(pdu_body, pos)
        error_status = int.from_bytes(err_raw, "big", signed=True)
        _, _, pos = _decode_tlv(pdu_body, pos)      # error-index
        if error_status != 0:
            raise SNMPError(f"{self.host}: SNMP error-status {error_status}")
        _, vb_list, _ = _decode_tlv(pdu_body, pos)

        results = []
        pos = 0
        while pos < len(vb_list):
            _, vb, pos = _decode_tlv(vb_list, pos)
            _, oid_raw, vpos = _decode_tlv(vb, 0)
            vtag, vraw, _ = _decode_tlv(vb, vpos)
            results.append((_decode_oid(oid_raw), _decode_value(vtag, vraw)))
        return results

    def get(self, oids):
        """Return dict oid -> value (None if no such instance)."""
        return dict(self._request(GET_REQUEST, oids))

    def walk(self, base_oid, max_rows=512):
        """GETNEXT walk under base_oid. Return list of (oid, value)."""
        rows = []
        current = base_oid
        for _ in range(max_rows):
            [(oid, value)] = self._request(GET_NEXT_REQUEST, [current])
            if value is None or not oid.startswith(base_oid + "."):
                break
            rows.append((oid, value))
            current = oid
        return rows
