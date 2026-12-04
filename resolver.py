#!/usr/bin/env python3
"""Student starter code: implement an iterative DNS resolver."""
from __future__ import annotations

import argparse
import random
import socket
import struct
import sys

from dns_model import DNSMessage, DNSQuestion, DNSRecord

QTYPE = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16}
IN = 1


class DNSError(RuntimeError):
    pass


def fqdn(name: str) -> str:
    return name.rstrip(".").lower() + "."


def encode_name(name: str) -> bytes:
    """Encode an uncompressed QNAME. Provided as a starting point."""

    # Remove trailing dot
    name = name.rstrip(".")

    # Zero byte if it is an empty string or the root domain
    if not name:
        return b"\x00"

    encoded = b""

    # Split domain by the dots
    labels = name.split(".")

    # Encode each label with its length
    for label in labels:
        label_bytes = label.encode("ascii")

        if (len(label_bytes)) >= 64:
            raise ValueError(f"Lable exceeds limit of 63 bytes")
        # Pack length as an unsigned byte then the label ASCII bytes
        encoded += struct.pack("!B", len(label_bytes)) + label_bytes

    # Zero byte marks the end of the sequence
    encoded += b"\x00"

    return encoded


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a QNAME from PACKET starting at OFFSET.

    Return the decoded name and the offset of the next byte after the name.
    """

    labels = []
    jumped = False
    next_offset = offset

    while True:
        length = packet[offset]

        # Zero byte is the end of the domain name
        if length == 0:
            offset += 1
            if not jumped:
                next_offset = offset
            break

        # Check for 2 byte compression pointer
        elif (length & 0xC0) == 0xC0:
            # Unpack 16-bit integer in Network (Big-Endian) byte order
            pointer_val, = struct.unpack("!H", packet[offset:offset+2])
            # Mask off top 2 bits to get 14 bit offset
            pointer_offset = pointer_val & 0x3FFF

            # Record where the parser should resume reading the rest of the packet
            if not jumped:
                next_offset = offset + 2
                jumped = True

            # Jump to the pointer location in the packet buffer
            offset = pointer_offset

        # Standard label length prefix
        else:
            offset += 1
            label_bytes = packet[offset: offset + length]
            labels.append(label_bytes.decode("ascii"))
            offset += length

    # Join labels together and add the trailing dot back in
    decoded_name = ".".join(labels) + "."
    return decoded_name, next_offset


def make_query(msg: DNSMessage) -> bytes:
    """Build a standard UDP DNS query with recursion disabled."""

    # Recursion disabled  so set flags to 0x0000
    flags = 0x0000

    qdcount = len(msg.questions)
    ancount = 0
    nscount = 0
    arcount = 0

    # Pack 12-byte header: 16-bit integers in Network byte order
    header_bytes = struct.pack(
        "!HHHHHH", msg.ident, flags, qdcount, ancount, nscount, arcount)

    # Serialize question section
    question_bytes = b""
    for question in msg.questions:
        qname_bytes = encode_name(question.name)
        question_bytes += qname_bytes + \
            struct.pack("!HH", question.type, question.cls)

    return header_bytes + question_bytes

    raise NotImplementedError


def query_server(msg: DNSMessage, timeout: float, server: str) -> bytes:
    """Send one UDP query to SERVER and return the raw response bytes."""
    data = make_query(msg)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(data, (server, 53))
        response, _ = sock.recvfrom(4096)
    return response


def query(server: str, name: str, qtype: int, timeout: float, ident: int = -1) -> DNSMessage:
    """Send ONE query for NAME and QTYPE to SERVER and return the parsed reply.

    Recursion desired is off. If IDENT is -1 a random identifier is used.
    """
    if ident == -1:
        ident = random.randrange(0, 65536)
    msg = DNSMessage(ident=ident, flags=0, questions=[
        DNSQuestion(fqdn(name), qtype)])

    response = query_server(msg, timeout, server)
    reply = parse_response(response, msg.ident)
    if reply.ident != msg.ident:
        raise DNSError("unexpected DNS response ID")

    return reply


def parse_response(packet: bytes, expected_id: int) -> DNSMessage:
    """TODO: parse header, question, and all resource-record sections.

    Your parser must support compressed names (RFC 1035 section 4.1.4) in
    owner names and NS, CNAME, and MX RDATA. Return a useful representation
    containing answer, authority, and additional records. Use the supplied
    DNSMessage, DNSQuestion, and DNSRecord classes from dns_model.py.
    """

    # Unpack header

    transaction_id, flags, qdcount, ancount, nscount, arcount = struct.unpack(
        "!6H", packet[:12])

    # Check if the transaction ID matches the expected ID
    if transaction_id != expected_id:
        raise DNSError("unexpected DNS response ID")

    # Check the RCODE in the flags field, extract the last 4 bits of the flags field
    rcode = flags & 0x000F
    if rcode == 3:
        raise DNSError("NXDOMAIN: domain name does not exist")  # Name error
    elif rcode != 0:
        # 0 is no error, if anything else then raise error
        raise DNSError(f"DNS error with RCODE: {rcode}")

    msg = DNSMessage(ident=transaction_id, flags=flags)

    # Start where the header ends
    offset = 12

    # Parse question section
    for x in range(qdcount):
        name, offset = decode_name(packet, offset)
        qtype, qclass = struct.unpack("!HH", packet[offset:offset + 4])
        offset += 4
        msg.questions.append(DNSQuestion(name=name, type=qtype, cls=qclass))

    # Helper function to parse section of resource records
    def parse_rr_section(count: int) -> list[DNSRecord]:
        nonlocal offset
        records = []
        for x in range(count):
            rr_name, offset = decode_name(packet, offset)
            rr_type, rr_cls, rr_ttl, rdlength = struct.unpack(
                "!HHIH", packet[offset:offset + 10])
            offset += 10
            rdata = packet[offset:offset + rdlength]
            offset += rdlength

            # Decode RDATA based on type
            if rr_type == 1:  # A record
                rr_value = socket.inet_ntoa(rdata)
            elif rr_type == 2:  # NS record
                rr_value, x = decode_name(packet, offset - rdlength)
            elif rr_type == 5:  # CNAME record
                rr_value, x = decode_name(packet, offset - rdlength)
            elif rr_type == 15:  # MX record
                preference = struct.unpack("!H", rdata[:2])[0]
                exchange, x = decode_name(packet, offset - rdlength + 2)
                rr_value = (preference, exchange)
            elif rr_type == 16:  # TXT record
                rr_value = rdata.decode("utf-8")
            else:
                rr_value = rdata.hex()  # For unsupported types

            records.append(DNSRecord(name=rr_name, type=rr_type, cls=rr_cls,
                                     ttl=rr_ttl, value=rr_value))
        return records

    # Parse answer, authourity, and additional sections
    msg.answers = parse_rr_section(ancount)
    msg.authority = parse_rr_section(nscount)
    msg.additional = parse_rr_section(arcount)

    return msg


def resolve_iteratively(name: str, qtype: int, root: str, timeout: float = 2.0,
                        trace: bool = False) -> list[DNSRecord]:
    """TODO: resolve NAME iteratively, starting at the ROOT server.

    Follow referrals using glue A records. Handle timeouts and NXDOMAIN/NODATA responses. Return the list of final answer DNSRecord objects.
    With TRACE, print each query and referral step.
    """
    raise NotImplementedError


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("type", choices=QTYPE)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--server", metavar="ADDRESS",
                        help="send one query to this server")
    target.add_argument("--root", metavar="ADDRESS",
                        help="resolve iteratively, starting at this root server")
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--trace", action="store_true",
                        help="print each resolution step (only with --root)")
    args = parser.parse_args()

    try:
        if args.server:
            response = query(args.server, args.name,
                             QTYPE[args.type], args.timeout)
            print(str(response))
        else:
            records = resolve_iteratively(
                args.name, QTYPE[args.type], args.root, args.timeout, args.trace)
            answer = DNSMessage(0, 0x8000, [DNSQuestion(fqdn(args.name), QTYPE[args.type])],
                                answers=records)
            print(str(answer))

    except DNSError as e:
        print(f"DNS error: {e}")
        return 1
    except socket.timeout:
        print("Query timed out")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
