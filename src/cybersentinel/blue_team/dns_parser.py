
"""Application-layer DNS parsing for the Blue Team."""

from dataclasses import dataclass

from scapy.layers.dns import DNS, DNSQR
from scapy.packet import NoPayload, Packet


class DNSParsingError(ValueError):
    """Raised when a DNS packet cannot be parsed."""


@dataclass(frozen=True, slots=True)
class DNSQuestion:
    """A normalized DNS question."""

    query_name: str
    query_type: str


@dataclass(frozen=True, slots=True)
class ParsedDNS:
    """Normalized DNS information extracted from a packet."""

    is_response: bool
    questions: tuple[DNSQuestion, ...]
    response_code: str | None


class DNSParser:
    """Extract DNS questions and response codes from Scapy packets."""

    QUERY_TYPES = {
        1: "A",
        2: "NS",
        5: "CNAME",
        6: "SOA",
        12: "PTR",
        15: "MX",
        16: "TXT",
        28: "AAAA",
        33: "SRV",
        41: "OPT",
        64: "SVCB",
        65: "HTTPS",
        255: "ANY",
    }

    RESPONSE_CODES = {
        0: "NOERROR",
        1: "FORMERR",
        2: "SERVFAIL",
        3: "NXDOMAIN",
        4: "NOTIMP",
        5: "REFUSED",
        6: "YXDOMAIN",
        7: "YXRRSET",
        8: "NXRRSET",
        9: "NOTAUTH",
        10: "NOTZONE",
    }

    def parse(self, packet: Packet) -> ParsedDNS:
        """Parse one DNS packet into normalized DNS observations."""

        if not isinstance(packet, Packet):
            raise DNSParsingError("Input must be a Scapy Packet.")

        if not packet.haslayer(DNS):
            raise DNSParsingError("Packet does not contain a DNS layer.")

        dns_layer = packet[DNS]

        # Scapy can expose a default question even when none was supplied.
        # Only parse questions explicitly present in the DNS fields.
        if "qd" in dns_layer.fields:
            questions = self._parse_questions(dns_layer.qd)
        else:
            questions = ()

        is_response = bool(dns_layer.qr)

        response_code = None

        if is_response:
            response_code_number = int(dns_layer.rcode)

            response_code = self.RESPONSE_CODES.get(
                response_code_number,
                f"RCODE{response_code_number}",
            )

        return ParsedDNS(
            is_response=is_response,
            questions=questions,
            response_code=response_code,
        )

    def _parse_questions(self, question_collection) -> tuple[DNSQuestion, ...]:
        """Extract questions from Scapy's list-like, chained representation."""

        if question_collection is None:
            return ()

        questions: list[DNSQuestion] = []

        for first_question in question_collection:
            current_question = first_question

            while isinstance(current_question, DNSQR):
                #ignore scapy's automatically created empty question placeholder
                if "qname" not in current_question.fields:
                    break
                raw_name = current_question.qname

                if isinstance(raw_name, bytes):
                    query_name = raw_name.decode(
                        "utf-8",
                        errors="replace",
                    )
                else:
                    query_name = str(raw_name)

                query_name = query_name.rstrip(".").lower()

                if not query_name:
                    raise DNSParsingError(
                        "DNS query name cannot be empty."
                    )

                query_type_number = int(current_question.qtype)

                query_type = self.QUERY_TYPES.get(
                    query_type_number,
                    f"TYPE{query_type_number}",
                )

                questions.append(
                    DNSQuestion(
                        query_name=query_name,
                        query_type=query_type,
                    )
                )

                current_question = current_question.payload

                if isinstance(current_question, NoPayload):
                    break

        return tuple(questions)
