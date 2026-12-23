"""http3_cases.py - (M5's client, C4f) the QUIC interop runner's test cases over HTTP/3, for HttpAsm's asynchronous
upstream client, which speaks HTTP/3 and no HTTP/0.9.

The runner has one HTTP/3 case, "http3". Its others - the lossy, corrupting, slow and silent networks, the moving client,
resumption, 0-RTT, a thousand streams - ask for HTTP/0.9. Each class below is one of those with HTTP/3 in its place: the
runner's own network, files and judgement of the capture, under the runner's name with "h3-" before it. What changes is
the test case each endpoint is told:

    the server  "http3", so that it serves HTTP/3 as in the runner's own case, whatever else it does in that mode; but its
                own "retry" and "v2", where the case is about what the server does. 0-RTT is asked both ways, for some
                servers allow it only when told "zerortt" and some speak no HTTP/3 then: a client that sends it is shown by
                either ("h3-zerortt", the server told "http3"; "h3-zerortt-asked");
    the client  "http3" where one connection carries every request, else a name of tests/interop/qns/endpoint.c's:
                "http3multiconnect", "http3resumption", "http3zerortt".

What a server does not offer is "unsupported", as the runner has it for the server's own word: HTTP/3 in that mode (it ends the
handshake with no_application_protocol, and endpoint.c exits 127), a session ticket (nothing to resume), a ticket that allows
early data (nothing to send in 0-RTT), ECN (told "http3", it is not asked whether it knows the case).

It takes run.py's place and arguments, from the runner's folder (tests/interop/qns/run.sh upstream):

    python http3_cases.py ARGS...       run.py ARGS... with these cases known to it
    python http3_cases.py --names       every case an upstream client takes, comma-separated, as run.py's -t wants them
"""
import logging
import os
import sys

sys.path.insert(0, os.getcwd())

import testcases_quic as cases      # noqa: E402  (the runner's modules, from its folder)
from result import TestResult       # noqa: E402
from testcase import Perspective    # noqa: E402
from trace import Direction         # noqa: E402  (the runner's trace.py: its folder is first on the path)


def over_http3(case, client="http3", server="http3", suffix=""):
    """One of the runner's cases with HTTP/3 in HTTP/0.9's place.

    Args:
        case: the runner's class; its scenario, files, timeout and check stay.
        client: the TESTCASE our client is given.
        server: the TESTCASE the server is given.
        suffix: what tells two uses of one case apart, after its name and its letters.

    Returns:
        type: a subclass of case, named "h3-" and the case's name, its letter in the runner's tables a 3 before the case's.
    """

    class OverHTTP3(case):
        """The case over HTTP/3."""

        @staticmethod
        def name():
            """The case's name."""
            return "h3-" + case.name() + suffix

        @staticmethod
        def abbreviation():
            """The case's letters in the runner's tables and its JSON ("3" alone is the runner's own http3)."""
            return "3" + case.abbreviation() + suffix

        @staticmethod
        def desc():
            """The case in a sentence."""
            return "Over HTTP/3: " + case.desc()

        @staticmethod
        def testname(p):
            """The TESTCASE each endpoint is given."""
            return server if p == Perspective.SERVER else client

    OverHTTP3.__name__ = OverHTTP3.__qualname__ = case.__name__ + "OverHTTP3"
    return OverHTTP3


def tickets(trace):
    """The session tickets the server gave.

    Args:
        trace: the runner's reader of the client's capture.

    Returns:
        list: for each, the early data it allows, in octets (RFC 9846 4.6.1; 0 for a ticket that names none).
    """
    return [
        packet.get("tls.early_data.max_early_data_size", 0)
        for packet in trace.get_1rtt(Direction.FROM_SERVER)
        if 4 in packet.get_all("tls.handshake.type")
    ]


def early_streams(trace):
    """How many requests may go in early data: a connection that resumes keeps to the stream limit of the one its ticket came from
    (RFC 9000 7.4.1) until the server raises it, which it can only once it has answered.

    Args:
        trace: the runner's reader of the client's capture.

    Returns:
        int: initial_max_streams_bidi as the server's first handshake gave it, or 0 where it gave none.
    """
    limits = (packet.get("tls.quic.parameter.initial_max_streams_bidi") for packet in trace.get_handshake(Direction.FROM_SERVER))
    return next((limit for limit in limits if limit is not None), 0)


class ResumptionOverHTTP3(over_http3(cases.TestCaseResumption, client="http3resumption")):
    """A file on a first connection, another on one that resumes its session: for a server that gave one."""

    def check(self):
        """The runner's own judgement, where there was a ticket.

        Returns:
            TestResult: SUCCEEDED, FAILED, or UNSUPPORTED without a ticket, the reason logged.
        """
        if self._keylog_file() and not tickets(self._client_trace()):
            logging.info("The server gave no session ticket.")
            return TestResult.UNSUPPORTED
        return super().check()


class ECNOverHTTP3(over_http3(cases.TestCaseECN)):
    """ECN marks and counts both ways: for a server that does ECN."""

    def check(self):
        """The runner's own judgement; where it fails, whether the server took any part: one that marked no packet and
        counted none of ours, which were marked, does no ECN.

        Returns:
            TestResult: SUCCEEDED, FAILED, or UNSUPPORTED for such a server, the reason logged.
        """
        result = super().check()
        if result != TestResult.FAILED or not self._check_version_and_files():
            return result
        ours = self._client_trace().get_fields(fields=cases.ECN_FIELDS, direction=Direction.FROM_CLIENT)
        theirs = self._server_trace().get_fields(fields=cases.ECN_FIELDS, direction=Direction.FROM_SERVER)
        takes_part = self._check_ecn_any(self._count_ecn(theirs)) or self._check_ack_ecn(theirs)
        if takes_part or not self._check_ecn_any(self._count_ecn(ours)):
            return result
        logging.info("The server does no ECN.")
        return TestResult.UNSUPPORTED


class MultiplexingOverHTTP3(over_http3(cases.TestCaseMultiplexing)):
    """1,999 files of 32 octets asked for at once on one connection: the client waits for the server's stream limit to
    rise. The runner also fails a server whose first limit is past 1,000; that is the server's to answer for in the
    runner's own matrix, and says nothing about the client judged here."""

    def check(self):
        """One handshake, every file whole.

        Returns:
            TestResult: SUCCEEDED or FAILED, the reason logged.
        """
        self._client_trace()
        self._server_trace()
        handshakes = self._count_handshakes()
        if handshakes != 1:
            logging.info("Expected exactly 1 handshake. Got: %d", handshakes)
            return TestResult.FAILED
        return TestResult.SUCCEEDED if self._check_version_and_files() else TestResult.FAILED


def zero_rtt(server="http3", suffix=""):
    """The runner's 0-RTT case over HTTP/3: a file on a first connection, 39 more on one that resumes it, asked for in early data.

    The runner adds up the client's 1-RTT packets and fails one that sent more than 5,000 octets in them, half of what the 40
    names of 250 octets take: over HTTP/0.9 the requests are nearly all that a client sends. HttpAsm's path-MTU probes (1,452
    octets on each connection) and an acknowledgment for every other packet of a server that writes each answer in two come
    to that much with every request in early data. So the requests are counted here.

    Args:
        server: the TESTCASE the server is given.
        suffix: what tells the two uses apart (over_http3).

    Returns:
        type: the case.
    """

    class ZeroRTTOverHTTP3(over_http3(cases.TestCaseZeroRTT, client="http3zerortt", server=server, suffix=suffix)):
        """The case."""

        def check(self):
            """Two handshakes, every file whole, and more than half of the requests in 0-RTT packets and in no 1-RTT packet: one
            the server did not take goes again after the handshake, on the same stream. Of all 39, or of as many as the server lets go
            there: neqo's allows 16 streams at first.

            Returns:
                TestResult: SUCCEEDED, FAILED, or UNSUPPORTED where no ticket allows early data, the reason logged.
            """
            trace = self._client_trace()
            self._server_trace()
            if not any(tickets(trace)):
                logging.info("No session ticket of the server's allows early data.")
                return TestResult.UNSUPPORTED
            handshakes = self._count_handshakes()
            if handshakes != 2:
                logging.info("Expected exactly 2 handshakes. Got: %d", handshakes)
                return TestResult.FAILED
            if not self._check_version_and_files():
                return TestResult.FAILED
            early, late = (
                {
                    stream
                    for packet in packets
                    for stream in packet.get_all("quic.stream.stream_id")
                    if stream % 4 == 0      # (a client's bidirectional streams: RFC 9000 2.1)
                }
                for packets in (trace.get_0rtt(), trace.get_1rtt(Direction.FROM_CLIENT))
            )
            taken = len(early - late)       # (stream 0 never counts: the first connection's was in a 1-RTT packet)
            allowed = min(self.NUM_FILES - 1, early_streams(trace))
            logging.info("%d requests went in 0-RTT packets, %d of them there alone; the server let %d.", len(early), taken, allowed)
            return TestResult.SUCCEEDED if 2 * taken > allowed else TestResult.FAILED

    return ZeroRTTOverHTTP3


CASES = [
    over_http3(cases.TestCaseTransfer),
    over_http3(cases.TestCaseLongRTT),
    MultiplexingOverHTTP3,
    over_http3(cases.TestCaseRetry, server="retry"),
    ResumptionOverHTTP3,
    zero_rtt(),
    zero_rtt(server="zerortt", suffix="-asked"),
    over_http3(cases.TestCaseBlackhole),
    ECNOverHTTP3,
    over_http3(cases.TestCaseAmplificationLimit),
    over_http3(cases.TestCaseHandshakeLoss, client="http3multiconnect"),
    over_http3(cases.TestCaseTransferLoss),
    over_http3(cases.TestCaseHandshakeCorruption, client="http3multiconnect"),
    over_http3(cases.TestCaseTransferCorruption),
    over_http3(cases.TestCaseIPv6),
    over_http3(cases.TestCaseV2, server="v2"),
    over_http3(cases.TestCasePortRebinding),
    over_http3(cases.TestCaseAddressRebinding),
]


def main():
    """run.py's main with the cases above among the runner's, or their names.

    Returns:
        int: run.py's exit status (0 whatever the matrix holds: read its JSON).
    """
    if sys.argv[1:] == ["--names"]:
        print(",".join([cases.TestCaseHTTP3.name()] + [case.name() for case in CASES]))
        return 0
    cases.TESTCASES_QUIC.extend(CASES)
    import run  # (the runner's; after the list grew: it reads the list from here on)

    return run.main()


if __name__ == "__main__":
    sys.exit(main())
