#!/usr/bin/env python3
"""free_port.py - a port of this machine for one of the interop scripts' servers.

    free_port.py LIST

Prints one from 20000 to 32767 that nobody holds, over TCP or UDP, on either loopback, and that was not given before to whoever keeps the same LIST: a file with the ports that were, one a line, made here where it is not
there.

Who asks the kernel for any port may get the one that it gave a moment before: until 2026-12-31 the scripts asked it so, and in one run squid's port for everybody and its port for who has to say a password were the same one.
The kernel's own begin at 32768, by itself, so a connection of some other program's does not take one of these either between here and the moment that the server listens.
"""
import random
import socket
import sys


def is_free(port):
    """Whether nobody holds a port.

    Args:
        port: The port.

    Returns:
        True where a socket of either kind can be bound to it on both loopbacks. (A machine without ::1 has one.)
    """
    for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            try:
                with socket.socket(family, kind) as probe:
                    probe.bind((address, port))
            except OSError as error:
                # (no such family, or no such address: nobody can hold the port there)
                if family == socket.AF_INET6 and error.errno in (97, 99):
                    continue
                return False
    return True


def main():
    """Draws a port, writes it down and prints it.

    Returns:
        0; 1 when there is none, 2 for a call without its list.
    """
    if len(sys.argv) != 2:
        print("usage: free_port.py LIST", file=sys.stderr)
        return 2
    with open(sys.argv[1], "a+", encoding="ascii") as given:
        given.seek(0)
        taken = {int(line) for line in given}
        for port in random.sample(range(20000, 32768), 2000):
            if port not in taken and is_free(port):
                print(port, file=given)
                print(port)
                return 0
    print("free_port.py: nobody gives up a port from 20000 to 32767", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
