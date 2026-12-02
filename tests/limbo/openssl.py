#!/usr/bin/env python3
"""openssl.py - M3 step 6g's differential: OpenSSL's verdict on every x509-limbo case, by its
`openssl verify`, written to tests/HttpAsm.Tests/data/limbo/openssl-<version>.tsv, which
LimboTests.AgreesWithOpenSslWhereLimboSidesWithIt holds the library's verdicts to.

Each case is put to OpenSSL as LimboTests puts it to the library (and as x509-limbo's own OpenSSL
harness does, harness/openssl/main.cpp): the trusted certificates as anchors whether self-signed or
not (-partial_chain), RFC 5280's profile (-x509_strict, the library's HTTPASM_PATH_STRICT), the
case's time or the pin's (2026-11-17T15:57:29Z) when it gives none (-attime), the purpose it names or
the engines' - serverAuth for a server's chain, clientAuth for a client's (-purpose sslserver /
sslclient) - the peer's name (-verify_hostname, -verify_ip; an RFC822 name with -verify_email), its
max_chain_depth (-verify_depth), and its CRLs when it has any (-crl_check_all with -CRLfile: every
certificate's status judged, as LimboTests has the library judge it since M3 step 7a). The
verdict: SUCCESS when verify exits 0, else FAILURE with OpenSSL's first "error N at D depth
lookup: ..." line (file paths left out, so the file is the same from run to run).

Run it with the pinned OpenSSL (benchmarks/openssl.sh and tests/interop build 3.5.9 into
~/.cache/httpasm/openssl-3.5.9) whenever the pin of limbo or of OpenSSL moves:

    python3 -I tests/limbo/openssl.py tests/.tools/limbo/limbo.json \
        ~/.cache/httpasm/openssl-3.5.9/prefix/bin/openssl tests/HttpAsm.Tests/data/limbo/openssl-3.5.9.tsv

Linux only (the OpenSSL build and the temporary files); 8 cases at a time. Exit status: 0, or 1
when OpenSSL could not be run at all.
"""
import concurrent.futures
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile

PIN_TIME = int(datetime.datetime(2026, 11, 17, 15, 57, 29, tzinfo=datetime.timezone.utc).timestamp())
PURPOSES = {"serverAuth": "sslserver", "1.3.6.1.5.5.7.3.1": "sslserver", "clientAuth": "sslclient", "1.3.6.1.5.5.7.3.2": "sslclient"}
ERROR = re.compile(r"^error (\d+) at (\d+) depth lookup: (.*)$")


def arguments(case: dict, files: dict) -> list:
    """The verify options for one case (the module's header says which and why).

    Args:
        case: the limbo testcase.
        files: the case's files written: trusted, untrusted, crls (paths, or None when empty).
    Returns:
        The options before the peer's certificate.
    """
    args = ["verify", "-partial_chain", "-x509_strict", "-CAfile", files["trusted"]]
    if files["untrusted"]:
        args += ["-untrusted", files["untrusted"]]
    when = case.get("validation_time")
    epoch = int(datetime.datetime.fromisoformat(when.replace("Z", "+00:00")).timestamp()) if when else PIN_TIME
    args += ["-attime", str(epoch)]
    purpose = next((PURPOSES[p] for p in case.get("extended_key_usage") or [] if p in PURPOSES), None)
    if purpose is None:
        purpose = "sslclient" if case["validation_kind"] == "CLIENT" else "sslserver"
    args += ["-purpose", purpose]
    peer = case.get("expected_peer_name")
    if peer:
        args += {"DNS": ["-verify_hostname"], "IP": ["-verify_ip"], "RFC822": ["-verify_email"]}[peer["kind"]] + [peer["value"]]
    if case.get("max_chain_depth") is not None:
        args += ["-verify_depth", str(case["max_chain_depth"])]
    if files["crls"]:
        args += ["-crl_check_all", "-CRLfile", files["crls"]]
    return args


def judge(openssl: str, case: dict) -> tuple:
    """OpenSSL's verdict on one case.

    Args:
        openssl: the openssl program.
        case: the limbo testcase.
    Returns:
        (id, "SUCCESS" or "FAILURE", OpenSSL's first error line, or "OK").
    """
    with tempfile.TemporaryDirectory(prefix="limbo-openssl-") as d:
        def write(name: str, pems: list):
            """Writes PEM blocks to one file in the case's temporary directory (gone with it).

            Args:
                name: the file's name in the directory.
                pems: the PEM blocks, each written stripped, one after another.
            Returns:
                The file's path, or None when there are no blocks (verify is then not given the
                option at all: an empty -untrusted file would be an error).
            """
            if not pems:
                return None
            path = os.path.join(d, name)
            with open(path, "w", encoding="ascii") as f:
                f.write("\n".join(p.strip() for p in pems) + "\n")
            return path

        files = {"trusted": write("trusted.pem", case["trusted_certs"]), "untrusted": write("untrusted.pem", case["untrusted_intermediates"]),
                 "crls": write("crls.pem", case.get("crls") or [])}
        peer = write("peer.pem", [case["peer_certificate"]])
        if files["trusted"] is None:
            return case["id"], "FAILURE", "no trusted certificate"
        run = subprocess.run([openssl] + arguments(case, files) + [peer], capture_output=True, text=True, timeout=120)
        if run.returncode == 0:
            return case["id"], "SUCCESS", "OK"
        for line in (run.stdout + run.stderr).splitlines():
            m = ERROR.match(line.strip())
            if m:
                return case["id"], "FAILURE", f"error {m.group(1)} at {m.group(2)}: {m.group(3)}"
        # no error line (an option OpenSSL refused, a file it did not read): its last line, without paths
        last = next((line for line in reversed((run.stdout + run.stderr).splitlines()) if line.strip()), "no output")
        return case["id"], "FAILURE", last.replace(d, "<case>").strip()[:200]


def main() -> int:
    """Judges every case and writes the verdicts.

    Returns:
        0, or 1 when the openssl program does not run.
    """
    limbo, openssl, out = sys.argv[1], sys.argv[2], sys.argv[3]
    version = subprocess.run([openssl, "version"], capture_output=True, text=True)
    if version.returncode != 0:
        print(f"openssl.py: {openssl} does not run", file=sys.stderr)
        return 1
    cases = json.load(open(limbo, encoding="utf-8"))["testcases"]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        verdicts = list(pool.map(lambda c: judge(openssl, c), cases))
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"# OpenSSL's verdict on every x509-limbo case (M3 step 6g's differential): {version.stdout.strip()}, by\n")
        f.write("# tests/limbo/openssl.py - id TAB SUCCESS|FAILURE TAB its first error line (or OK).\n")
        for verdict in sorted(verdicts):
            f.write("\t".join(verdict) + "\n")
    successes = sum(1 for v in verdicts if v[1] == "SUCCESS")
    print(f"openssl.py: {len(verdicts)} cases, {successes} SUCCESS, {len(verdicts) - successes} FAILURE ({version.stdout.strip()})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
