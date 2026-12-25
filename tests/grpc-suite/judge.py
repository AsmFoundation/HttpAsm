#!/usr/bin/env python3
"""judge.py - reads what dotnet test wrote about grpc-dotnet's functional tests (run.sh), and holds each failure to its reason in verdicts.tsv.

    judge.py report VERDICTS HANDLER OVER TRX   how many tests pass, and each that does not under its reason, or with what it said where it has none; over .NET's own handler (dotnet) every one with what it said
    judge.py open VERDICTS TRX                  the filter, dotnet test's own, that names the tests which failed without a reason; nothing where there are none
    judge.py again VERDICTS TRX... -- TRX...    what came of those as they were run once more, alone: over HttpAsmHandler, and behind the -- over .NET's: one that failed again and never over .NET's is a fault

VERDICTS has a line for each reason: an extended regular expression that a test's name is searched with (its class without grpc-dotnet's namespace, a dot, its method and its arguments), a kind, the reason in words, and a second
expression, which the failure's words are searched with, so that a test that fails for another reason than its own is seen; tabs between. The first line that fits counts. The kinds:

    later      HttpAsm does not have it yet
    dotnet     the test wants .NET's class itself, by its type or by the words of its exceptions, which no other handler can satisfy
    race       the test asks its client for what only its server is sure to have heard yet: over .NET's handler the client is early enough, over ours not always

Exit status: 0 when every failure has a reason, 1 when one has none, 2 for a file that cannot be read."""
import re
import sys
import xml.etree.ElementTree as xml

SPACE = {"t": "http://microsoft.com/schemas/VisualStudio/TeamTest/2010"}  # the namespace of dotnet test's results
KINDS = {"later": "not there yet", "dotnet": "wants .NET's own class", "race": "asks too soon"}
VERSIONS = {"h2": "HTTP/2", "h3": "HTTP/3"}


def results(path):
    """What became of each test.

    Args:
        path: The file that dotnet test wrote (trx).

    Returns:
        A list of its tests, each a tuple: its name, its outcome in dotnet test's words ("Passed", "Failed", "NotExecuted"), and what a failure said, on one line.

    Raises:
        SystemExit: The file is not there or is no such file (status 2).
    """
    try:
        root = xml.parse(path).getroot()
    except (OSError, xml.ParseError) as error:
        print(f"judge.py: {path}: {error}", file=sys.stderr)
        sys.exit(2)
    classes = {test.get("id"): test.find("t:TestMethod", SPACE).get("className").replace("Grpc.AspNetCore.FunctionalTests.", "") for test in root.iterfind(".//t:UnitTest", SPACE)}
    found = []
    for result in root.iterfind(".//t:UnitTestResult", SPACE):
        said = result.find(".//t:ErrorInfo/t:Message", SPACE)
        words = " ".join((said.text or "").split()) if said is not None else ""
        found.append((f"{classes.get(result.get('testId'), '?')}.{result.get('testName')}", result.get("outcome"), words))
    return found


def reasons(path):
    """The reasons that failures have.

    Args:
        path: verdicts.tsv.

    Returns:
        A list of them, each a tuple: the expression for a test's name, the kind, the reason in words, the expression for what its failure says.

    Raises:
        SystemExit: A line is not of four parts, or its kind is none (status 2).
    """
    found = []
    with open(path, encoding="utf-8") as lines:
        for number, line in enumerate(lines, 1):
            if line.startswith("#") or not line.strip():
                continue
            parts = line.rstrip("\r\n").split("\t")
            if len(parts) != 4 or parts[1] not in KINDS:
                print(f"judge.py: {path}, line {number}: a pattern, a kind, a reason and what the failure says, with tabs between", file=sys.stderr)
                sys.exit(2)
            found.append((re.compile(parts[0]), parts[1], parts[2], re.compile(parts[3])))
    return found


def reason_of(name, words, known):
    """The reason of one failure.

    Args:
        name: The test's name.
        words: What its failure said.
        known: The reasons (reasons).

    Returns:
        The first that fits, or None.
    """
    return next((reason for reason in known if reason[0].search(name) and reason[3].search(words)), None)


def report(verdicts, handler, over, path):
    """Prints how many tests pass, and why the others do not.

    Args:
        verdicts: verdicts.tsv.
        handler: "httpasm", or "dotnet", whose failures nobody judges.
        over: The version that a test used where it named none, "h2" or "h3".
        path: The results.

    Returns:
        The exit status: 0 where every failure has a reason.
    """
    tests = results(path)
    ran = [test for test in tests if test[1] != "NotExecuted"]
    failed = sorted(test for test in ran if test[1] != "Passed")
    who = "HttpAsmHandler" if handler == "httpasm" else ".NET's own handler"
    print(f"{who} over {VERSIONS[over]}: {len(ran) - len(failed)} of {len(ran)} tests pass ({len(tests) - len(ran)} skipped by grpc-dotnet).")
    known = reasons(verdicts) if handler == "httpasm" else []
    open_ones = 0
    for kind, reason in dict.fromkeys((reason[1], reason[2]) for reason in known):
        those = [name for name, _, words in failed if (why := reason_of(name, words, known)) and (why[1], why[2]) == (kind, reason)]
        if those:
            print(f"  {len(those)} {KINDS[kind]}: {reason}")
            for name in those:
                print(f"      {name}")
    for name, _, words in failed:
        if reason_of(name, words, known) is None:
            open_ones += 1
            print(f"  {'WITHOUT A REASON' if handler == 'httpasm' else 'fails'}: {name}\n      {words[:600]}")
    return 1 if open_ones else 0


def without_reason(verdicts, path):
    """The tests that failed without a reason.

    Args:
        verdicts: verdicts.tsv.
        path: The results.

    Returns:
        Their names, without arguments, each once.
    """
    known = reasons(verdicts)
    return list(dict.fromkeys(name.split("(")[0] for name, outcome, words in results(path) if outcome not in ("Passed", "NotExecuted") and reason_of(name, words, known) is None))


def again(verdicts, ours, theirs):
    """Prints what came of the failures without a reason as they were run again.

    Args:
        verdicts: verdicts.tsv.
        ours: The results over HttpAsmHandler, a file for each time.
        theirs: Those over .NET's handler.

    Returns:
        The exit status: 1 where a test failed again, and never over .NET's.
    """
    times = [name for path in ours for name in without_reason(verdicts, path)]
    control = [name.split("(")[0] for path in theirs for name, outcome, _ in results(path) if outcome not in ("Passed", "NotExecuted")]
    faults = 0
    for name in dict.fromkeys(times):
        fault = name not in control
        faults += fault
        print(f"  again: {name}: failed {times.count(name)} of {len(ours)} times, over .NET's handler {control.count(name)} of {len(theirs)}: {'a fault' if fault else 'the test is one that fails by itself'}")
    if not times:
        print(f"  again: none of them failed in {len(ours)} times more")
    return 1 if faults else 0


def main(arguments):
    """Does what the arguments say.

    Args:
        arguments: The command and what goes with it.

    Returns:
        The exit status.
    """
    match arguments:
        case ["report", verdicts, handler, over, path]:
            return report(verdicts, handler, over, path)
        case ["open", verdicts, path]:
            print("|".join(f"FullyQualifiedName~{name}" for name in without_reason(verdicts, path)))
            return 0
        case ["again", verdicts, *paths] if "--" in paths:
            return again(verdicts, paths[:paths.index("--")], paths[paths.index("--") + 1:])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
