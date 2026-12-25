#!/usr/bin/env python3
"""compare.py - reads what xunit's console said of .NET's tests over two handlers (run.sh) and sets them side by side.

    compare.py hung LOG                              the test that began last in a log that was cut off, and did not end; nothing where none did
    compare.py methods LOG                           every method that began in it, one a line: what the class need not run again
    compare.py report RESULTS VERDICTS PATTERN HANDLER...
                                                     the report, for each HANDLER but dotnet, over the classes that PATTERN fits: how many tests it passes of those that .NET's own handler passes (its last results), and every
                                                     test that .NET's passes and it does not, by the reason that VERDICTS has for it
    compare.py explain RESULTS VERDICTS PATTERN HANDLER
                                                     the same tests one by one under their reasons, each with what it said: whether a reason is true is read here
    compare.py between RESULTS PATTERN HANDLER OTHER what HANDLER passes and OTHER does not, each with what it said: httpasm and httpasm-16, say
    compare.py heard RESULTS PATTERN HANDLER         the tests that pass over .NET's own handler and over HANDLER and were given different exceptions (Heard.cs): one that wants no more than some exception proves nothing by itself
    compare.py vacuous RESULTS PATTERN HANDLER       the tests that pass over HANDLER and .NET's own and over a handler that fails every request (httpasm-broken) as well: what they prove is which exception came, and no more
    compare.py control RESULTS                       control.tsv anew, out of the last results of .NET's own handler, on standard output
    compare.py open RESULTS VERDICTS PATTERN HANDLER for each log with a test that has no reason its name, a tab, and the methods of those tests: what run.sh runs again
    compare.py failed LOG METHOD...                  nothing but the exit status: 0 when each of the methods has a case in the log that does not pass
    compare.py again RESULTS VERDICTS PATTERN HANDLER what came of that over both handlers: a test that failed again over HANDLER and never over .NET's is a fault, any other is told and no more

What .NET's own handler passes is read from its results beside HANDLER's. Where it did not run - on CI, whose time it would double - control.tsv beside this file has it: how many cases of each method pass, and the few that do not by
their names. `run.sh` with HANDLERS=dotnet and then `compare.py control` make it anew, when the tag of the clone moves.

VERDICTS (verdicts.tsv) has a line for each reason: an extended regular expression that a test's full name is searched with, a kind, the reason in words, and where that says more than the name, a second expression that the
failure's words are searched with ("hung" for a test that hung), with tabs between. The first line that fits counts. The kinds:

    departure  HttpAsm does otherwise on purpose, and docs/DESIGN.md or the guide says so
    later      HttpAsm does not have it yet
    inside     the test looks at .NET's own insides (its private fields, its meters, the exact frames its handler sends), which no other handler can satisfy
    shim       the test is of the class SocketsHttpHandler itself, which HttpAsm has none of: that its settings cannot be changed any more, say
    blocking   the blocking engine does not do it, and its documentation says so (HttpAsmClientEngine.Blocking): looked at for the handler httpasm-blocking alone, and before the other lines
    workers    it is so with more than one worker, on purpose: looked at for httpasm-N and httpasm-uring-N alone, and before the other lines

Two failures need no line, for their exception names what is missing: NotThereYet (Shims.cs), of a test that asked for a setting HttpAsm has not, is of the kind "later"; and the blocking engine's own refusal of HTTP/2, HTTP/3 and
proxies is of the kind "blocking". Where every class was compared, a line whose tests ran and fit no difference any more is reported too, so that the file cannot grow old. Exit status: 0 when every difference has a reason, 1 when one has none."""
import collections
import itertools
import os
import re
import sys

NAME = r'(?P<name>System\.Net\S.*?|[A-Z]\S.*?)'
BEGUN = re.compile(r'^\s+' + NAME + r' \[STARTING\]\s*$')
ENDED = re.compile(r'^\s+' + NAME + r' \[FINISHED\] Time: (?P<time>[0-9.,]+)s\s*$')
FAILED = re.compile(r'^\s+' + NAME + r' \[FAIL\]\s*$')
SKIPPED = re.compile(r'^\s+' + NAME + r' \[SKIP\]\s*$')
COLOR = re.compile(r'\x1b\[[0-9;]*m')
RANDOM = re.compile('\\[\\d+, \\d+, \\d+, \\d+, \\d+, \u00b7{3}\\]')  # in a case's name, the first five octets of an array of the test's: a multipart content's boundary, or a content, drawn anew each time
OWN = re.compile(r'fe80::[0-9a-f:]+%\w+')  # in a case's name, an address that a machine has on one of its networks and no other machine has

CONTROL = 'dotnet'                       # the folder of .NET's own handler's results
BROKEN = 'httpasm-broken'                # and that of the one that fails every request (Shims.cs, Broken)
KEPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'control.tsv')  # what it passes, for a machine where it did not run
KINDS = ('departure', 'inside', 'later', 'shim', 'blocking', 'workers')
MISSING = re.compile(r'HttpAsmHandler has no ([A-Za-z0-9, ]+)')
REFUSED = (                              # what the blocking engine says of what it does not speak (HttpConnectionHandler.cs)
    (re.compile(r"HttpAsmHandler's blocking engine speaks HTTP/1\.1 alone"), 'HTTP/2 and HTTP/3: that engine speaks HTTP/1.1 alone, and says so'),
    (re.compile(r"HttpAsmHandler's blocking engine goes through none"), 'proxies: that engine goes through none, and says so (a ConnectCallback too, for which Relay.cs is one)'),
)


def lines_of(path):
    """A log's lines, without the colors that the console may have put into them.

    Args:
        path: The log.

    Yields:
        Each line, without its end.
    """
    with open(path, encoding='utf-8', errors='replace') as log:
        for line in log:
            yield COLOR.sub('', line.rstrip('\r\n'))


def read(path):
    """The tests of one class, out of what xunit's console wrote about it.

    Args:
        path: The log; a class that was run again after a test hung has all its runs in it, and the last word about a test counts.

    Returns:
        A dictionary from a test's full name to (outcome, words, seconds, heard). An outcome is pass, fail, skip or hung; the words are the lines of a failure, or of why a test was skipped; heard are the exceptions that its
        assertions were given, as Heard.cs writes them. A test that began and never ended is left out: run.sh has named it, on a line of its own. What is another one in each run or on each machine is told alike in the names: a test's own
        octets (RANDOM), a machine's own address (OWN), and the port of the server beside the tests, whose addresses "[SERVERS] A B C", a line of run.sh's, has in the order of the names below; inside a query it is written with a "%3A".
        Cases whose names are then equal count as one, which passes when all of them do.
    """
    tests, words, current, running, servers = {}, None, None, None, {}
    for line in lines_of(path):
        if line.startswith('[SERVERS] '):
            servers = dict(zip(line.split()[1:], ('http11.server', 'https11.server', 'https20.server')))
            continue
        for address, name in servers.items():
            line = line.replace(address, name).replace(address.replace(':', '%3A'), name)
        line = OWN.sub('link-local', RANDOM.sub('[octets]', line))
        for pattern, outcome in ((FAILED, 'fail'), (SKIPPED, 'skip')):
            found = pattern.match(line)
            if found:
                current = found['name']
                words = []
                tests[current] = [outcome, words, 0.0, tests[current][3] if current in tests else []]
                break
        else:
            begun, ended = BEGUN.match(line), ENDED.match(line)
            if begun:
                current = words = None
                running = tests.setdefault(begun['name'], ['begun', [], 0.0, []])
            elif ended:
                current = words = None
                test = tests.setdefault(ended['name'], ['begun', [], 0.0, []])
                if test[0] == 'begun':
                    test[0] = 'pass'
                test[2] = float(ended['time'].replace(',', ''))
            elif line.startswith('[HEARD] '):
                if running is not None:
                    running[3].append(line[8:])
            elif line.startswith('[HUNG] '):
                tests[line[7:]] = ['hung', [], 0.0, []]
                current = words = None
            elif line.startswith(('[DIED] ', '[STUCK] ', '[GAVE UP] ')):
                tests[line] = ['fail', [line], 0.0, []]
                current = words = None
            elif words is not None and line.strip() and len(words) < 40:
                words.append(line.strip())
    return {name: tuple(test) for name, test in tests.items() if test[0] != 'begun'}


def hung(path):
    """The test that hung, for run.sh to leave out at its next try.

    Args:
        path: The log of a class that was cut off.

    Returns:
        The full name of the test that began last and did not end; None where the time was over between two tests.
    """
    open_ = None
    for line in lines_of(path):
        begun, ended = BEGUN.match(line), ENDED.match(line)
        if begun:
            open_ = begun['name']
        elif ended and ended['name'] == open_:
            open_ = None
    return open_


def methods(path):
    """The methods of which a log has at least one case.

    Args:
        path: The log.

    Returns:
        Their names with the class, without a case's arguments, each once, in the order in which they began.
    """
    return list(dict.fromkeys(begun['name'].split('(')[0] for begun in map(BEGUN.match, lines_of(path)) if begun))


def all_of(folder, pattern='.'):
    """Every test of one handler.

    Args:
        folder: Its results, a log for each class, and another one for its tests of the outer loop.
        pattern: An expression that a class' full name is searched with; the others are passed over.

    Returns:
        A dictionary from each log's name, without its end - a class, or a class and ".outer" -, to its tests, as read() returns them.
    """
    logs = {}
    for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        if name.endswith('.log') and re.search(pattern, name.removesuffix('.log').removesuffix('.outer')):
            logs[name.removesuffix('.log')] = read(os.path.join(folder, name))
    return logs


def kept(path):
    """What control.tsv has of .NET's own handler (write_control).

    Args:
        path: The file.

    Returns:
        A dictionary from each log's name (all_of) to two others: from a method to how many of its cases pass, and from the name of each case that does not pass to its outcome.
    """
    logs, entry = {}, None
    for line in open(path, encoding='utf-8'):
        line = line.rstrip('\r\n')
        if not line or line.startswith('#'):
            continue
        if not line.startswith('\t'):
            entry, class_ = logs.setdefault(line, ({}, {})), line.removesuffix('.outer')
            continue
        name, word = line[1:].rsplit('\t', 1)
        entry[not word.isdigit()][f'{class_}.{name}'] = int(word) if word.isdigit() else word
    return logs


def write_control(results):
    """Prints control.tsv: for each log a line with its name, and below it, behind a tab and without the class, a method with the number of its cases that pass, or a case that does not with its outcome.

    Args:
        results: The folder with one folder for each handler.
    """
    print("# What .NET's own handler passes of its tests, for a run without it: compare.py says how this file is made and read. A class (.outer: its tests of the outer loop); under it each method with the number of its cases that pass,"
          ' and each case that does not pass.')
    for log, tests in all_of(os.path.join(results, CONTROL)).items():
        if not tests:
            continue
        print(log)
        class_ = log.removesuffix('.outer') + '.'
        for method, count in sorted(collections.Counter(name.split('(')[0] for name, test in tests.items() if test[0] == 'pass').items()):
            print(f'\t{method.removeprefix(class_)}\t{count}')
        for name, test in sorted(tests.items()):
            if test[0] != 'pass':
                print(f'\t{name.removeprefix(class_)}\t{test[0]}')


def control(results, pattern, mine):
    """The tests of .NET's own handler: its results beside another's, or where there are none, what control.tsv says of them.

    Args:
        results: The folder with one folder for each handler.
        pattern: Which classes (all_of).
        mine: The other handler's tests, by log.

    Returns:
        Two things: its tests by log, as all_of() returns them; and whether they come from a run. Out of the file they have no words, no time and nothing heard, and a case that the other handler did not run, whose name the file does not
        know, is called by its method and a number.
    """
    folder = os.path.join(results, CONTROL)
    if os.path.isdir(folder):
        return all_of(folder, pattern), True
    logs = {}
    for log, (passes, others) in kept(KEPT).items():
        if not re.search(pattern, log.removesuffix('.outer')):
            continue
        tests, ran = {name: (outcome, [], 0.0, []) for name, outcome in others.items()}, collections.Counter()
        for name in mine.get(log, {}):
            method = name.split('(')[0]
            if name not in others and method in passes:
                tests[name] = ('pass', [], 0.0, [])
                ran[method] += 1
        for method, count in passes.items():
            for number in range(ran[method], count):
                tests[f'{method}(case {number + 1})'] = ('pass', [], 0.0, [])
        logs[log] = tests
    return logs, False


def message(words):
    """What a person reads first of a failure: its message, without the stack, on one line.

    Args:
        words: The lines that read() kept.

    Returns:
        The text; empty for a test without any.
    """
    text = []
    for word in words:
        if word.startswith('Stack Trace:') or word.startswith('at '):
            break
        text.append(word)
    return ' '.join(text)


def said(test):
    """What a test that did not pass said.

    Args:
        test: What read() has of it, or None for one that was not run.

    Returns:
        Its message; "hung", "skipped: ..." or "not run" for one that had none to say.
    """
    if test is None:
        return 'not run'
    outcome, words, _, _ = test
    return {'hung': 'hung', 'skip': 'skipped: ' + message(words)}.get(outcome) or message(words)


class Verdicts:
    """The reasons of verdicts.tsv, and which of them one handler's differences used."""

    def __init__(self, path, handler):
        """Reads them.

        Args:
            path: The file.
            handler: The folder of the results that are judged: the kinds of one way through the handler come first for it, or not at all.

        Raises:
            ValueError: A line has not its three or four columns, or a kind that nobody knows.
        """
        self.lines, first = [], []
        for number, line in enumerate(open(path, encoding='utf-8'), 1):
            if not line.strip() or line.startswith('#'):
                continue
            pattern, kind, reason, *words = line.rstrip('\r\n').split('\t')
            if kind not in KINDS or len(words) > 1:
                raise ValueError(f'{path}:{number}: a pattern, a kind ({", ".join(KINDS)}), a reason and perhaps what the failure says, with tabs between')
            entry = {'number': number, 'pattern': re.compile(pattern), 'kind': kind, 'reason': reason, 'words': re.compile(words[0]) if words else None, 'used': 0}
            if kind == 'blocking' and handler == 'httpasm-blocking' or kind == 'workers' and re.fullmatch(r'httpasm(-uring)?-\d+', handler):
                first.append(entry)
            elif kind not in ('blocking', 'workers'):
                self.lines.append(entry)
        self.lines[:0] = first

    def judge(self, name, words):
        """The reason of one difference.

        Args:
            name: The test's full name.
            words: What it said (said()).

        Returns:
            Its kind and its reason, or None where it has none.
        """
        missing = MISSING.search(words)
        if missing:
            return 'later', missing[1].strip()
        for pattern, reason in REFUSED:
            if pattern.search(words):
                return 'blocking', reason
        for line in self.lines:
            if line['pattern'].search(name) and (line['words'] is None or line['words'].search(words)):
                line['used'] += 1
                return line['kind'], line['reason']
        return None


def differences(results, verdicts, pattern, handler):
    """Every test that .NET's own handler passes and another does not.

    Args:
        results: The folder with one folder for each handler.
        verdicts: The reasons (Verdicts).
        pattern: Which classes (all_of).
        handler: The folder of the handler under test.

    Returns:
        Five things: .NET's tests and the other's, each as one dictionary by full name, of the logs that the other one has; a list of (name, what it said, its kind and reason or None, its log); the logs that .NET's handler has
        and the other has not, with how many tests .NET's passed in each; and whether .NET's come from a run (control).
    """
    mine = all_of(os.path.join(results, handler), pattern)
    theirs, beside = control(results, pattern, mine)
    left = {log: sum(test[0] == 'pass' for test in tests.values()) for log, tests in theirs.items() if log not in mine}
    where = {name: log for logs in (theirs, mine) for log, tests in logs.items() for name in tests}
    theirs = {name: test for log, tests in theirs.items() if log in mine for name, test in tests.items()}
    mine = {name: test for tests in mine.values() for name, test in tests.items()}
    found, why = [], {}
    for name in sorted(set(theirs) | set(mine)):
        if theirs.get(name, ('absent',))[0] == 'pass' and mine.get(name, ('absent',))[0] != 'pass':
            words = said(mine.get(name))
            verdict = verdicts.judge(name, words)
            found.append((name, words, verdict))
            if words == 'hung' and verdict:
                why.setdefault(name.split('(')[0], verdict)
    # The cases behind one that hung were not run (run.sh leaves out the method), so what is said of that one is said of them.
    found = [(name, words, verdict or (why.get(name.split('(')[0]) if words == 'not run' else None), where[name]) for name, words, verdict in found]
    return theirs, mine, found, left, beside


def report(results, verdicts, pattern, handler):
    """Prints how one handler compares, and every difference that nobody has judged with its message.

    Args:
        results: The folder with one folder for each handler.
        verdicts: The path of the reasons.
        pattern: Which classes (all_of).
        handler: The folder of the handler under test.

    Returns:
        How many differences have no reason: 0 is what a run is good for.
    """
    judge = Verdicts(verdicts, handler)
    theirs, mine, found, left, beside = differences(results, judge, pattern, handler)
    count = collections.Counter((theirs.get(name, ('absent',))[0], mine.get(name, ('absent',))[0]) for name in set(theirs) | set(mine))
    outcomes = ('pass', 'fail', 'hung', 'skip', 'absent')
    print(f'| {CONTROL} \\ {handler} | ' + ' | '.join(outcomes) + ' |')
    print('|---|' + '---:|' * len(outcomes))
    for a in outcomes:
        print(f'| {a} | ' + ' | '.join(str(count[(a, b)]) for b in outcomes) + ' |')
    passed = sum(n for (a, _), n in count.items() if a == 'pass')
    print(f"\n{CONTROL} passes {passed}; of these {handler} passes {count[('pass', 'pass')]}, and {len(found)} are different:")
    by_reason = collections.Counter(verdict for _, _, verdict, _ in found if verdict)
    by_kind = collections.Counter(verdict[0] for _, _, verdict, _ in found if verdict)
    for kind in sorted(by_kind):
        print(f'  {by_kind[kind]:5} {kind}')
        for (_, reason), times in sorted(((verdict, times) for verdict, times in by_reason.items() if verdict[0] == kind), key=lambda entry: (-entry[1], entry[0])):
            print(f'        {times:5}  {reason}')
    if any(left.values()):
        print(f'  Not run over {handler}: {sum(left.values())} tests that {CONTROL} passes, of {sum(map(bool, left.values()))} classes or their outer loop')
    if pattern == '.':
        for line in judge.lines:
            if not line['used'] and any(line['pattern'].search(name) for name in mine):
                print(f"  verdicts.tsv:{line['number']} fits nothing any more: {line['pattern'].pattern}")
    slow = [(mine[n][2], theirs[n][2], n) for n in mine if beside and mine[n][0] == 'pass' and theirs.get(n, ('',))[0] == 'pass' and mine[n][2] > theirs[n][2] + 1.5]
    if slow:
        print(f'\nPassed, and more than 1.5 s slower than over {CONTROL} (somebody waits for a time limit): {len(slow)}')
        for seconds, usual, name in sorted(slow, reverse=True)[:80]:
            print(f'  {seconds:6.1f} s, {usual:4.1f} there: {name}')
    others = sum(1 for _ in differently(theirs, mine))
    if beside and others:
        print(f'\nPassed, and given other exceptions than over {CONTROL}: {others} (compare.py heard)')
    better = [n for n in sorted(theirs) if theirs[n][0] in ('fail', 'hung') and mine.get(n, ('absent',))[0] == 'pass']
    if better:
        print(f'\n{handler} passes {len(better)} that {CONTROL} does not:')
        for name in better:
            print(f'  {name}: {said(theirs[name])[:200]}')
    open_ = [(name, words) for name, words, verdict, _ in found if verdict is None]
    if open_:
        print(f'\nWITHOUT A REASON: {len(open_)}')
        # The cases behind one that hung were not run: a line for each method is enough of them.
        for method, times in collections.Counter(name.split('(')[0] for name, words in open_ if words == 'not run').most_common():
            print(f'  not run {times:5} of {method}')
        for name, words in open_:
            if words != 'not run':
                print(f'  {mine[name][0]} {name}\n      {words[:400]}')
    return len(open_)


def alone(results, pattern, handler):
    """Prints what one handler does not pass, where there is nothing to hold it to.

    Args:
        results: The folder with one folder for each handler.
        pattern: Which classes (all_of).
        handler: Its folder.
    """
    tests = {name: test for tests in all_of(os.path.join(results, handler), pattern).values() for name, test in tests.items()}
    print(handler, dict(collections.Counter(test[0] for test in tests.values())))
    for name, test in sorted(tests.items()):
        if test[0] in ('fail', 'hung'):
            print(f'  {test[0]} {name}\n      {said(test)[:400]}')


def explain(results, verdicts, pattern, handler):
    """Prints every difference under its reason, with what the test said, equal words once.

    Args:
        results: The folder with one folder for each handler.
        verdicts: The path of the reasons.
        pattern: Which classes (all_of).
        handler: The folder of the handler under test.
    """
    groups = collections.defaultdict(lambda: collections.defaultdict(list))
    for name, words, verdict, _ in differences(results, Verdicts(verdicts, handler), pattern, handler)[2]:
        # (what differs from run to run - ports, addresses, times - would keep equal failures apart)
        groups[verdict or ('WITHOUT A REASON', '')][re.sub(r'0x[0-9A-Fa-f]+|\d{4,}', 'N', words)[:300]].append(name)
    for (kind, reason), by_words in sorted(groups.items()):
        print(f'\n{kind}: {reason} ({sum(map(len, by_words.values()))})')
        for words, names in sorted(by_words.items(), key=lambda entry: -len(entry[1])):
            print(f'    {len(names)} x {words}')
            for method, times in collections.Counter(name.split('(')[0].replace('System.Net.Http.Functional.Tests.', '') for name in names).most_common():
                print(f'          {times:4} {method}')


def unexplained(results, verdicts, pattern, handler):
    """The differences without a reason.

    Args:
        results: The folder with one folder for each handler.
        verdicts: The path of the reasons.
        pattern: Which classes (all_of).
        handler: The folder of the handler under test.

    Returns:
        A dictionary from a test's full name to its log and what it said.
    """
    return {name: (log, words) for name, words, verdict, log in differences(results, Verdicts(verdicts, handler), pattern, handler)[2] if verdict is None}


def failed(path, names):
    """Whether each of some methods has failed in a log.

    Args:
        path: The log.
        names: The methods, with their class.

    Returns:
        True when each has a case that does not pass; one of which nothing was run has none.
    """
    return set(names) <= {name.split('(')[0] for name, test in read(path).items() if test[0] != 'pass'}


def again(results, verdicts, pattern, handler):
    """Prints what became of each difference without a reason when its method was run again, over the handler and over .NET's own (run.sh, AGAIN: the folders HANDLER.again1, HANDLER.again2 ... and dotnet.again1 ...).

    A handler's fault and a test that fails now and then by itself look the same the first time. They are told apart by more of the same: a test that fails again over the handler, and in as many tries never over .NET's own, is the
    handler's. One that never fails again was a moment of the machine's, or a race that no ten tries show: it is told, on CI as a warning that everybody sees, for the second time it comes is no chance any more.

    Args:
        results: The folder with one folder for each handler.
        verdicts: The path of the reasons.
        pattern: Which classes (all_of).
        handler: The folder of the handler under test.

    Returns:
        How many are faults.
    """
    faults, tries = 0, {}
    for folder in (handler, CONTROL):
        count = itertools.takewhile(os.path.isdir, (os.path.join(results, f'{folder}.again{n}') for n in itertools.count(1)))
        tries[folder] = [all_of(path) for path in count]
    for name, (log, words) in sorted(unexplained(results, verdicts, pattern, handler).items()):
        times, bad = {}, {}
        for folder, logs in tries.items():
            # (a log stops being tried when it has failed again; and a case that was not run has no name: its method says enough)
            made = [tests[log] for tests in logs if log in tests]
            times[folder] = len(made)
            bad[folder] = sum(any(test[0] != 'pass' for other, test in tests.items() if other == name or words == 'not run' and other.split('(')[0] == name.split('(')[0]) for tests in made)
        fault = bad[handler] > 0 and bad[CONTROL] == 0
        faults += fault
        text = (f"{name}: {'a fault' if fault else 'not told from chance'}: it failed, and again in {bad[handler]} of {times[handler]} more tries over {handler}, "
                f"over {CONTROL} in {bad[CONTROL]} of {times[CONTROL]}. {words[:300]}")
        print(f"::{'error' if fault else 'warning'} title=.NET's own tests::{text}" if os.environ.get('GITHUB_ACTIONS') else text)
    return faults


def between(results, pattern, one, other):
    """Prints what one handler passes and another does not.

    Args:
        results: The folder with one folder for each handler.
        pattern: Which classes (all_of).
        one: The folder of the first.
        other: The folder of the second.
    """
    first, second = all_of(os.path.join(results, one), pattern), all_of(os.path.join(results, other), pattern)
    for log in sorted(set(first) & set(second)):
        for name, test in sorted(first[log].items()):
            if test[0] == 'pass' and second[log].get(name, ('absent',))[0] != 'pass':
                print(f'  {name}\n      {said(second[log].get(name))[:400]}')


def differently(theirs, mine):
    """The tests that pass over both handlers and were given different exceptions.

    Args:
        theirs: The tests over .NET's own handler, by full name (differences()).
        mine: Those over the other.

    Yields:
        A test's name, what it was given over .NET's handler and what over the other.
    """
    for name in sorted(set(theirs) & set(mine)):
        if theirs[name][0] == mine[name][0] == 'pass' and theirs[name][3] != mine[name][3]:
            yield name, theirs[name][3], mine[name][3]


def heard(results, pattern, handler):
    """Prints them, equal pairs of exceptions once with their tests: first those of which a program notices something, whose outermost exception is of another type or has another HttpRequestError, then those that differ inside alone.

    Args:
        results: The folder with one folder for each handler.
        pattern: Which classes (all_of).
        handler: The folder of the handler under test.
    """
    theirs, mine = ({name: test for tests in all_of(os.path.join(results, folder), pattern).values() for name, test in tests.items()} for folder in (CONTROL, handler))
    groups = collections.defaultdict(list)
    for name, one, other in differently(theirs, mine):
        # A test that waits for several: only the places where they differ.
        pairs = [pair for pair in zip(one, other) if pair[0] != pair[1]] if len(one) == len(other) else [(' + '.join(one) or 'nothing', ' + '.join(other) or 'nothing')]
        groups[any(pair[0].split(' < ')[0] != pair[1].split(' < ')[0] for pair in pairs), tuple(dict.fromkeys(pairs))].append(name)
    for caught, title in ((True, 'A program catches something else'), (False, 'The same is caught, with something else inside')):
        print(f'\n{title}: {sum(len(names) for (outside, _), names in groups.items() if outside == caught)} tests')
        for (outside, pairs), names in sorted(groups.items(), key=lambda entry: -len(entry[1])):
            if outside != caught:
                continue
            print(f'\n  {len(names)} tests')
            for one, other in pairs:
                print(f'    {CONTROL}: {one}\n    {handler}: {other}')
            for method, times in collections.Counter(name.split('(')[0].replace('System.Net.Http.Functional.Tests.', '') for name in names).most_common(12):
                print(f'        {times:4} {method}')


def vacuous(results, pattern, handler):
    """Prints the tests that a handler which sends nothing passes too, by what is left of them as a proof: the exceptions that they were given, held to those over .NET's own.

    Args:
        results: The folder with one folder for each handler.
        pattern: Which classes (all_of).
        handler: The folder of the handler under test.
    """
    theirs, mine, broken = ({name: test for tests in all_of(os.path.join(results, folder), pattern).values() for name, test in tests.items() if test[0] == 'pass'} for folder in (CONTROL, handler, BROKEN))
    names = sorted(set(theirs) & set(mine) & set(broken))
    print(f'{len(names)} of {len(set(theirs) & set(mine))} tests pass over {CONTROL}, {handler} and {BROKEN}')
    groups = {'the same exceptions over both': [], 'other exceptions than over .NET\'s': [], 'no exception was asserted: what they prove has to be read': []}
    same, other, none = groups.values()
    for name in names:
        (none if not theirs[name][3] and not mine[name][3] else same if theirs[name][3] == mine[name][3] else other).append(name)
    for title, group in groups.items():
        print(f'\n{title}: {len(group)}')
        for method, times in collections.Counter(name.split('(')[0].replace('System.Net.Http.Functional.Tests.', '') for name in group).most_common():
            print(f'    {times:4} {method}')


def main(arguments):
    """Does what the command line asks for.

    Args:
        arguments: What stands behind the program's name.

    Returns:
        The exit status.
    """
    verb, rest = (arguments[0], arguments[1:]) if arguments else ('', [])
    if verb == 'hung' and len(rest) == 1:
        print(hung(rest[0]) or '', end='')
    elif verb == 'methods' and len(rest) == 1:
        print('\n'.join(methods(rest[0])))
    elif verb == 'report' and len(rest) >= 4:
        results, verdicts, pattern, *handlers = rest
        ours, open_ = [handler for handler in handlers if handler != CONTROL], 0
        held = os.path.isdir(os.path.join(results, CONTROL)) or os.path.isfile(KEPT)
        for handler in ours or [CONTROL]:
            if held and handler != CONTROL:
                open_ += report(results, verdicts, pattern, handler)
            else:
                alone(results, pattern, handler)
            print()
        return 1 if open_ else 0
    elif verb == 'explain' and len(rest) == 4:
        explain(*rest)
    elif verb == 'between' and len(rest) == 4:
        between(*rest)
    elif verb == 'heard' and len(rest) == 3:
        heard(*rest)
    elif verb == 'vacuous' and len(rest) == 3:
        vacuous(*rest)
    elif verb == 'control' and len(rest) == 1:
        write_control(rest[0])
    elif verb == 'open' and len(rest) == 4:
        logs = collections.defaultdict(set)
        for name, (log, _) in unexplained(*rest).items():
            logs[log].add(name.split('(')[0])
        for log, names in sorted(logs.items()):
            print(f"{log}\t{' '.join(sorted(names))}")
    elif verb == 'failed' and len(rest) >= 2:
        return 0 if failed(rest[0], rest[1:]) else 1
    elif verb == 'again' and len(rest) == 4:
        return 1 if again(*rest) else 0
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
