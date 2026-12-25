#!/usr/bin/env python3
"""compare.py - reads what xunit's console said of .NET's tests over two handlers (run.sh) and sets them side by side.

    compare.py hung LOG                              the test that began last in a log that was cut off, and did not end; nothing where none did
    compare.py methods LOG                           every method that began in it, one a line: what the class need not run again
    compare.py report RESULTS VERDICTS CONTROL OURS  the report: how many tests each handler passes, and every test that the control passes and ours does not, by the reason that VERDICTS has for it

VERDICTS (verdicts.tsv) has a line for each reason: an extended regular expression that a test's full name is searched with, a kind, and the reason in words, with tabs between. The first line that fits counts. The kinds:

    departure  HttpAsm does otherwise on purpose, and docs/DESIGN.md or the guide says so
    later      HttpAsm does not have it yet
    inside     the test looks at .NET's own insides (its private fields, its meters, the exact frames its handler sends), which no other handler can satisfy
    shim       the test is of the class SocketsHttpHandler itself, which HttpAsm has none of: that its settings cannot be changed any more, say

A failure whose exception is NotThereYet (Shims.cs) needs no line: the test asked for a setting that HttpAsm has not, and the exception names it. Such a one is of the kind "later".
A line that fits no difference any more is reported too, so that the file cannot grow old. Exit status: 0 when every difference has a reason, 1 when one has none."""
import collections
import os
import re
import sys

NAME = r'(?P<name>System\.Net\S.*?|[A-Z]\S.*?)'
BEGUN = re.compile(r'^\s+' + NAME + r' \[STARTING\]\s*$')
ENDED = re.compile(r'^\s+' + NAME + r' \[FINISHED\] Time: (?P<time>[0-9.,]+)s\s*$')
FAILED = re.compile(r'^\s+' + NAME + r' \[FAIL\]\s*$')
SKIPPED = re.compile(r'^\s+' + NAME + r' \[SKIP\]\s*$')
COLOR = re.compile(r'\x1b\[[0-9;]*m')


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
        A dictionary from a test's full name to (outcome, words, seconds). An outcome is pass, fail, skip or hung; the words are the lines of a failure, or of why a test was skipped. A test that began and never ended is
        left out: run.sh has named it, on a line of its own.
    """
    tests, words, current = {}, None, None
    for line in lines_of(path):
        for pattern, outcome in ((FAILED, 'fail'), (SKIPPED, 'skip')):
            found = pattern.match(line)
            if found:
                current = found['name']
                words = []
                tests[current] = [outcome, words, 0.0]
                break
        else:
            begun, ended = BEGUN.match(line), ENDED.match(line)
            if begun:
                current = words = None
                tests.setdefault(begun['name'], ['begun', [], 0.0])
            elif ended:
                current = words = None
                test = tests.setdefault(ended['name'], ['begun', [], 0.0])
                if test[0] == 'begun':
                    test[0] = 'pass'
                test[2] = float(ended['time'].replace(',', ''))
            elif line.startswith('[HUNG] '):
                tests[line[7:]] = ['hung', [], 0.0]
                current = words = None
            elif line.startswith(('[DIED] ', '[STUCK] ', '[GAVE UP] ')):
                tests[line] = ['fail', [line], 0.0]
                current = words = None
            elif words is not None and line.strip() and len(words) < 40:
                words.append(line.strip())
    return {name: (outcome, words, seconds) for name, (outcome, words, seconds) in tests.items() if outcome != 'begun'}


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


def all_of(folder):
    """Every test of one handler.

    Args:
        folder: Its results, a log for each class.

    Returns:
        As read() returns them, all classes together: a test's full name begins with its class.
    """
    tests = {}
    for name in sorted(os.listdir(folder)):
        if name.endswith('.log'):
            tests.update(read(os.path.join(folder, name)))
    return tests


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


def report(results, verdicts, control, ours):
    """Prints the comparison, and every difference that nobody has judged with its message.

    Args:
        results: The folder with one folder for each handler.
        verdicts: The reasons (this file's header says how they are written).
        control: The name of .NET's handler's folder, by which the tests that can pass here are told.
        ours: The name of the folder of the handler under test.

    Returns:
        How many differences have no reason: 0 is what a run is good for.

    Raises:
        ValueError: A line of the verdicts has not its three columns.
    """
    theirs, mine = all_of(os.path.join(results, control)), all_of(os.path.join(results, ours))
    lines = []
    for number, line in enumerate(open(verdicts, encoding='utf-8'), 1):
        if line.strip() and not line.startswith('#'):
            pattern, kind, reason = line.rstrip('\r\n').split('\t')
            lines.append([re.compile(pattern), kind, reason, 0, number])
    count = collections.Counter()
    by_reason, open_ = collections.defaultdict(list), []
    for name in sorted(set(theirs) | set(mine)):
        a, b = theirs.get(name, ('absent', [], 0))[0], mine.get(name, ('absent', [], 0))[0]
        count[(a, b)] += 1
        if a != 'pass' or b in ('pass', 'skip'):
            continue
        words = message(mine[name][1]) if name in mine else ''
        missing = re.search(r'HttpAsmHandler has no ([A-Za-z0-9, ]+)', words)
        if missing:
            by_reason[('later', missing[1].strip())].append(name)
            continue
        for line in lines:
            if line[0].search(name):
                line[3] += 1
                by_reason[(line[1], line[2])].append(name)
                break
        else:
            open_.append((name, b, words))
    print(f'| {control} \\ {ours} | pass | fail | hung | skip | absent |')
    print('|---|---:|---:|---:|---:|---:|')
    for a in ('pass', 'fail', 'hung', 'skip', 'absent'):
        print(f'| {a} | ' + ' | '.join(str(count[(a, b)]) for b in ('pass', 'fail', 'hung', 'skip', 'absent')) + ' |')
    passed = sum(n for (a, _), n in count.items() if a == 'pass')
    print(f"\n{control} passes {passed}; of these {ours} passes {count[('pass', 'pass')]}, and {passed - count[('pass', 'pass')]} are different:")
    for (kind, reason), names in sorted(by_reason.items(), key=lambda e: (e[0][0], -len(e[1]))):
        print(f'  {len(names):5} {kind}: {reason}')
    for pattern, kind, reason, used, number in lines:
        if not used:
            print(f'  verdicts.tsv:{number} fits nothing any more: {pattern.pattern}')
    slow = [(mine[n][2], theirs[n][2], n) for n in mine if mine[n][0] == 'pass' and theirs.get(n, ('',))[0] == 'pass' and mine[n][2] > theirs[n][2] + 1.5]
    if slow:
        print(f'\nPassed, and more than 1.5 s slower than over {control} (somebody waits for a time limit): {len(slow)}')
        for seconds, usual, name in sorted(slow, reverse=True)[:80]:
            print(f'  {seconds:6.1f} s, {usual:4.1f} there: {name}')
    better = [n for n in sorted(theirs) if theirs[n][0] in ('fail', 'hung') and mine.get(n, ('absent',))[0] == 'pass']
    if better:
        print(f'\n{ours} passes {len(better)} that {control} does not:')
        for name in better:
            print(f'  {name}: {message(theirs[name][1])[:200]}')
    if open_:
        print(f'\nWITHOUT A REASON: {len(open_)}')
        absent = collections.Counter(name.split('(')[0].rsplit('.', 1)[0] for name, outcome, _ in open_ if outcome == 'absent')
        for name, number in absent.most_common():
            print(f'  absent {number:5} of {name}')
        for name, outcome, words in open_:
            if outcome != 'absent':
                print(f'  {outcome} {name}\n      {words[:400]}')
    return len(open_)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == 'hung':
        print(hung(sys.argv[2]) or '', end='')
    elif len(sys.argv) == 3 and sys.argv[1] == 'methods':
        print('\n'.join(methods(sys.argv[2])))
    elif len(sys.argv) >= 5 and sys.argv[1] == 'report':
        if len(sys.argv) == 5:                                               # one handler alone: its own results
            only = all_of(os.path.join(sys.argv[2], sys.argv[4]))
            print(collections.Counter(outcome for outcome, _, _ in only.values()))
            for name, (outcome, words, _) in sorted(only.items()):
                if outcome in ('fail', 'hung'):
                    print(f'  {outcome} {name}\n      {message(words)[:400]}')
            sys.exit(0)
        sys.exit(1 if report(*sys.argv[2:6]) else 0)
    else:
        sys.exit(__doc__)
