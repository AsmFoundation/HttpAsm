#!/usr/bin/env python3
"""release.py - a version's GitHub release: its page, made of the version's notes and its packages, and the release itself (.github/workflows/release.yml).

  release.py notes VERSION                 holds the version's notes to what a release's page takes, before there are any packages
  release.py compose VERSION FOLDER PAGE   holds them too, and writes the page: the notes, and behind them how to install the packages of FOLDER
  release.py ready VERSION FOLDER          asks, as the last thing before the packages of FOLDER are pushed to nuget.org, whether they still may be
  release.py publish VERSION FOLDER PAGE   makes the release of the version's tag: PAGE, as compose wrote it, with every file of FOLDER

The notes are docs/releases/RELEASE_<version>.md, written by hand and committed before the tag is set. Their first line names the release,
"# HttpAsm <version>" or "# HttpAsm <version> - <title>", and all that follows is its text. nuget.org keeps for good what it has once taken, and
each package there leads to this page: so a fault in the notes has to show before anything leaves, and the CI composes the page of the version at
hand on every push (tests/packages/run.sh check). It is refused for:

  - a first line of another form or of another version; no text behind it; more of it than GitHub takes; no section in CHANGELOG.md, to which the page leads;
  - another version than this one where a reader installs from (a command, a package's address, a package's file), which is what stays behind where the
    last release's notes were copied; and, anywhere, a version of HttpAsm's that CHANGELOG.md does not know;
  - what a release's page shows otherwise than the file's own: there the end of a line is one, no heading has a name for a link to lead to, and a short address
    begins at the repository's root, where the file's begins at its folder. And what would take in all that comes behind it: a block of code, a <details> or a
    comment that never ends;
  - packages that do not read, that have another version, or that are not as many as the projects of src/ that say IsPackable.

ready and publish are for the run that the push of the version's tag started, and refuse any other: a rehearsal, a branch. The CI has run for half an hour
by then, and a tag that was moved or taken back meanwhile ends them. ready also asks nuget.org for another commit's packages under this version, which the
push would pass over without a word, as it does with what an earlier run of this commit brought.

publish may run again. One that broke off has left a draft, which nobody sees, and the next goes on with it. A file that the release has already is
compared and never replaced: two packs of one commit are two files, for every entry of a package carries the time, and nuget.org keeps the first.

Both take from their environment what a job has there - GITHUB_EVENT_NAME, GITHUB_REF, GITHUB_SHA, GITHUB_REPOSITORY, GITHUB_API_URL - and GH_TOKEN, which
publish needs with the right to write contents. HTTPASM_NUGET names another nuget.org, for the tests.

Exit status: 0; 1 with a line for each fault; 2 for a wrong call. tests/packages/release_test.py shows that each of these faults is refused.
"""
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as xml
import zipfile
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPOSITORY = "https://github.com/AsmFoundation/HttpAsm"

# Where nuget.org gives out what it has.
NUGET = os.environ.get("HTTPASM_NUGET", "https://api.nuget.org/v3-flatcontainer")

# The longest text that GitHub takes for a release, in characters.
LONGEST = 125_000

# In which order the page names the packages: what most look for first, what the others stand on last. One that is not here comes behind them, so that a new
# package is on the page whether anybody thought of this list or not.
ORDER = ["HttpAsm.Net.Http", "HttpAsm.Extensions.Http", "HttpAsm.AspNetCore.Kestrel", "HttpAsm"]

NUMBER = r"\d+\.\d+\.\d+(?:-[A-Za-z][0-9A-Za-z]*(?:\.\d+)*)?"
# A version right behind a package of ours: HttpAsm --version 1.2.3, Include="HttpAsm" Version="1.2.3", HttpAsm@1.2.3, packages/HttpAsm/1.2.3, HttpAsm.1.2.3.nupkg.
INSTALLED = re.compile(rf"HttpAsm(?:\.[A-Z][A-Za-z]*)*(?:[@/.]|\"\s+Version=\"|\s+(?:--version|-Version|-v)[ =]\"?)({NUMBER})", re.IGNORECASE)
# A tag in an address of this repository; and a prerelease anywhere, of which the word behind its number tells whether it can be one of ours.
ADDRESS = re.compile(r"github\.com/AsmFoundation/HttpAsm/[^\s)>\"]*")
TAG = re.compile(rf"(?<![0-9A-Za-z])v({NUMBER})")
PRERELEASE = re.compile(r"(?<!\d)(?<!\d\.)(\d+\.\d+\.\d+)-([A-Za-z][0-9A-Za-z]*(?:\.\d+)*)")
STAGE = re.compile(r"prerelease|preview|alpha|beta|rc", re.IGNORECASE)

# Where a block of code begins, by itself or as a list's entry; and where a link leads: [text](address), [name]: address, and HTML's.
FENCE = re.compile(r"\s*(?:(?:[-*+]|\d+[.)])\s+)?(`{3,}(?=[^`]*$)|~{3,})")
LINK = re.compile(r"\]\(\s*<?([^)\s>]+)|^\s*\[(?!\^)[^\]]+\]:\s*<?([^\s>]+)|\b(?:href|src)=\"([^\"]*)\"")
# A line that is no part of a paragraph: an empty one, a heading, a table's row, HTML, a line across, a link's address, the word that makes a quotation a note. And one that
# begins something of its own: any of these, or a list's entry.
APART = r"$|#{1,6}\s|\||</?[A-Za-z!]|(?:-{3,}|\*{3,}|_{3,})\s*$|\[[^\]]+\]:|\[![A-Z]+\]\s*$"
NO_TEXT = re.compile(rf"\s*(?:{APART})")
BEGINS = re.compile(rf"\s*(?:{APART}|(?:[-*+]|\d+[.)])\s)")
# A line that ends where a sentence does, or that its writer broke on purpose.
COMPLETE = re.compile(r"(?:[.!?:;][*_)\]\"'`\u2019\u201d]*|<br ?/?>|\\|  )$")

faults: list[str] = []


def fault(text: str) -> None:
    """Notes one fault; the run goes on where it can, so that one call shows them all.

    Args:
        text: What is wrong, and first where it is.
    """
    faults.append(text)


def versions(line: str, version: str, known: set[str]) -> Iterator[str]:
    """Looks for versions of HttpAsm's that a line of the notes may not name.

    Only what can be told for one of HttpAsm's is judged: the notes name other projects' versions too, and "until 0.1.0" is no mistake.

    Args:
        line: The line.
        version: The version that is released.
        known: It, and every version that CHANGELOG.md has a section for.

    Yields:
        What is wrong with each of them.
    """
    installed = set(INSTALLED.findall(line)) - {version}
    for other in sorted(installed):
        yield f"has somebody install {other}, and this release is {version}"
    # (a slip of the pen has the number of one of ours, and a word that no version of ours had: 0.1.0-prelease1)
    numbers = {own.partition("-")[0] for own in known}
    named = {f"{number}-{word}" for number, word in PRERELEASE.findall(line) if number in numbers or STAGE.match(word)}
    named.update(tag for address in ADDRESS.findall(line) for tag in TAG.findall(address))
    for other in sorted(named - known - installed):
        yield f"names {other}, which has no section in CHANGELOG.md"


def shown(lines: list[str], first: int) -> Iterator[tuple[int, str]]:
    """Looks for what a release's page would show otherwise than the file looks.

    Args:
        lines: The notes' text, line by line.
        first: The number of the first of them in the file.

    Yields:
        The number of a line, and what is wrong with it.
    """
    fence, before = "", ""
    still_open: list[tuple[int, str]] = []
    for number, line in enumerate(lines, first):
        line = re.sub(r"^\s*(?:>\s?)+", "", line)       # (what is quoted is judged as if it stood by itself)
        if fence:
            if re.fullmatch(rf"\s*{re.escape(fence[0])}{{{len(fence)},}}\s*", line):
                fence = ""
                still_open.pop()
            continue
        block = FENCE.match(line)
        if block:
            fence, before = block[1], ""
            still_open.append((number, "a block of code"))
            continue
        prose = re.sub(r"`[^`]*`", "", line)            # (what stands in a line as code is no link and no tag)
        for tag in re.findall(r"</?details\b|<!--", prose):
            if tag == "</details":
                still_open = still_open[:-1]
            else:
                still_open.append((number, f"a {tag}{'>' if tag == '<details' else ''}"))
        for link in LINK.finditer(prose):
            address = link[1] or link[2] or link[3] or ""
            if not re.match(r"https?://|mailto:", address):
                yield number, f"leads to '{address}', which is not one place from the file and from a release's page: the whole address is"
        # GitHub ends a line there where the file does: a sentence that goes on in the next one was wrapped, and is torn on the page.
        if not NO_TEXT.match(before) and not BEGINS.match(line) and not COMPLETE.search(before):
            yield number - 1, "ends in the middle of a sentence, and so it does on a release's page: a paragraph is one line"
        before = line
    for number, what in still_open:
        yield number, f"begins {what} that never ends: what follows the notes on the page would be in it"


def read(version: str) -> tuple[str, str]:
    """Reads a version's notes, and holds them to all that can be known of them before there are packages.

    Args:
        version: The version.

    Returns:
        The release's title and its text, for use only where no fault was noted.
    """
    name = f"docs/releases/RELEASE_{version}.md"
    known = set(re.findall(rf"^## \[({NUMBER})\] - ", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.MULTILINE))
    if version not in known:
        fault(f"CHANGELOG.md has no section '## [{version}] - <date>'")
    try:
        lines = (ROOT / name).read_text(encoding="utf-8-sig").split("\n")        # (an editor's mark in front is no part of the first line)
    except FileNotFoundError:
        fault(f"{name} is not there: it is the text of the release, and has to be in the commit that is released")
        return "", ""
    except UnicodeDecodeError as error:
        fault(f"{name} is not UTF-8: {error}")
        return "", ""
    head = re.fullmatch(rf"# (HttpAsm {re.escape(version)}(?: - \S.*)?)", lines[0].rstrip())
    if head is None:
        fault(f"{name}:1: is '{lines[0].rstrip()}', and has to name the release: '# HttpAsm {version}' or '# HttpAsm {version} - <title>'")
    text = "\n".join(lines[1:])
    # What stands in a comment is on no page: its lines are judged as empty ones.
    seen = re.sub(r"<!--.*?-->", lambda comment: "\n" * comment[0].count("\n"), text, flags=re.DOTALL)
    if not seen.strip():
        fault(f"{name}: has no text behind its first line")
    for number, line in enumerate(seen.split("\n"), 2):
        for what in versions(line, version, known | {version}):
            fault(f"{name}:{number}: {what}")
    for number, what in shown(seen.split("\n"), 2):
        fault(f"{name}:{number}: {what}")
    return head[1] if head else "", text.strip()


def fits(text: str) -> None:
    """Notes a fault where a text is longer than GitHub takes, which it would say only once the packages are out.

    Args:
        text: The text.
    """
    if len(text) > LONGEST:
        fault(f"the page would have {len(text):,} characters, and GitHub takes {LONGEST:,}")


def packages(folder: Path, version: str) -> list[str]:
    """Reads from the packages themselves which there are, and holds their number to that of the projects that are made into one.

    Args:
        folder: Where they are, their symbols beside them.
        version: The version that each has to have.

    Returns:
        Their ids, in the page's order.
    """
    files, ids = sorted(folder.glob("*.nupkg")), []
    for file in files:
        try:
            with zipfile.ZipFile(file) as archive:
                spec = xml.fromstring(archive.read(next(entry for entry in archive.namelist() if entry.endswith(".nuspec") and "/" not in entry)))
        except (zipfile.BadZipFile, StopIteration, xml.ParseError) as error:
            fault(f"{file.name}: does not read as a package ({type(error).__name__})")
            continue
        ids.append(spec.findtext("{*}metadata/{*}id", "").strip())
        own = spec.findtext("{*}metadata/{*}version", "").strip()
        if own != version:
            fault(f"{file.name}: is {ids[-1]} {own}, and this release is {version}")
    wanted = sum("<IsPackable>true</IsPackable>" in project.read_text(encoding="utf-8") for project in (ROOT / "src").glob("*/*.*proj"))
    if not files or len(files) != wanted or len(set(ids)) != wanted:
        fault(f"{wanted} projects of src/ are made into packages, and {folder} has {len(files)}, of {len(set(ids))} names: {', '.join(sorted(ids)) or 'none'}")
    return sorted(ids, key=lambda one: (ORDER.index(one) if one in ORDER else len(ORDER), one))


def notes(version: str) -> None:
    """Holds a version's notes to what a release's page takes.

    Args:
        version: The version.
    """
    title, text = read(version)
    fits(text)
    if not faults:
        print(f"ok   the notes of '{title}', {len(text):,} characters")


def compose(version: str, folder: Path, page: Path) -> None:
    """Writes the page of a version's release: its title as a heading, its text, and how to install its packages.

    Args:
        version: The version.
        folder: Where its packages are.
        page: The file to write. Where a fault was noted nothing is written.

    Raises:
        OSError: The file could not be written.
    """
    title, text = read(version)
    ids = packages(folder, version)
    # The badge says this version, where nuget.org's own says the newest: the page is this version's for good. (A hyphen is written twice in such an address.)
    badge = f"https://img.shields.io/badge/nuget-v{version.replace('-', '--')}-blue"
    text = "\n".join([
        text, "", "---", "",
        "### Install via NuGet", "",
        "```", *(f"dotnet add package {one} --version {version}" for one in ids), "```", "",
        "| Package | NuGet |", "|---|---|", *(f"| {one} | [![NuGet]({badge})](https://www.nuget.org/packages/{one}/{version}) |" for one in ids), "",
        f"[Every change, one by one]({REPOSITORY}/blob/v{version}/CHANGELOG.md)",
    ])
    fits(text)
    if not faults:
        page.write_text(f"# {title}\n\n{text}\n", encoding="utf-8", newline="\n")
        print(f"ok   the page of '{title}', {len(text):,} characters, with {len(ids)} packages")


def github(method: str, address: str, data: dict | bytes | None = None) -> dict | list:
    """Asks GitHub's REST API.

    Args:
        method: The method.
        address: A whole address, as GitHub's own answers have them, or what stands behind the repository's: "/releases".
        data: What is sent: a dictionary as JSON, a file's octets as they are.

    Returns:
        What it answers; an empty dictionary where that is nothing.

    Raises:
        OSError: It cannot be reached, or it refuses; the text has what it says.
    """
    if address.startswith("/"):
        address = f"{os.environ['GITHUB_API_URL']}/repos/{os.environ['GITHUB_REPOSITORY']}{address}"
    is_file = isinstance(data, bytes)
    request = urllib.request.Request(address, data if is_file or data is None else json.dumps(data).encode(), method=method, headers={
        "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "Authorization": f"Bearer {os.environ['GH_TOKEN']}",
        "Content-Type": "application/octet-stream" if is_file else "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=120) as answer:
            return json.loads(answer.read() or b"{}")
    except urllib.error.HTTPError as error:
        raise OSError(f"GitHub answers {error.code} to {method} {address}: {error.read().decode('utf-8', 'replace')[:500]}") from None


def standing(version: str) -> bool:
    """Whether this run may let anything of a version out: the push of its tag started it, and the tag names the commit still that the run is of.

    GitHub makes a tag that it does not find, on main's head: with a release one that was taken back would return, on another commit than the packages'.

    Args:
        version: The version.

    Returns:
        Whether it may; where not, the reason is noted.

    Raises:
        OSError: GitHub cannot be reached, or has no such tag.
        KeyError: The environment lacks a name that a job has there.
    """
    event, ref = os.environ["GITHUB_EVENT_NAME"], os.environ["GITHUB_REF"]
    if (event, ref) != ("push", f"refs/tags/v{version}"):
        fault(f"{version} goes out by the push of its tag alone, and this run comes from another event or ref: {event}, {ref}")
        return False
    commit = github("GET", f"/commits/{ref}")["sha"]
    if commit != os.environ["GITHUB_SHA"]:
        fault(f"v{version} was moved: it names {commit} now, and this run is of {os.environ['GITHUB_SHA']}")
        return False
    return True


def ready(version: str, folder: Path) -> None:
    """Asks whether the packages of a version may be pushed to nuget.org, which gives nothing back.

    Args:
        version: The version, whose tag has started this run.
        folder: The packages.

    Raises:
        OSError: GitHub or nuget.org cannot be reached, or gives no answer that tells.
        KeyError: The environment lacks a name that a job has there.
    """
    ids = packages(folder, version)
    if not standing(version) or faults:
        return
    for one in ids:
        address = f"{NUGET}/{one.lower()}/{version.lower()}/{one.lower()}.nuspec"
        try:
            with urllib.request.urlopen(address, timeout=60) as answer:
                repository = xml.fromstring(answer.read()).find("{*}metadata/{*}repository")
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise OSError(f"nuget.org answers {error.code} for {address}") from None
            print(f"ok   {one} {version} is new to nuget.org")
            continue
        commit = "a commit that it does not name" if repository is None else repository.get("commit")
        if commit != os.environ["GITHUB_SHA"]:
            fault(f"nuget.org has {one} {version} already, made of {commit}, and keeps it: what is made of {os.environ['GITHUB_SHA']} needs a version of its own")
        else:
            print(f"ok   nuget.org has {one} {version} of this commit already")


def publish(version: str, folder: Path, page: Path) -> None:
    """Makes the GitHub release of a version, or goes on with one that broke off.

    It is made as a draft and shown to the world in one step, once every file is there. To a release that the world sees already only the files that it lacks are added:
    somebody may have edited its text since.

    Args:
        version: The version, whose tag has started this run.
        folder: The files that the release gets.
        page: Its title and its text, from compose.

    Raises:
        OSError: GitHub cannot be reached, or refuses something. What was done until then stays, and another run goes on from there.
        KeyError: The environment lacks a name that a job has there.
    """
    if not standing(version):
        return
    tag = f"v{version}"
    title, _, text = page.read_text(encoding="utf-8").partition("\n")
    said = {"name": title.removeprefix("# "), "body": text.strip(), "prerelease": "-" in version}
    files = {file.name: file.read_bytes() for file in sorted(folder.iterdir())}
    digests = {name: f"sha256:{hashlib.sha256(data).hexdigest()}" for name, data in files.items()}

    # (whoever may write sees the drafts in this list too; one that the world sees goes before them)
    release = min((one for one in github("GET", "/releases?per_page=100") if one["tag_name"] == tag), key=lambda one: one["draft"], default=None)
    assets = {asset["name"]: asset for asset in release["assets"]} if release else {}
    whole = {name for name, asset in assets.items() if asset["state"] == "uploaded"}
    others = [name for name in files if name in whole and assets[name]["digest"] != digests[name]]
    for name in others:
        print(f"     {name}: {assets[name]['digest']} there, {digests[name]} here")
    if others:
        fault(f"{release['html_url']} has other files than this run by the names of {', '.join(others)}. Nothing was changed: what a release has, and nuget.org with it, stays as "
              "the first run made it. (Is it a draft that broke off, and nuget.org has nothing of it, then delete it by hand)")
        return

    if release is None:
        release = github("POST", "/releases", {**said, "tag_name": tag, "draft": True})
    for name, data in files.items():
        if name in whole:
            print(f"ok   {name} is there already, the same")
            continue
        if name in assets:
            github("DELETE", assets[name]["url"])         # (an upload that broke off: a name with nothing under it, and GitHub gives a name once)
        asset = github("POST", f"{release['upload_url'].partition('{')[0]}?name={urllib.parse.quote(name)}", data)
        if asset["name"] != name or asset["digest"] not in (None, digests[name]):
            fault(f"GitHub has not taken {name} as it is, but as {asset['name']}, {asset['digest']}: the release is left as it is now")
            return
        print(f"ok   {name}, {len(data):,} octets, {digests[name]}")
    if release["draft"]:
        release = github("PATCH", release["url"], {**said, "draft": False})
    print(f"ok   {release['html_url']}")


def main() -> int:
    """Does what the call asks for.

    Returns:
        The exit status.
    """
    what, *rest = sys.argv[1:] or [""]
    if (what, len(rest)) not in (("notes", 1), ("compose", 3), ("ready", 2), ("publish", 3)):
        print("\n".join(__doc__.split("\n")[:6]), file=sys.stderr)
        return 2
    try:
        {"notes": notes, "compose": compose, "ready": ready, "publish": publish}[what](rest[0], *map(Path, rest[1:]))
    except OSError as error:
        fault(str(error))
    for text in faults:
        # (GitHub puts such a line on the front of the run's page; a % and the end of a line are signs of its own there)
        print("::error::" + text.replace("%", "%25").replace("\n", "%0A") if os.environ.get("GITHUB_ACTIONS") else f"FAIL {text}", file=sys.stderr)
    return 1 if faults else 0


if __name__ == "__main__":
    sys.exit(main())
