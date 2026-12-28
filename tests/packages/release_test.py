#!/usr/bin/env python3
"""release_test.py - release.py makes the page that it should, refuses each fault that it says it refuses, and goes on with a release that broke off.

Every test has a tree of its own: release.py, a changelog, notes, projects, and packages that have hardly more than a .nuspec in them. All faults of the notes begin
from the same notes, which are accepted, and differ from them in one place; what is refused has to be refused for that place, and in one line. So a check that
is gone, or that finds something else, fails here.

GitHub runs here too: a server that keeps releases as the REST API describes them, gives a name to one asset only, and can break an upload off as the real one does,
leaving an asset "starter" with nothing in it; and beside it what nuget.org says of a package that it has. No test asks the real ones for anything.

Usage: tests/packages/release_test.py [what unittest takes]     (CI runs it in its job "packages"; Windows does as well)
Exit status: 0; 1 with what failed.
"""
import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
import zipfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "release.py"
VERSION, BEFORE = "0.2.0-prerelease2", "0.2.0-prerelease1"
TAG, COMMIT = f"refs/tags/v{VERSION}", "1" * 40
IDS = ["HttpAsm", "HttpAsm.AspNetCore.Kestrel", "HttpAsm.Extensions.Http", "HttpAsm.Net.Http"]
CHANGELOG = f"# Changelog\n\n## [Unreleased]\n\n## [{VERSION}] - 2027-01-05\n\nMore.\n\n## [{BEFORE}] - 2026-12-29\n\nThe first.\n"

# Notes with all that may stand in some: among it what a careless check would take for a fault.
NOTES = f"""# HttpAsm {VERSION} - Two of them, and `a word` of code

Servers now start **1.91x** sooner than in {BEFORE}.
A sentence may have a line to itself: OpenSSL 3.5.9, h2o v2.3.0 and nginx 1.29.3-alpine were beside it. All of this holds until 0.2.0.

### What is new
<!-- For whoever writes the next: the figures are of
docs/benchmarks/, [not of](docs/none.md) HttpAsm.Net.Http --version 0.0.1. -->

- [Getting started](https://asmfoundation.github.io/HttpAsm/guide/getting-started.html), and `list[0](docs/none.md)` is code
- What came before is [there](https://github.com/AsmFoundation/HttpAsm/releases/tag/v{BEFORE}), and [all between](https://github.com/AsmFoundation/HttpAsm/compare/v{BEFORE}...v{VERSION})

> [!NOTE]
> The table is short, and its writer broke this line on purpose:<br>
> here.

| What | How much |
|---|---|
| a request | 107 us |

```sh
dotnet add package HttpAsm.Net.Http --version {VERSION}     # [no link](docs/none.md), and the line
goes on
```
That was all.

<details>
  <summary>More</summary>

[`HttpAsm.{VERSION}.nupkg`](https://www.nuget.org/packages/HttpAsm/{VERSION}) can be taken by itself.

</details>
"""

# What is wrong -> which piece of the notes becomes what, and what has to be said of it. LINE is the number of the line that the piece begins in.
FAULTS = {
    "a first line of another version": (f"# HttpAsm {VERSION} -", f"# HttpAsm {BEFORE} -", r":LINE: is '# HttpAsm 0\.2\.0-prerelease1 - .*has to name the release"),
    "a first line without a title behind its hyphen": (" - Two of them, and `a word` of code", " -", r":LINE: is .*has to name the release"),
    "a first line that is no heading": ("# HttpAsm", "HttpAsm", r":LINE: is .*has to name the release"),
    "a heading of the second rank": ("# HttpAsm", "## HttpAsm", r":LINE: is .*has to name the release"),
    "a command of the last release": (f"--version {VERSION}", f"--version {BEFORE}", rf":LINE: has somebody install {BEFORE}, and this release is {VERSION}"),
    "a package's page of the last release": (f"packages/HttpAsm/{VERSION}", f"packages/HttpAsm/{BEFORE}", rf":LINE: has somebody install {BEFORE}"),
    "a package's file of the last release": (f"HttpAsm.{VERSION}.nupkg", f"HttpAsm.{BEFORE}.nupkg", rf":LINE: has somebody install {BEFORE}"),
    "a project's reference of the last release": ("goes on", f'<PackageReference Include="HttpAsm" Version="{BEFORE}" />', rf":LINE: has somebody install {BEFORE}"),
    "a file-based program's of the last release": ("goes on", f"#:package HttpAsm.Net.Http@{BEFORE}", rf":LINE: has somebody install {BEFORE}"),
    "a version that never was": (f"than in {BEFORE}", "than in 0.3.0-preview1", r":LINE: names 0\.3\.0-preview1, which has no section"),
    "a slip of the pen in a version": (f"than in {BEFORE}", "than in 0.2.0-prelease1", r":LINE: names 0\.2\.0-prelease1, which has no section"),
    "the tag of a version that never was": (f"tag/v{BEFORE}", "tag/v0.1.9", r":LINE: names 0\.1\.9, which has no section"),
    "a paragraph that was wrapped": ("1.91x** sooner", "1.91x**\nsooner", r":LINE: ends in the middle of a sentence"),
    "a list's entry that was wrapped": ("), and `list", "),\n  and `list", r":LINE: ends in the middle of a sentence"),
    "a quotation that was wrapped": ("short, and", "short,\n> and", r":LINE: ends in the middle of a sentence"),
    "a link to a file": ("https://asmfoundation.github.io/HttpAsm/guide/getting-started.html", "docs/guide/getting-started.md", r":LINE: leads to 'docs/guide/getting-started\.md'"),
    "a link to a heading": ("https://asmfoundation.github.io/HttpAsm/guide/getting-started.html", "#what-is-new", r":LINE: leads to '#what-is-new'"),
    "a picture beside the file": ("  <summary>More", '  <summary><img src="speed.png">More', r":LINE: leads to 'speed\.png'"),
    "an address by name that is none": ("### What is new", "[faster]: docs/faster.md", r":LINE: leads to 'docs/faster\.md'"),
    "a block of code that never ends": ("```sh", "````sh", r":LINE: begins a block of code that never ends"),
    "a <details> that never ends": ("<details>", "<details>\n<details>", r":LINE: begins a <details> that never ends"),
    "a comment that never ends": ("That was all.", "<!-- That was all.", r":LINE: begins a <!-- that never ends"),
    "no text": (NOTES.partition("\n")[2], "\n\n<!-- to be written -->\n", r": has no text behind its first line"),
    "more than GitHub takes": ("### What is new", "x" * 125_000, r"the page would have 12\d,\d{3} characters, and GitHub takes 125,000"),
}


def pack(folder: Path, name: str, version: str = VERSION, more: bytes = b"") -> None:
    """Makes a stand-in for a package, its symbols beside it.

    Args:
        folder: Where.
        name: Its id.
        version: Its version.
        more: What else is in it, so that two of them can differ.
    """
    for ending in ("nupkg", "snupkg"):
        with zipfile.ZipFile(folder / f"{name}.{version}.{ending}", "w") as archive:
            archive.writestr("lib/other.nuspec", "no package's own")
            archive.writestr(f"{name}.nuspec", f'\ufeff<?xml version="1.0"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata>'
                                               f"<id>{name}</id><version>{version}</version></metadata></package>")
            archive.writestr("more", more)


class Tree(unittest.TestCase):
    """A repository in a folder of its own, with good notes and good packages, and what release.py says there."""

    def setUp(self) -> None:
        """Makes it."""
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.packages, self.page = self.root / "packages", self.root / "page.md"
        for folder in ("tests/packages", "docs/releases", "packages", *(f"src/{name}" for name in IDS), "src/HttpAsm.Core"):
            (self.root / folder).mkdir(parents=True)
        shutil.copy(SCRIPT, self.root / "tests/packages")
        (self.root / "CHANGELOG.md").write_text(CHANGELOG, encoding="utf-8")
        self.write(NOTES)
        (self.root / "src/HttpAsm.Core/HttpAsm.Core.asmproj").write_text("<Project />")
        for name in IDS:
            (self.root / f"src/{name}/{name}.csproj").write_text("<Project><PropertyGroup><IsPackable>true</IsPackable></PropertyGroup></Project>")
            pack(self.packages, name)

    def write(self, notes: str) -> None:
        """Puts notes in their place.

        Args:
            notes: The file's text, whose line ends stay as they are.
        """
        (self.root / f"docs/releases/RELEASE_{VERSION}.md").write_text(notes, encoding="utf-8", newline="")

    def run_it(self, *arguments: str, **environment: str) -> tuple[int, str]:
        """Runs release.py in the tree, as the workflows do: by itself, with -I, and with nothing of this process's own GitHub in its environment.

        Args:
            arguments: What it is called with.
            environment: What its environment has beside that of this process.

        Returns:
            Its exit status, and what it said.
        """
        own = {name: value for name, value in os.environ.items() if not name.startswith(("GITHUB_", "GH_")) and not name.lower().endswith("_proxy")}
        done = subprocess.run([sys.executable, "-I", str(self.root / "tests/packages/release.py"), *arguments],
                              env=own | environment, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        return done.returncode, done.stdout + done.stderr

    def compose(self) -> tuple[int, str]:
        """Composes the page of the tree's notes and packages.

        Returns:
            The exit status, and what was said.
        """
        return self.run_it("compose", VERSION, str(self.packages), str(self.page))

    def refused(self, wanted: str, *arguments: str) -> None:
        """Asserts that a call is refused with one line, which says what it should, and that no page was written.

        Args:
            wanted: A regular expression for that line.
            arguments: The call; composing the page where there are none.
        """
        status, said = self.run_it(*arguments) if arguments else self.compose()
        self.assertEqual(status, 1, said)
        self.assertRegex(said, rf"\AFAIL [^\n]*{wanted}[^\n]*\n\Z")
        self.assertFalse(self.page.exists())


class Page(Tree):
    """What the page is, and what is refused."""

    def test_the_page(self) -> None:
        """The title, the notes as they are, a line across, and how to install the packages, in the order of who looks for one."""
        self.assertEqual(self.run_it("notes", VERSION)[0], 0)
        status, said = self.compose()
        self.assertEqual(status, 0, said)
        title, _, text = NOTES.partition("\n")
        badge = "[![NuGet](https://img.shields.io/badge/nuget-v0.2.0--prerelease2-blue)]"
        self.assertEqual(self.page.read_text(encoding="utf-8"), f"""{title}

{text.strip()}

---

### Install via NuGet

```
dotnet add package HttpAsm.Net.Http --version 0.2.0-prerelease2
dotnet add package HttpAsm.Extensions.Http --version 0.2.0-prerelease2
dotnet add package HttpAsm.AspNetCore.Kestrel --version 0.2.0-prerelease2
dotnet add package HttpAsm --version 0.2.0-prerelease2
```

| Package | NuGet |
|---|---|
| HttpAsm.Net.Http | {badge}(https://www.nuget.org/packages/HttpAsm.Net.Http/0.2.0-prerelease2) |
| HttpAsm.Extensions.Http | {badge}(https://www.nuget.org/packages/HttpAsm.Extensions.Http/0.2.0-prerelease2) |
| HttpAsm.AspNetCore.Kestrel | {badge}(https://www.nuget.org/packages/HttpAsm.AspNetCore.Kestrel/0.2.0-prerelease2) |
| HttpAsm | {badge}(https://www.nuget.org/packages/HttpAsm/0.2.0-prerelease2) |

[Every change, one by one](https://github.com/AsmFoundation/HttpAsm/blob/v0.2.0-prerelease2/CHANGELOG.md)
""")

    def test_notes_as_windows_writes_them(self) -> None:
        """Another end of the lines, and an editor's mark in front of the first, make the same page."""
        self.compose()
        page = self.page.read_bytes()
        self.write("\ufeff" + NOTES.replace("\n", "\r\n"))
        status, said = self.compose()
        self.assertEqual((status, self.page.read_bytes()), (0, page), said)

    def test_a_version_without_a_title(self) -> None:
        """The first line may have the version alone."""
        self.write(re.sub(r"\A.*", f"# HttpAsm {VERSION}", NOTES))
        self.assertEqual(self.compose()[0], 0)

    def test_a_package_that_nobody_ordered(self) -> None:
        """A new package is on the page without a change of the script, behind the others."""
        (self.root / "src/HttpAsm.Anew").mkdir()
        (self.root / "src/HttpAsm.Anew/HttpAsm.Anew.csproj").write_text("<IsPackable>true</IsPackable>")
        pack(self.packages, "HttpAsm.Anew")
        status, said = self.compose()
        self.assertEqual(status, 0, said)
        self.assertEqual(re.findall(r"^\| (HttpAsm\S*) \|", self.page.read_text(encoding="utf-8"), re.MULTILINE),
                         ["HttpAsm.Net.Http", "HttpAsm.Extensions.Http", "HttpAsm.AspNetCore.Kestrel", "HttpAsm", "HttpAsm.Anew"])

    def test_each_fault_of_the_notes(self) -> None:
        """Each is refused, both before there are packages and with them."""
        for name, (old, new, wanted) in FAULTS.items():
            with self.subTest(name):
                self.assertEqual(NOTES.count(old), 1, "the piece to change is not in the notes once")
                wanted = wanted.replace("LINE", str(NOTES[:NOTES.index(old)].count("\n") + 1))
                self.write(NOTES.replace(old, new))
                self.refused(wanted, "notes", VERSION)
                self.refused(wanted)

    def test_notes_that_are_not_there(self) -> None:
        """The last release's are, as they would be on the day of the next."""
        (self.root / f"docs/releases/RELEASE_{VERSION}.md").rename(self.root / f"docs/releases/RELEASE_{BEFORE}.md")
        self.refused(rf"docs/releases/RELEASE_{VERSION}\.md is not there")
        self.refused(rf"docs/releases/RELEASE_{VERSION}\.md is not there", "notes", VERSION)

    def test_notes_in_another_encoding(self) -> None:
        """What cannot be read is said, not shown."""
        (self.root / f"docs/releases/RELEASE_{VERSION}.md").write_bytes(NOTES.encode() + b"\xe4\n")
        self.refused("is not UTF-8")

    def test_a_version_without_a_section(self) -> None:
        """The page leads to the changelog, which has to have the version."""
        (self.root / "CHANGELOG.md").write_text(CHANGELOG.replace(f"[{VERSION}] - ", f"[{VERSION}]: "), encoding="utf-8")
        self.refused(rf"CHANGELOG\.md has no section '## \[{VERSION}\] - <date>'")

    def test_a_page_that_is_too_long_with_its_end(self) -> None:
        """GitHub counts the end too."""
        self.write(f"# HttpAsm {VERSION}\n\n" + "x" * 124_900)
        self.assertEqual(self.run_it("notes", VERSION)[0], 0)
        self.refused(r"the page would have 12\d,\d{3} characters")

    def test_a_package_that_is_missing(self) -> None:
        """One that was made and did not get here would be missing on the page without a word."""
        (self.packages / f"HttpAsm.Net.Http.{VERSION}.nupkg").unlink()
        self.refused("4 projects of src/ are made into packages, and .* has 3, of 3 names")

    def test_no_packages(self) -> None:
        """An empty folder is no release."""
        shutil.rmtree(self.packages)
        self.refused("has 0, of 0 names: none")

    def test_a_package_too_many(self) -> None:
        """So is one that no project makes."""
        pack(self.packages, "HttpAsm.Stranger")
        self.refused("has 5, of 5 names")

    def test_a_package_of_another_version(self) -> None:
        """Its file's name says nothing: what counts is what it says of itself."""
        with zipfile.ZipFile(self.packages / f"HttpAsm.{VERSION}.nupkg", "w") as archive:
            archive.writestr("HttpAsm.nuspec", f"<package><metadata><id>HttpAsm</id><version>{BEFORE}</version></metadata></package>")
        self.refused(rf"HttpAsm\.{VERSION}\.nupkg: is HttpAsm {BEFORE}, and this release is {VERSION}")

    def test_a_package_that_does_not_read(self) -> None:
        """Each way in which one can fail to: no archive, none that has a description, one that nobody can read."""
        file = self.packages / f"HttpAsm.{VERSION}.nupkg"
        for name, content in {"no archive": None, "no description": ("other", ""), "a broken one": ("HttpAsm.nuspec", "<package>")}.items():
            with self.subTest(name):
                file.write_bytes(b"PK, and nothing more")
                if content:
                    with zipfile.ZipFile(file, "w") as archive:
                        archive.writestr(*content)
                status, said = self.compose()
                self.assertEqual(status, 1, said)
                self.assertRegex(said, rf"FAIL HttpAsm\.{VERSION}\.nupkg: does not read as a package")
                self.assertFalse(self.page.exists())

    def test_a_wrong_call(self) -> None:
        """It says how it is called."""
        for call in ((), ("notes",), ("compose", VERSION), ("make", VERSION)):
            status, said = self.run_it(*call)
            self.assertEqual(status, 2)
            self.assertIn("release.py compose VERSION FOLDER PAGE", said)

    def test_on_githubs_machines(self) -> None:
        """There a fault is a line that GitHub shows on the front of the run's page."""
        self.write(NOTES.replace("### What is new", "[faster]: docs/100%.md"))
        status, said = self.run_it("notes", VERSION, GITHUB_ACTIONS="true")
        self.assertEqual(status, 1)
        self.assertRegex(said, r"\A::error::docs/releases/RELEASE_.*:6: leads to 'docs/100%25\.md'")


class GitHub(http.server.ThreadingHTTPServer):
    """What of GitHub's REST API a release needs, for one repository."""

    def __init__(self) -> None:
        """Starts it, on a port that is free, with the release of the version before."""
        super().__init__(("127.0.0.1", 0), Answers)
        self.commits: dict[str, str] = {TAG: COMMIT}       # what each ref names
        self.releases: list[dict] = [{"tag_name": f"v{BEFORE}", "draft": False, "body": "The first.", "assets": [], "url": "", "html_url": "", "upload_url": ""}]
        self.content: dict[str, bytes] = {}                # an asset's address -> its octets
        self.asked: list[str] = []                         # every request, in its order: "GET releases"
        self.breaks: str | None = None                     # the asset whose next upload breaks off
        self.renames: str | None = None                    # the asset that it takes under another name
        self.refuses: str | None = None                    # the request that is refused
        self.nuget: dict[str, str | None] = {}             # a package that nuget.org has, in small letters -> the commit that it names; None: it is out of order
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def address(self) -> str:
        """Where it listens."""
        return f"http://127.0.0.1:{self.server_address[1]}"

    @property
    def made(self) -> dict:
        """The release of the version that the tests make."""
        return next(release for release in self.releases if release["tag_name"] == f"v{VERSION}")


class Answers(http.server.BaseHTTPRequestHandler):
    """One request to the GitHub above. What it does not know is answered with 501, so that a request nobody thought of fails its test."""

    server: GitHub

    def log_message(self, *_: object) -> None:
        """Says nothing: the tests' own output is enough."""

    def answer(self, status: int, what: object = None, content: bytes = b"") -> None:
        """Answers.

        Args:
            status: The status.
            what: What is sent as JSON.
            content: What is sent as it is, where that is None.
        """
        content = content if what is None else json.dumps(what).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def asset(self, release: dict, name: str, data: bytes) -> None:
        """Takes an upload, or breaks it off.

        Args:
            release: The release that it is for.
            name: The asset's name.
            data: Its octets.
        """
        if any(asset["name"] == name for asset in release["assets"]):
            return self.answer(422, {"message": "Validation Failed", "errors": [{"code": "already_exists"}]})
        broken = self.server.breaks == name
        asset = {"name": name.replace(".", "-") if self.server.renames == name else name,
                 "url": f"{self.server.address}/repos/a/b/releases/assets/{len(self.server.content) + 1}",
                 "state": "starter" if broken else "uploaded", "digest": None if broken else f"sha256:{hashlib.sha256(data).hexdigest()}"}
        self.server.content[asset["url"]] = b"" if broken else data
        release["assets"].append(asset)
        self.server.breaks = None if broken else self.server.breaks
        self.answer(*(502, {"message": "Bad Gateway"}) if broken else (201, asset))

    def do(self) -> None:
        """Does what one request asks."""
        address = urllib.parse.urlsplit(self.path)
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = address.path.removeprefix("/uploads").removeprefix("/repos/a/b/")
        self.server.asked.append(f"{self.command} {re.sub(r'[0-9]+', 'N', path) if path.startswith('releases') else path}")
        if path.startswith("/nuget/"):
            name = path.split("/")[2]
            if path != f"/nuget/{name}/{VERSION}/{name}.nuspec" or self.headers.get("Authorization"):
                return self.answer(400)                    # (another address than nuget.org's; or GitHub's key, which is no business of nuget.org's)
            if name not in self.server.nuget:
                return self.answer(404)
            commit = self.server.nuget[name]
            repository = f'<repository type="git" commit="{commit}" />' if commit else ""
            return self.answer(503) if commit is None else self.answer(200, None, f'<package xmlns="a"><metadata><id>{name}</id>{repository}</metadata></package>'.encode())
        if self.headers.get("Authorization") != "Bearer a-token":
            return self.answer(401, {"message": "Bad credentials"})
        if self.server.refuses == self.server.asked[-1]:
            return self.answer(403, {"message": "Resource not accessible by integration"})
        if self.command == "GET" and path.startswith("commits/"):
            commit = self.server.commits.get(path.removeprefix("commits/"))
            return self.answer(200, {"sha": commit}) if commit else self.answer(422, {"message": "No commit found for SHA"})
        if (self.command, path) == ("GET", "releases"):
            return self.answer(200, self.server.releases)
        if (self.command, path) == ("POST", "releases"):
            number = len(self.server.releases) + 1
            release = json.loads(data) | {"url": f"{self.server.address}/repos/a/b/releases/{number}", "html_url": f"https://github.com/a/b/releases/{number}",
                                          "upload_url": f"{self.server.address}/uploads/repos/a/b/releases/{number}/assets{{?name,label}}", "assets": []}
            self.server.releases.append(release)
            return self.answer(201, release)
        for release in self.server.releases:
            if (self.command, f"{self.server.address}{self.path}") == ("PATCH", release["url"]):
                release.update(json.loads(data))
                return self.answer(200, release)
            if self.command == "POST" and f"{self.server.address}{address.path}" == release["upload_url"].partition("{")[0]:
                return self.asset(release, urllib.parse.parse_qs(address.query)["name"][0], data)
            for asset in release["assets"]:
                if (self.command, f"{self.server.address}{self.path}") == ("DELETE", asset["url"]):
                    release["assets"].remove(asset)
                    return self.answer(204)
        self.answer(501, {"message": f"this GitHub knows no {self.command} {self.path}"})

    do_GET = do_POST = do_PATCH = do_DELETE = do


class Release(Tree):
    """The release at GitHub: made in one go, gone on with, left alone, refused."""

    MADE = [f"GET commits/{TAG}", "GET releases", "POST releases", *["POST releases/N/assets"] * 8, "PATCH releases/N"]

    def setUp(self) -> None:
        """A GitHub that has the last version's release, and a page that is composed."""
        super().setUp()
        self.github = GitHub()
        self.addCleanup(self.github.server_close)
        self.addCleanup(self.github.shutdown)
        self.assertEqual(self.compose()[0], 0)

    def on_the_tag(self, *call: str, **environment: str) -> tuple[int, str, list[str]]:
        """Runs release.py as a job does that a pushed tag has started.

        Args:
            call: What it is called with, the version second.
            environment: What is otherwise in the environment than there.

        Returns:
            The exit status, what was said, and what GitHub and nuget.org were asked.
        """
        self.github.asked.clear()
        status, said = self.run_it(*call, **{
            "GITHUB_EVENT_NAME": "push", "GITHUB_REF": f"refs/tags/v{call[1]}", "GITHUB_SHA": COMMIT, "GITHUB_REPOSITORY": "a/b", "GITHUB_API_URL": self.github.address,
            "GH_TOKEN": "a-token", "HTTPASM_NUGET": f"{self.github.address}/nuget"} | environment)
        return status, said, list(self.github.asked)

    def publish(self, version: str = VERSION, **environment: str) -> tuple[int, str, list[str]]:
        """Publishes.

        Args:
            version: The version.
            environment: As above.

        Returns:
            As above.
        """
        return self.on_the_tag("publish", version, str(self.packages), str(self.page), **environment)

    def ready(self, **environment: str) -> tuple[int, str, list[str]]:
        """Asks whether the packages may be pushed.

        Args:
            environment: As above.

        Returns:
            As above.
        """
        return self.on_the_tag("ready", VERSION, str(self.packages), **environment)

    def assert_whole(self) -> None:
        """Asserts that there is one release more, which the world sees, with the page's title and text and with every file as it is here."""
        self.assertEqual((len(self.github.releases), self.github.releases[0]["body"], self.github.releases[0]["assets"]), (2, "The first.", []))
        release, (title, _, text) = self.github.made, self.page.read_text(encoding="utf-8").partition("\n")
        self.assertEqual((release["tag_name"], release["draft"], release["prerelease"], release["name"], release["body"]),
                         (f"v{VERSION}", False, True, title.removeprefix("# "), text.strip()))
        self.assertEqual({asset["name"]: self.github.content[asset["url"]] for asset in release["assets"]}, {file.name: file.read_bytes() for file in self.packages.iterdir()})

    def test_it_is_made(self) -> None:
        """As a draft, with a file at a time, and shown only then."""
        status, said, asked = self.publish()
        self.assertEqual((status, asked), (0, self.MADE), said)
        self.assert_whole()

    def test_a_run_that_broke_off(self) -> None:
        """What it leaves nobody sees, and the next run goes on with it: what is up stays, what broke off goes up again."""
        self.github.breaks = f"HttpAsm.Extensions.Http.{VERSION}.nupkg"
        status, said, asked = self.publish()
        self.assertEqual((status, asked[-1], len(asked)), (1, "POST releases/N/assets", 8), said)
        self.assertIn("GitHub answers 502", said)
        self.assertTrue(self.github.made["draft"])
        self.github.made["body"] = "What the notes said then."
        status, said, asked = self.publish()
        self.assertEqual((status, asked), (0, [*self.MADE[:2], "DELETE releases/assets/N", *["POST releases/N/assets"] * 4, "PATCH releases/N"]), said)
        self.assert_whole()

    def test_a_run_that_broke_off_before_the_world_saw_it(self) -> None:
        """All files are up, and the last step was refused: only that is done again."""
        self.github.refuses = "PATCH releases/N"
        self.assertEqual(self.publish()[0], 1)
        self.assertTrue(self.github.made["draft"])
        self.github.refuses = None
        status, said, asked = self.publish()
        self.assertEqual((status, asked), (0, [*self.MADE[:2], "PATCH releases/N"]), said)
        self.assert_whole()

    def test_a_release_that_is_whole(self) -> None:
        """Another run changes nothing, and leaves a text that somebody has mended since."""
        self.publish()
        self.github.made["body"] = "Mended by hand."
        status, said, asked = self.publish()
        self.assertEqual((status, asked), (0, self.MADE[:2]), said)
        self.assertEqual(self.github.made["body"], "Mended by hand.")

    def test_a_release_that_lacks_a_file(self) -> None:
        """It gets it, and nothing else of it changes."""
        self.publish()
        self.github.made["assets"].pop(3)
        status, said, asked = self.publish()
        self.assertEqual((status, asked), (0, [*self.MADE[:2], "POST releases/N/assets"]), said)
        self.assert_whole()

    def test_another_file_under_a_name_that_is_there(self) -> None:
        """It is refused before anything is changed, of a release that the world sees and of a draft."""
        self.publish()
        pack(self.packages, "HttpAsm.Net.Http", more=b"another build")
        for draft in (False, True):
            with self.subTest(draft=draft):
                self.github.made["draft"] = draft
                self.github.made["assets"] = [asset for asset in self.github.made["assets"] if not asset["name"].startswith("HttpAsm.0")]
                before = json.dumps(self.github.releases)
                status, said, asked = self.publish()
                self.assertEqual((status, asked), (1, self.MADE[:2]), said)
                names = [rf"HttpAsm\.Net\.Http\.{VERSION}\.{ending}" for ending in ("nupkg", "snupkg")]
                self.assertRegex(said, "".join(rf" +{name}: sha256:[0-9a-f]{{64}} there, sha256:[0-9a-f]{{64}} here\n" for name in names)
                                 + rf"FAIL \S+ has other files than this run by the names of {names[0]}, {names[1]}\. Nothing was changed")
                self.assertEqual(json.dumps(self.github.releases), before)

    def test_a_draft_beside_a_release(self) -> None:
        """The one that the world sees counts, wherever in the list it is."""
        self.publish()
        self.github.releases.insert(0, self.github.made | {"draft": True, "assets": [], "url": f"{self.github.address}/repos/a/b/releases/99"})
        status, said, asked = self.publish()
        self.assertEqual((status, asked), (0, self.MADE[:2]), said)

    def test_a_file_that_github_renames(self) -> None:
        """It does so with names that have signs of a kind that ours lack: the world does not see such a release."""
        self.github.renames = f"HttpAsm.{VERSION}.nupkg"
        status, said, asked = self.publish()
        self.assertEqual((status, asked), (1, self.MADE[:4]), said)
        self.assertRegex(said, rf"has not taken HttpAsm\.{VERSION}\.nupkg as it is")
        self.assertTrue(self.github.made["draft"])

    def test_a_tag_that_was_moved_or_taken_back(self) -> None:
        """Nothing goes out: neither to nuget.org, for good, nor to GitHub, which would make the tag anew on another commit."""
        for name, commit, wanted in (("moved", "2" * 40, "was moved"), ("taken back", "", "GitHub answers 422 .*No commit found")):
            for what in (self.ready, self.publish):
                with self.subTest(name, what=what.__name__):
                    self.github.commits[TAG] = commit
                    status, said, asked = what()
                    self.assertEqual((status, asked), (1, self.MADE[:1]), said)
                    self.assertRegex(said, wanted)

    def test_whatever_is_no_push_of_the_tag(self) -> None:
        """A rehearsal, even one of the tag itself, a push of a branch, and one of another tag ask nobody for anything."""
        for event, ref in (("workflow_dispatch", TAG), ("workflow_dispatch", "refs/heads/main"), ("push", "refs/heads/main"), ("push", "refs/tags/v0.2.0"), ("push", f"refs/heads/v{VERSION}")):
            for what in (self.ready, self.publish):
                with self.subTest(event=event, ref=ref, what=what.__name__):
                    status, said, asked = what(GITHUB_EVENT_NAME=event, GITHUB_REF=ref)
                    self.assertEqual((status, asked), (1, []), said)
                    self.assertIn("goes out by the push of its tag alone", said)

    def test_packages_that_may_be_pushed(self) -> None:
        """Those that nuget.org does not have, and those that an earlier run of this commit has brought."""
        status, said, asked = self.ready()
        self.assertEqual((status, len(asked)), (0, 5), said)
        self.assertEqual(said.count("is new to nuget.org"), 4)
        self.github.nuget = {"httpasm": COMMIT, "httpasm.net.http": COMMIT}
        status, said, asked = self.ready()
        self.assertEqual((status, said.count("is new to nuget.org"), said.count("of this commit already")), (0, 2, 2), said)

    def test_packages_that_may_not_be_pushed(self) -> None:
        """Where nuget.org has the version from another commit, or from nobody knows where, and where it does not say."""
        for name, commit, wanted in (("another commit's", "2" * 40, f"made of {'2' * 40}, and keeps it"), ("nobody's", "", "made of a commit that it does not name"), ("no answer", None, "nuget.org answers 503")):
            with self.subTest(name):
                self.github.nuget = {"httpasm": COMMIT, "httpasm.net.http": commit}
                status, said, _ = self.ready()
                self.assertEqual(status, 1, said)
                self.assertRegex(said, wanted)

    def test_a_package_that_is_missing_before_the_push(self) -> None:
        """The others ask for it, and would be out without it."""
        (self.packages / f"HttpAsm.{VERSION}.nupkg").unlink()
        status, said, asked = self.ready()
        self.assertEqual((status, asked), (1, self.MADE[:1]), said)
        self.assertIn("4 projects of src/ are made into packages", said)

    def test_a_refusal(self) -> None:
        """What GitHub says is said, and a token that may not write makes nothing."""
        self.github.refuses = "POST releases"
        status, said, asked = self.publish()
        self.assertEqual((status, asked, len(self.github.releases)), (1, self.MADE[:3], 1), said)
        self.assertIn("Resource not accessible by integration", said)

    def test_a_version_that_is_no_prerelease(self) -> None:
        """GitHub is told so: its newest release is then this one."""
        self.github.commits["refs/tags/v0.2.0"] = COMMIT
        self.page.write_text("# HttpAsm 0.2.0\n\nDone.\n", encoding="utf-8")
        self.assertEqual(self.publish("0.2.0")[0], 0)
        self.assertEqual([self.github.releases[-1][what] for what in ("tag_name", "prerelease", "name", "body")], ["v0.2.0", False, "HttpAsm 0.2.0", "Done."])


if __name__ == "__main__":
    unittest.main(verbosity=2)
