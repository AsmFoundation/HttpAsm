#!/usr/bin/env python3
"""check.py FOLDER VERSION COMMIT linked|unlinked [LIBRARY] - what each NuGet package of a version holds, and nothing it must not (tests/packages/run.sh).

A package that is pushed to nuget.org stays as it is for good, so everything a user or nuget.org reads of one is held to what is
written here: the files, one by one; the dependencies, each on exactly this version; the page, the licences, the commit it came from.
A file more is a fault as a file less: it would be there for good too.

"linked" asks the symbols for their sources' addresses at GitHub, which only a clone from there writes into them: what is pushed has them.

LIBRARY is a Release build's libhttpasm.so, which the tests ran on. The packed one has no symbols, and is otherwise the same: every section
that a process maps has the same octets at the same address, the build id aside, which is computed of the whole file.

Exit status: 0; 1 with a line for each fault; 2 for a wrong call.
"""
import hashlib
import re
import struct
import sys
import xml.etree.ElementTree as xml
import zipfile
from pathlib import Path

# What every package has beside its own: the page nuget.org shows, the icon, the licence, and what NuGet writes itself.
COMMON = {"README.md", "icon.png", "LICENSE", "_rels/.rels", "[Content_Types].xml"}
CORE_PROPERTIES = re.compile(r"package/services/metadata/core-properties/[0-9a-z]+\.psmdcp")

# id -> its own files, its dependencies (all at exactly the version, but those with one of their own), its licence
PACKAGES = {
    "HttpAsm": (
        {"runtimes/linux-x64/native/libhttpasm.so", "include/httpasm.h", "include/httpasm_fields.h", "include/httpasm.inc", "include/httpasm_abi.inc",
         "include/generated/field_ids.inc", "lib/netstandard2.0/_._", "build/netstandard2.0/HttpAsm.props", "build/netstandard2.0/HttpAsm.targets",
         "buildTransitive/netstandard2.0/HttpAsm.props", "buildTransitive/netstandard2.0/HttpAsm.targets", "THIRD-PARTY-NOTICES.txt"},
        {}, "Apache-2.0"),
    "HttpAsm.Net.Http": (
        {"lib/net10.0/HttpAsm.Net.Http.dll", "lib/net10.0/HttpAsm.Net.Http.xml", "THIRD-PARTY-NOTICES.txt"},
        {"HttpAsm": None}, "Apache-2.0 AND MIT"),
    "HttpAsm.Extensions.Http": (
        {"lib/net10.0/HttpAsm.Extensions.Http.dll", "lib/net10.0/HttpAsm.Extensions.Http.xml"},
        {"HttpAsm.Net.Http": None, "Microsoft.Extensions.Http": "10.0.0"}, "Apache-2.0"),
    "HttpAsm.AspNetCore.Kestrel": (
        {"lib/net10.0/HttpAsm.AspNetCore.Kestrel.dll", "lib/net10.0/HttpAsm.AspNetCore.Kestrel.xml"},
        {"HttpAsm": None}, "Apache-2.0"),
}
FRAMEWORK_REFERENCES = {"HttpAsm.AspNetCore.Kestrel": {"Microsoft.AspNetCore.App"}}

# A folder of the machine that built something, on Linux or on Windows. (Long enough that no three octets of code are one: they were, once.)
FOLDER = re.compile(rb"/(?:home|root|Users|mnt|tmp)/[\w.+-]+/[\w.+-]+|[A-Z]:\\[\w .+-]{3,}\\[\w .+-]{3,}")

faults: list[str] = []


def fault(text: str) -> None:
    """Notes one fault; the run goes on, so that one call shows them all.

    Args:
        text: What is wrong, the package first.
    """
    faults.append(text)


def sections(data: bytes) -> dict[str, tuple[int, int, bytes]]:
    """The sections of an ELF64 file.

    Args:
        data: The file.

    Returns:
        From a section's name to its flags, its address and its octets (none for one that only takes room in memory).

    Raises:
        ValueError: It is no ELF64 file.
    """
    if data[:5] != b"\x7fELF\x02":
        raise ValueError("no ELF64 file")
    offset = struct.unpack_from("<Q", data, 0x28)[0]
    size, count, names = struct.unpack_from("<HHH", data, 0x3A)
    rows = [struct.unpack_from("<IIQQQQ", data, offset + i * size) for i in range(count)]
    strings = rows[names][4]
    out = {}
    for name, kind, flags, address, start, length in rows:
        text = data[strings + name:data.index(b"\0", strings + name)].decode()
        out[text] = (flags, address, b"" if kind == 8 else data[start:start + length])
    return out


def needed(parts: dict[str, tuple[int, int, bytes]]) -> list[str]:
    """The libraries a shared library asks the loader for.

    Args:
        parts: Its sections.

    Returns:
        Their names, in its order.
    """
    names = parts[".dynstr"][2]
    table = parts[".dynamic"][2]
    entries = [struct.unpack_from("<QQ", table, i) for i in range(0, len(table), 16)]
    return [names[value:names.index(b"\0", value)].decode() for tag, value in entries if tag == 1]


def exported(parts: dict[str, tuple[int, int, bytes]]) -> set[str]:
    """The names a shared library defines for others.

    Args:
        parts: Its sections.

    Returns:
        The defined dynamic symbols, the version's own node left out.
    """
    names, table = parts[".dynstr"][2], parts[".dynsym"][2]
    out = set()
    for i in range(24, len(table), 24):
        name, _, _, section, _, _ = struct.unpack_from("<IBBHQQ", table, i)
        if section not in (0, 0xFFF1):
            out.add(names[name:names.index(b"\0", name)].decode())
    return out


def library(where: str, data: bytes, built: Path | None) -> None:
    """Holds the packed libhttpasm.so to what a package may carry.

    Args:
        where: The package, for the faults.
        data: The library.
        built: A Release build's, or None to leave the comparison out.
    """
    parts = sections(data)
    left = [name for name in parts if name in (".symtab", ".strtab") or name.startswith(".debug")]
    if left:
        fault(f"{where}: libhttpasm.so has {', '.join(left)}: it was not linked for a package (HttpAsmStrip in src/HttpAsm/HttpAsm.asmproj)")
    if needed(parts) != ["libc.so.6"]:
        fault(f"{where}: libhttpasm.so needs {needed(parts)}, where it may need the C library alone")
    strangers = sorted(name for name in exported(parts) if not name.startswith("httpasm_"))
    if strangers:
        fault(f"{where}: libhttpasm.so exports {strangers[:5]}")
    if FOLDER.search(data):
        fault(f"{where}: libhttpasm.so names a folder of the machine it was built on: {FOLDER.search(data).group()}")
    if built is None:
        return
    other = sections(built.read_bytes())
    mapped = {name for name, (flags, _, _) in list(parts.items()) + list(other.items()) if flags & 2} - {".note.gnu.build-id"}
    for name in sorted(mapped):
        if parts.get(name) != other.get(name):
            fault(f"{where}: libhttpasm.so's {name} is not that of {built}, which the tests ran on")
    if ".symtab" not in other:
        fault(f"{built} has no symbols: it cannot serve as the packed library's, and is no Release build of this tree")


def package(folder: Path, name: str, version: str, commit: str, built: Path | None) -> None:
    """Holds one package to its row of PACKAGES.

    Args:
        folder: Where the packages are.
        name: Its id.
        version: The version it has to have.
        commit: The commit it has to name.
        built: A Release build's libhttpasm.so, or None.
    """
    own, dependencies, licence = PACKAGES[name]
    path = folder / f"{name}.{version}.nupkg"
    if not path.is_file():
        fault(f"{path.name}: is not there")
        return
    with zipfile.ZipFile(path) as archive:
        if archive.testzip() is not None:
            fault(f"{path.name}: a file of it does not read")
            return
        files = {entry for entry in archive.namelist() if not CORE_PROPERTIES.fullmatch(entry)}
        for missing in sorted((own | COMMON | {f"{name}.nuspec"}) - files):
            fault(f"{path.name}: lacks {missing}")
        for more in sorted(files - own - COMMON - {f"{name}.nuspec"}):
            fault(f"{path.name}: holds {more}, which nothing asks for")
        if f"{name}.nuspec" not in files:
            return
        spec = xml.fromstring(archive.read(f"{name}.nuspec"))
        space = {"n": spec.tag[1:].split("}")[0]}

        def said(tag: str) -> str:
            """One element of the package's description of itself.

            Args:
                tag: Its name.

            Returns:
                Its text, or nothing.
            """
            return (spec.findtext(f"n:metadata/n:{tag}", "", space) or "").strip()

        for tag, wanted in {"id": name, "version": version, "license": licence, "readme": "README.md", "icon": "icon.png", "authors": "Eli Belash",
                            "projectUrl": "https://github.com/AsmFoundation/HttpAsm",
                            "releaseNotes": f"https://github.com/AsmFoundation/HttpAsm/blob/v{version}/CHANGELOG.md"}.items():
            if said(tag) != wanted:
                fault(f"{path.name}: its {tag} is '{said(tag)}', not '{wanted}'")
        if len(said("description")) < 80 or not said("tags"):
            fault(f"{path.name}: its description ('{said('description')}') or its tags ('{said('tags')}') say too little")
        repository = spec.find("n:metadata/n:repository", space)
        if repository is None or repository.get("url") != "https://github.com/AsmFoundation/HttpAsm" or repository.get("commit") != commit:
            fault(f"{path.name}: names the commit {None if repository is None else repository.get('commit')}, not {commit}")
        found = {d.get("id"): d.get("version") for d in spec.iterfind("n:metadata/n:dependencies/n:group/n:dependency", space)}
        wanted = {key: own_version or f"[{version}]" for key, own_version in dependencies.items()}
        if found != wanted:
            fault(f"{path.name}: depends on {found}, not on {wanted}")
        frameworks = {f.get("name") for f in spec.iterfind("n:metadata/n:frameworkReferences/n:group/n:frameworkReference", space)}
        if frameworks != FRAMEWORK_REFERENCES.get(name, set()):
            fault(f"{path.name}: refers to the frameworks {frameworks}")
        # The page names a version in its commands: the one it comes with, or somebody copies an older one.
        page = archive.read("README.md").decode("utf-8") if "README.md" in files else ""
        others = {v for v in re.findall(r"\b\d+\.\d+\.\d+-[a-z]+[0-9.]*\b", page)} - {version}
        if others:
            fault(f"{path.name}: its README.md names the version {sorted(others)}")
        if "runtimes/linux-x64/native/libhttpasm.so" in files:
            library(path.name, archive.read("runtimes/linux-x64/native/libhttpasm.so"), built)
        for assembly in (entry for entry in files if entry.endswith(".dll")):
            named = FOLDER.search(archive.read(assembly))
            if named:
                fault(f"{path.name}: {assembly} names a folder of the machine it was built on, {named.group()} (ContinuousIntegrationBuild was not set)")


def symbols(folder: Path, name: str, version: str, commit: str, linked: bool) -> None:
    """Holds a .NET package's symbols to it: one .pdb, whose sources Source Link finds at the commit.

    Args:
        folder: Where the packages are.
        name: The package's id.
        version: Its version.
        commit: The commit.
        linked: Whether they were packed in a clone from GitHub, and so have the sources' addresses.
    """
    path = folder / f"{name}.{version}.snupkg"
    if not path.is_file():
        fault(f"{path.name}: is not there")
        return
    with zipfile.ZipFile(path) as archive:
        pdbs = [entry for entry in archive.namelist() if entry.endswith(".pdb")]
        if pdbs != [f"lib/net10.0/{name}.pdb"]:
            fault(f"{path.name}: holds {pdbs}")
            return
        link = f"https://raw.githubusercontent.com/AsmFoundation/HttpAsm/{commit}/*".encode()
        if linked and link not in archive.read(pdbs[0]):
            fault(f"{path.name}: its sources are not linked to {link.decode()}")


def main() -> int:
    """Checks every package of the version in the folder, and that there is no other file.

    Returns:
        The exit status.
    """
    if len(sys.argv) not in (5, 6) or sys.argv[4] not in ("linked", "unlinked"):
        print(__doc__.split("\n")[0], file=sys.stderr)
        return 2
    folder, version, commit, linked = Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4] == "linked"
    built = Path(sys.argv[5]) if len(sys.argv) == 6 else None
    for name in PACKAGES:
        package(folder, name, version, commit, built)
        if name != "HttpAsm":
            symbols(folder, name, version, commit, linked)
    wanted = {f"{name}.{version}.nupkg" for name in PACKAGES} | {f"{name}.{version}.snupkg" for name in PACKAGES if name != "HttpAsm"}
    for other in sorted({entry.name for entry in folder.iterdir()} - wanted):
        fault(f"{other}: is among the packages, and every file here is pushed")
    for text in faults:
        print("FAIL", text, file=sys.stderr)
    if not faults:
        for path in sorted(folder.iterdir()):
            print("ok  ", path.name, path.stat().st_size, "octets, SHA-256", hashlib.sha256(path.read_bytes()).hexdigest())
    return 1 if faults else 0


if __name__ == "__main__":
    sys.exit(main())
