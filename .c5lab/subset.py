#!/usr/bin/env python3
"""The files of tests/HttpAsm.Tests that some test classes need: their own and, over and over, those that declare what these name. The whole project is 245,000 lines, and compiling all of it for
one class is most of what the lab does.

Usage: subset.py TREE OUTPUT CLASS...     writes OUTPUT, a file for MSBuild's property CustomAfterMicrosoftCommonTargets that has the test project - and no other of the build - compile these files in place of
all of its own; says how many of how many. Status 3 when a class is in no file.

What it takes for a use is any word of a file's code that some other file declares as a type at its top (a nested one is named with its outer type) or as an extension method: too many files at worst, too few
only where C# finds a name no word shows - the build then fails, and vm.sh builds the whole project instead. Comments do not count: the project makes no documentation file, so a cref is never looked up.
"""
import glob
import os
import re
import sys

tree, output, classes = sys.argv[1], sys.argv[2], sys.argv[3:]
folder = os.path.join(tree, "tests", "HttpAsm.Tests")
paths = sorted(p for p in glob.glob(os.path.join(folder, "**", "*.cs"), recursive=True) if not re.search(r"[/\\](obj|bin)[/\\]", p))

DECLARED = re.compile(r"^(?:(?:public|internal|private|protected|file|static|sealed|abstract|partial|readonly|unsafe|ref|new)\s+)*"
                      r"(?:class|struct|interface|enum|record\s+struct|record\s+class|record|delegate\s+[\w<>\[\]?,.*\s]+?)\s+([A-Za-z_]\w*)", re.M)
EXTENSION = re.compile(r"\bstatic\s+[\w<>\[\]?,.*\s]+?\s([A-Za-z_]\w*)\s*(?:<[^>()]*>)?\s*\(\s*this\s")
WORD = re.compile(r"[A-Za-z_]\w*")
# a string first, so that the "//" of a URL in one begins no comment
STRING_OR_COMMENT = re.compile(r'"""[\s\S]*?"""|@"(?:[^"]|"")*"|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])+\'|//[^\n]*|/\*[\s\S]*?\*/')
ALWAYS = re.compile(r"^\s*(?:global using|\[assembly:)|\[ModuleInitializer\]", re.M)

declares, words, always = {}, {}, set()
for path in paths:
    with open(path, encoding="utf-8-sig") as f:
        text = STRING_OR_COMMENT.sub(lambda m: " " if m.group().startswith(("//", "/*")) else m.group(), f.read())
    names = set(DECLARED.findall(text)) | set(EXTENSION.findall(text))
    names |= {name[:-9] for name in names if name.endswith("Attribute")}
    for name in names:
        declares.setdefault(name, set()).add(path)
    words[path] = set(WORD.findall(text))
    if ALWAYS.search(text):
        always.add(path)

wanted = set(always)
for name in classes:
    if name not in declares:
        print(f"subset.py: no file declares {name}", file=sys.stderr)
        sys.exit(3)
    wanted |= declares[name]

todo = list(wanted)
while todo:
    path = todo.pop()
    for word in words[path] & declares.keys():
        for other in declares[word] - wanted:
            wanted.add(other)
            todo.append(other)

with open(output, "w", encoding="utf-8", newline="\n") as f:
    f.write("<Project>\n  <ItemGroup Condition=\"'$(MSBuildProjectName)' == 'HttpAsm.Tests'\">\n    <Compile Remove=\"@(Compile)\" />\n")
    f.write("".join(f'    <Compile Include="{os.path.abspath(p)}" />\n' for p in sorted(wanted)))
    f.write("  </ItemGroup>\n")
    # (in a part of the project a warning is no error: a field that only the files left out use looks unused. The library under it is held to CI's rule.)
    f.write("  <PropertyGroup Condition=\"'$(MSBuildProjectName)' == 'HttpAsm.Tests'\">\n    <TreatWarningsAsErrors>false</TreatWarningsAsErrors>\n  </PropertyGroup>\n</Project>\n")
size = sum(os.path.getsize(p) for p in wanted)
print(f"{len(wanted)} of {len(paths)} files, {size / 1e6:.1f} of {sum(os.path.getsize(p) for p in paths) / 1e6:.1f} MB")
