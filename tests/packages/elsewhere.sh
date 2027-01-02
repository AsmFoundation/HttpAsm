#!/usr/bin/env bash
# =============================================================================
# elsewhere.sh FOLDER - the packages where the library does not run: on Windows, on macOS, on Linux on ARM, and in a browser.
#
# Many who write an application for a Linux x64 server do it on one of these. So an application with the packages has to build here without a warning, has to be published
# for linux-x64 from here with the package's own library, and, started here, has to say where it runs, by the PlatformNotSupportedException that the pages promise.
# That needs a look on the machine itself. .NET binds some native calls while it compiles the method that makes them, so a check of the platform that stood in
# HttpAsmServer.StartAsync beside such a call came too late: until 2026-12-28 an application on Windows heard of a missing DLL.
#
# A browser application (WebAssembly) is asked here as well, in Node on the runtime that a browser gets, for it can be built and run on each of these machines. What it hears
# has to name what works there, and it does as it is told: until 2027-01-02 it was sent to a handler that throws the same exception in a browser.
#
# Usage: tests/packages/elsewhere.sh FOLDER     (where tests/packages/run.sh pack put them; only the four .nupkg are read)
# Needs the .NET 10 SDK, bash (Git's on Windows; macOS' own, which is 3.2) and Node, without which the browser's part is left out, but never in CI.
# Exit status: 0; 1 with a FAIL line for each check that failed; 2 for a wrong call, or on Linux x64, where tests/packages/run.sh uses them.
# =============================================================================
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
[ $# = 1 ] && [ -d "$1" ] || { sed -n '2,14p' "$0"; exit 2; }
folder="$(cd "$1" && pwd)"
[ "$(uname -s)/$(uname -m)" != Linux/x86_64 ] || { echo "elsewhere.sh: this is Linux x64: use tests/packages/run.sh" >&2; exit 2; }
version="$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' "$root/Directory.Build.props" | tr -d '\r')"
export DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
export NUGET_PACKAGES="$work/nuget"           # (a cache of its own, as in run.sh)
failures=0
pass() { echo "ok    $*"; }
fail() { echo "FAIL  $*" >&2; failures=$((failures + 1)); }
# expect WHAT GOT WANTED: one check.
expect() { if [ "$2" == "$3" ]; then pass "$1"; else fail "$1: got '$2', wanted '$3'"; fi; }
# quietly LOG COMMAND...: runs it with its output in LOG, and shows the end of that when it failed.
quietly() { local log="$1"; shift; "$@" > "$log" 2>&1 < /dev/null || { tail -n 30 "$log" >&2; return 1; }; }
# native PATH: a path as this machine's programs know it. (Git Bash turns arguments and variables round by itself, but not what stands in a file.)
native() { if command -v cygpath > /dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

cat > "$work/nuget.config" <<CONFIG
<configuration>
  <packageSources><clear /><add key="these" value="$(native "$folder")" /><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /></packageSources>
  <packageSourceMapping>
    <packageSource key="these"><package pattern="HttpAsm" /><package pattern="HttpAsm.*" /></packageSource>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
CONFIG

# application NAME TEMPLATE PACKAGE PROGRAM: a project of .NET's template with the package and this program, built with every warning an error.
application() {
  mkdir -p "$work/$1" && cd "$work/$1" || return 1
  quietly "$work/$1.new" dotnet new "$2" -f net10.0 --no-restore && quietly "$work/$1.add" dotnet add package "$3" --prerelease || return 1
  grep -q "Include=\"$3\" Version=\"$version\"" "$1.csproj" || { grep PackageReference "$1.csproj" >&2; return 1; }
  cp "$4" Program.cs && quietly "$work/$1.build" dotnet build -c Release -v q -warnaserror -p:NuGetAudit=false
}
# for_linux NAME: the project published for Linux from here has the package's library beside it: the one that NuGet unpacked into the cache.
for_linux() {
  if quietly "$work/$1.publish" dotnet publish "$work/$1" -c Release -v q -warnaserror -p:NuGetAudit=false -r linux-x64 --no-self-contained -o "$work/$1-linux" \
      && cmp "$NUGET_PACKAGES/httpasm/$version/runtimes/linux-x64/native/libhttpasm.so" "$work/$1-linux/libhttpasm.so"; then
    pass "$1: published for linux-x64, with the package's library"
  else
    fail "$1: publish for linux-x64"
  fi
}

if application client console HttpAsm.Extensions.Http "$here/Elsewhere.cs"; then
  pass "the clients' packages: an application builds without a warning"
  expect "the clients' packages: what it hears here" "$(dotnet run --project "$work/client" -c Release --no-build 2>&1 < /dev/null | tr -d '\r')" "supported: False
a request: PlatformNotSupportedException
a synchronous request: PlatformNotSupportedException
a request over the blocking engine: PlatformNotSupportedException
a cookie: PlatformNotSupportedException
IHttpClientFactory: PlatformNotSupportedException"
  for_linux client
else
  fail "the clients' packages: an application with them does not build here"
fi

# The project is written here, for dotnet new has a template of its kind only with a workload, which the application does not need: nothing native is linked into its runtime.
mkdir -p "$work/browser" && cp "$here/Browser.cs" "$work/browser/Program.cs" && cat > "$work/browser/browser.csproj" <<PROJECT
<Project Sdk="Microsoft.NET.Sdk.WebAssembly">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="HttpAsm.Net.Http" Version="$version" />
  </ItemGroup>
</Project>
PROJECT
if ! command -v node > /dev/null 2>&1; then
  if [ -n "${CI:-}" ]; then fail "a browser application: there is no Node here to run it in"; else echo "left out: a browser application, for want of Node"; fi
elif cd "$work/browser" && quietly "$work/browser.build" dotnet build -c Release -v q -warnaserror -p:NuGetAudit=false; then
  pass "a browser application with the client's package builds without a warning"
  # (Node has warnings of its own, about a package.json somewhere above the folder for one: they are shown where the program did not get to its end.)
  said="$(node "$(native "$here/browser.mjs")" "$(native "$work/browser/bin/Release/net10.0/wwwroot")" 2> "$work/browser.err" < /dev/null | tr -d '\r')"
  case "$said" in *"as advised: "*) ;; *) tail -n 30 "$work/browser.err" >&2 ;; esac
  expect "a browser application: what it hears, and what comes of the advice" "$said" "supported: False
a request: PlatformNotSupportedException, and what works
a cookie: PlatformNotSupportedException, and what works
as advised: hello"
else
  fail "a browser application: one with the client's package does not build here"
fi

tr -d '\r' < "$root/src/HttpAsm.AspNetCore.Kestrel/README.md" | awk '$0 == "```csharp" { on = 1; next } on && /^```/ { exit } on' > "$work/server.cs"
if application server web HttpAsm.AspNetCore.Kestrel "$work/server.cs"; then
  pass "the server's package: its page's application builds without a warning"
  ASPNETCORE_URLS=http://127.0.0.1:0 dotnet run --project "$work/server" -c Release --no-build --no-launch-profile > "$work/server.out" 2>&1 < /dev/null; status=$?
  said="$(tr -d '\r' < "$work/server.out" | sed -n 's/^Unhandled exception\. System\.\(.* runs on Linux x64 only\);.*/\1/p' | head -n 1)"
  [ -n "$said" ] || head -n 12 "$work/server.out" >&2
  expect "the server's package: what it hears here" "$said, and it ends: $([ "$status" -ne 0 ] && echo yes || echo no)" \
    "PlatformNotSupportedException: HttpAsm.AspNetCore.Kestrel runs on Linux x64 only, and it ends: yes"
  for_linux server
else
  fail "the server's package: its page's application does not build here"
fi

if [ "$failures" -ne 0 ]; then
  echo "elsewhere.sh: $failures failed" >&2
  exit 1
fi
echo "elsewhere.sh: $version on $(uname -s) $(uname -m): all good"
