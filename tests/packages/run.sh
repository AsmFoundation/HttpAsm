#!/usr/bin/env bash
# =============================================================================
# run.sh - the NuGet packages as somebody gets them who has nothing of this repository: packed, looked into, and used.
#
# Everything else that tests HttpAsm builds against the source tree. A package that lacks a file, that depends on one nobody publishes, or
# whose library an application cannot find, passes all of it, and nuget.org keeps what was pushed for good. So the CI packs here, uses the
# packages in programs of their own, and keeps the files; a release (.github/workflows/release.yml) pushes those very files and packs nothing.
#
# Usage: tests/packages/run.sh [pack|check|use|all] [FOLDER]
#   pack   the four packages, and the symbols of the three .NET ones, into FOLDER (artifacts/packages by default; the packages in it go)
#   check  what each of them holds and says of itself (check.py), the library beside a Release build's, which the tests ran on; and the page that
#          their release would have at GitHub, out of docs/releases/RELEASE_<version>.md (release.py)
#   use    programs in a folder and with a package cache of their own. HttpAsm's packages come from FOLDER, all others from nuget.org:
#            the examples  every program of docs/examples, in C and in NASM, with the package's headers and library
#            HttpAsm       its README's server in C, and its README's assembly project, which AsmFoundation.Sdk builds
#            the clients   the READMEs' programs of HttpAsm.Net.Http and HttpAsm.Extensions.Http; and Versions.cs, which asks over HTTP/1.1,
#                          HTTP/2 and HTTP/3, as each kind of application that .NET publishes, and for the framework of the newest SDK here
#            the server    the README's application of HttpAsm.AspNetCore.Kestrel, as each of these kinds too
#            Alpine        a client and the server in .NET's own images, on musl
#          "nuget.org" for FOLDER takes the published packages of this version instead: the last look after a release.
#   all    the three in turn, the default
#
# Needs Linux x64, the .NET 10 SDK, git, python3, gcc, nasm (or AsmFoundation.Toolchain's, once a build has fetched it), curl with HTTP/2 and
# openssl; clang and zlib's headers for the application compiled ahead of time; docker for Alpine, which is left out where there is none, unless
# HTTPASM_REQUIRE_DOCKER=1 says that this is a failure (the CI does).
# NUGET_FALLBACK_PACKAGES may name a cache to take other people's packages from.
# Exit status: 0; 1 with a FAIL line for each check that failed; 2 for a wrong call or a missing tool.
# =============================================================================
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
what="${1:-all}"
folder="${2:-$root/artifacts/packages}"
version="$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' "$root/Directory.Build.props")"
commit="$(git -C "$root" rev-parse HEAD)" || exit 2
[ -n "$version" ] || { echo "run.sh: Directory.Build.props has no <Version>" >&2; exit 2; }
export DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1

failures=0
pass() { echo "ok    $*"; }
fail() { echo "FAIL  $*" >&2; failures=$((failures + 1)); }
# expect WHAT GOT WANTED: one check.
expect() { if [ "$2" == "$3" ]; then pass "$1"; else fail "$1: got '$2', wanted '$3'"; fi; }
# quietly LOG COMMAND...: runs it with its output in LOG, and shows the end of that when it failed.
quietly() { local log="$1"; shift; "$@" > "$log" 2>&1 < /dev/null || { tail -n 40 "$log" >&2; return 1; }; }

# --- pack ------------------------------------------------------------------------------------------------------------------------------

pack() {
  local project log
  mkdir -p "$folder" && folder="$(cd "$folder" && pwd)" || exit 2
  rm -f "${folder:?}"/*.nupkg "${folder:?}"/*.snupkg
  log="$(mktemp)"
  for project in HttpAsm/HttpAsm.asmproj HttpAsm.Net.Http/HttpAsm.Net.Http.csproj HttpAsm.Extensions.Http/HttpAsm.Extensions.Http.csproj \
                 HttpAsm.AspNetCore.Kestrel/HttpAsm.AspNetCore.Kestrel.csproj; do
    # ContinuousIntegrationBuild: the sources' names in the assemblies and their symbols are those of the repository, not this machine's folders.
    # It is said here and nowhere else, because with it a test that looks for its files by its own source's path finds none.
    if quietly "$log" dotnet pack "$root/src/$project" -c Release -v q -p:ContinuousIntegrationBuild=true -p:PackageOutputPath="$folder/"; then
      pass "packed ${project%%/*} $version"
    else
      fail "pack ${project%%/*}"
    fi
    grep -E "warning|error" "$log" | sort -u | head -20 >&2       # (none is expected: TreatWarningsAsErrors)
  done
  rm -f "$log"
}

# --- check -----------------------------------------------------------------------------------------------------------------------------

check() {
  local built="$root/src/HttpAsm/bin/Release/libc/linux-x64/libhttpasm.so" log links others
  folder="$(cd "$folder" && pwd)" || exit 2
  # The library with its symbols, as every other test of this commit has it.
  log="$(mktemp)"
  quietly "$log" dotnet build "$root/src/HttpAsm/HttpAsm.asmproj" -c Release -v q || fail "build the library that the packed one is held to"
  rm -f "$log"
  # Source Link writes the sources' addresses at GitHub into the symbols where the clone came from there, and nothing elsewhere.
  case "$(git -C "$root" remote get-url origin 2> /dev/null)" in
    *github.com[:/]AsmFoundation/HttpAsm*) links=linked ;;
    *) links=unlinked; echo "left out: whether the symbols lead to the sources at GitHub (this clone is not from there)" ;;
  esac
  python3 -I "$here/check.py" "$folder" "$version" "$commit" "$links" "$built" || fail "what the packages hold (above)"
  # Composed on every push, though only a release shows it: what is wrong with a version's notes has to be known before the day they are needed.
  python3 -I "$here/release.py" compose "$version" "$folder" /dev/null || fail "the release's page (above)"
  # A page that names a version in a command names this one: <Version> changes with a release, and the pages with it.
  others="$(grep -rnoE '[0-9]+\.[0-9]+\.[0-9]+-(prerelease|preview|alpha|beta|rc)[0-9.]*' "$root/README.md" "$root"/src/*/README.md "$root"/docs/guide "$root"/docs/examples | grep -vF ":$version")"
  if [ -z "$others" ]; then pass "every page that names a version names $version"; else fail "pages that name another version than $version:"$'\n'"$others"; fi
}

# --- use -------------------------------------------------------------------------------------------------------------------------------

# block FILE LANGUAGE N: the Nth code block of that language in a Markdown file.
block() { awk -v language="$2" -v wanted="$3" '
  inside { if ($0 ~ /^```/) exit; print; next }
  $0 == "```" language && ++seen == wanted { inside = 1 }' "$1"; }

# serve LOG COMMAND...: starts a server, waits up to 30 s for the line in which it names its port, and sets server and port.
serve() {
  local log="$1" _; shift
  : > "$log"
  "$@" >> "$log" 2>&1 < /dev/null &
  server=$!
  for _ in $(seq 300); do
    port="$(sed -n -e 's/^listening on port \([0-9]*\).*/\1/p' -e 's#.*Now listening on: http://[^:]*:\([0-9]*\).*#\1#p' "$log" | head -n 1)"
    [ -n "$port" ] && return 0
    kill -0 "$server" 2> /dev/null || break
    sleep 0.1
  done
  tail -n 40 "$log" >&2; kill -KILL "$server" 2> /dev/null; server=
  return 1
}
# finish: ends the server that serve started. (By SIGTERM: a shell that is not interactive has what it starts in the background ignore SIGINT.)
finish() {
  local _
  [ -n "${server:-}" ] || return 0
  kill -TERM "$server" 2> /dev/null
  for _ in $(seq 150); do kill -0 "$server" 2> /dev/null || break; sleep 0.1; done
  kill -KILL "$server" 2> /dev/null && fail "a server went on for 15 s after SIGTERM"
  wait "$server" 2> /dev/null; server=
}

# application NAME TEMPLATE PACKAGE: a new project of .NET's template with the package, added by the command that its README gives. For .NET 10, the first
# that the packages are for: a newer SDK's template takes its own framework by itself.
application() {
  mkdir -p "$work/$1" && cd "$work/$1" || return 1
  quietly "$work/$1.new" dotnet new "$2" -f net10.0 --no-restore || return 1
  if [ "$folder" = nuget.org ] || [ "$(block "$root/src/$3/README.md" sh 1)" = "dotnet add package $3 --prerelease" ]; then :
  else fail "$3's README does not begin with 'dotnet add package $3 --prerelease'"; fi
  quietly "$work/$1.add" dotnet add package "$3" --prerelease || return 1
  grep -q "Include=\"$3\" Version=\"$version\"" "$1.csproj" || { grep PackageReference "$1.csproj" >&2; return 1; }
}
# built NAME: builds that project, a warning being an error: what a package's own build files say to a user would be one.
# (NuGet's audit is off: an advisory about somebody else's package is no fault of these.)
built() { cd "$work/$1" && quietly "$work/$1.build" dotnet build -c Release -v q -warnaserror -p:NuGetAudit=false; }
# publish PROJECT NAME [ARGUMENT...]: a project as one kind of application, which dotnet publish makes with these arguments in a folder of that name. It leaves its
# verdict to ready, for two projects are published side by side.
publish() {
  local project="$1" name="$2"; shift 2
  (cd "$work/$project" && dotnet publish -c Release -v q -p:NuGetAudit=false -o "$work/$name" "$@" > "$work/$name.publish" 2>&1 < /dev/null) && : > "$work/$name.ready"
}
# ready NAME: whether it was made; shows what the publishing warned of, or why it failed.
ready() {
  [ -e "$work/$1.ready" ] || { tail -n 40 "$work/$1.publish" >&2; fail "publish $1"; return 1; }
  grep -E "warning" "$work/$1.publish" | sed "s#$work/##g" | sort -u | head -8
  return 0
}
# kinds PROJECT PREFIX: the project as each kind of application, in the folders PREFIX-portable and so on: those that $every names. The last is for the framework of
# the newest SDK, where that is later than .NET 10: ".NET 10 or later", say the pages, and GitHub's machines have a later one. (It stands in the project
# then, for the restore that publish does by itself hears of no framework beside it.)
kinds() {
  publish "$1" "$2-portable"
  publish "$1" "$2-for-linux-x64" -r linux-x64 --no-self-contained
  publish "$1" "$2-one-file" -r linux-x64 --self-contained -p:PublishSingleFile=true
  publish "$1" "$2-trimmed" -r linux-x64 --self-contained -p:PublishTrimmed=true
  publish "$1" "$2-ahead-of-time" -r linux-x64 -p:PublishAot=true
  [ "$newest" = net10.0 ] || { sed -i "s#>net10\.0<#>$newest<#" "$work/$1/$1.csproj"; publish "$1" "$2-$newest"; }
}

use() {
  local native package address three name newest every kind publishing trusting
  work="$(mktemp -d)"; server=
  trap 'finish; rm -rf "${work:?}"' EXIT
  export NUGET_PACKAGES="$work/nuget"            # (a cache of its own: another build of the same version would be taken in place of these files)
  if [ -n "${NUGET_FALLBACK_PACKAGES:-}" ] && ls "$NUGET_FALLBACK_PACKAGES" | grep -qi '^httpasm'; then
    echo "run.sh: $NUGET_FALLBACK_PACKAGES has HttpAsm's packages of its own, and would be asked first" >&2; exit 2
  fi
  # (AsmFoundation.Sdk looks for its toolchain in the cache itself, never in a fallback)
  [ -z "${NUGET_FALLBACK_PACKAGES:-}" ] || { mkdir -p "$NUGET_PACKAGES" && ln -s "$NUGET_FALLBACK_PACKAGES"/asmfoundation.* "$NUGET_PACKAGES/" 2> /dev/null; }
  if [ "$folder" = nuget.org ]; then
    printf '%s\n' '<configuration><packageSources><clear /><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /></packageSources></configuration>' > "$work/nuget.config"
    curl -sSf -o "$work/httpasm.nupkg" "https://api.nuget.org/v3-flatcontainer/httpasm/$version/httpasm.$version.nupkg" || { echo "run.sh: nuget.org has no HttpAsm $version" >&2; exit 1; }
  else
    folder="$(cd "$folder" && pwd)" || exit 2
    cp "$folder/HttpAsm.$version.nupkg" "$work/httpasm.nupkg" || exit 1
    # Mapped, so that HttpAsm's packages come from the folder alone, whatever nuget.org has of them.
    cat > "$work/nuget.config" <<CONFIG
<configuration>
  <packageSources><clear /><add key="these" value="$folder" /><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /></packageSources>
  <packageSourceMapping>
    <packageSource key="these"><package pattern="HttpAsm" /><package pattern="HttpAsm.*" /></packageSource>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
CONFIG
  fi

  newest="net$(cd "$work" && dotnet --version | cut -d. -f1).0"
  every=(portable for-linux-x64 one-file trimmed ahead-of-time); [ "$newest" = net10.0 ] || every+=("$newest")

  # The server's application is published in the background, beside all that follows, and asked at the end.
  publishing=
  if application web web HttpAsm.AspNetCore.Kestrel && block "$root/src/HttpAsm.AspNetCore.Kestrel/README.md" csharp 1 > Program.cs && built web; then
    kinds web server & publishing=$!
  else
    fail "HttpAsm.AspNetCore.Kestrel's README"
  fi

  # As somebody without .NET takes it: a zip archive.
  package="$work/httpasm"
  python3 -I -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$work/httpasm.nupkg" "$package" || { fail "unpack HttpAsm"; return; }
  native="$package/runtimes/linux-x64/native"

  # The examples, C and NASM, and every piece of C in the guide.
  command -v nasm > /dev/null || PATH="$(dirname "$(find ~/.nuget/packages/asmfoundation.toolchain.linux-x64 -name nasm -type f 2> /dev/null | head -n 1)"):$PATH"
  if HTTPASM_PACKAGE="$package" bash "$root/docs/examples/verify.sh" Release "$work/examples" > "$work/examples.log" 2>&1; then
    pass "the documentation's examples: $(grep -c '^ok' "$work/examples.log") checks"
  else
    grep -v '^ok' "$work/examples.log" >&2; fail "the documentation's examples"
  fi

  # HttpAsm's README: its server in C ...
  block "$root/src/HttpAsm/README.md" c 1 | sed 's/\.port = 8080/.port = 0/' > "$work/hello.c"
  if (cd "$work" && block "$root/src/HttpAsm/README.md" sh 1 | sed -e "s#^httpasm=.*#httpasm='$package'#" -e 's/^cc /cc -Wall -Wextra -Werror /' > hello.sh \
      && quietly hello.log bash -e hello.sh) && serve "$work/hello.out" "$work/hello"; then
    expect "HttpAsm's README, in C: HTTP/1.1" "$(curl -s --http1.1 "http://127.0.0.1:$port/")" "Hello, World!"
    expect "HttpAsm's README, in C: HTTP/2" "$(curl -s --http2-prior-knowledge "http://127.0.0.1:$port/")" "Hello, World!"
    finish
  else
    fail "HttpAsm's README, in C"
  fi
  # ... and its assembly project, with the documentation's program in it.
  mkdir -p "$work/assembly" && cp "$work/examples/hello.asm" "$work/assembly/" && block "$root/src/HttpAsm/README.md" xml 1 > "$work/assembly/assembly.asmproj"
  if (cd "$work/assembly" && quietly "$work/assembly.log" dotnet build -c Release -v q -warnaserror) \
      && serve "$work/assembly.out" "$work/assembly/bin/Release/libc/linux-x64/assembly" 0; then
    expect "HttpAsm's README, in assembly" "$(curl -s --http2-prior-knowledge "http://127.0.0.1:$port/")" "Hello from HttpAsm"
    finish
  else
    fail "HttpAsm's README, in assembly"
  fi

  # The .NET clients, all against one server: the documentation's, which serves the three versions on one port and says which it saw.
  if serve "$work/server.out" "$work/examples/http3" "$work/examples/key.pem" "$work/examples/chain.pem" 0; then
    address="https://localhost:$port/"
    # (for the programs alone: with it in the environment NuGet would trust nobody else's certificate either, nuget.org's least of all)
    trusting=(env "SSL_CERT_FILE=$work/examples/ca.pem")
    three=$'200 1.1 Hello over HTTP version 11\n200 2.0 Hello over HTTP version 20\n200 3.0 Hello over HTTP version 30'

    name="HttpAsm.Net.Http's README"
    if application client console HttpAsm.Net.Http && block "$root/src/HttpAsm.Net.Http/README.md" csharp 1 | sed "s#https://example.com/#$address#" > Program.cs && built client; then
      expect "$name" "$("${trusting[@]}" "$work/client/bin/Release/net10.0/client")" "Hello over HTTP version 11"
      expect "$name: the library is the package's" "$(sha256sum < bin/Release/net10.0/runtimes/linux-x64/native/libhttpasm.so)" "$(sha256sum < "$native/libhttpasm.so")"
    else
      fail "$name"
    fi
    # Its second program is a piece: it makes the handler, and the application uses it.
    { block "$root/src/HttpAsm.Net.Http/README.md" csharp 2; echo "using var client = new HttpClient(handler); Console.WriteLine(await client.GetStringAsync(\"$address\"));"; } > "$work/client/Program.cs"
    if built client; then expect "$name: .NET's names" "$("${trusting[@]}" "$work/client/bin/Release/net10.0/client")" "Hello over HTTP version 11"; else fail "$name: .NET's names"; fi

    name="HttpAsm.Extensions.Http's README"
    if application factory console HttpAsm.Extensions.Http && block "$root/src/HttpAsm.Extensions.Http/README.md" csharp 1 | sed "s#https://example.com/#$address#" > Program.cs && built factory; then
      expect "$name" "$("${trusting[@]}" "$work/factory/bin/Release/net10.0/factory")" "Hello over HTTP version 11"
    else
      fail "$name"
    fi

    # Every version of HTTP, from an application of each kind.
    if application versions console HttpAsm.Net.Http && cp "$here/Versions.cs" Program.cs; then
      kinds versions client
      for kind in "${every[@]}"; do
        ready "client-$kind" || continue
        expect "a client, $kind: HTTP/1.1, HTTP/2, HTTP/3 ($(du -sh "$work/client-$kind" | cut -f1))" "$(cd / && "${trusting[@]}" "$work/client-$kind/versions" "$address" 2>&1)" "$three"
      done
    else
      fail "a client of each kind"
    fi

    alpine "the client" mcr.microsoft.com/dotnet/runtime:10.0-alpine "$work/client-portable" "$three" dotnet /app/versions.dll "$address"
    finish
  else
    fail "the clients: the documentation's HTTP/3 server did not start"
  fi

  # The server.
  [ -n "$publishing" ] || return
  wait "$publishing"
  for kind in "${every[@]}"; do
    ready "server-$kind" || continue
    if serve "$work/server-$kind.out" env ASPNETCORE_URLS=http://127.0.0.1:0 "$work/server-$kind/web"; then
      expect "HttpAsm.AspNetCore.Kestrel's README, $kind: HTTP/1.1, HTTP/2, and who serves ($(du -sh "$work/server-$kind" | cut -f1))" \
        "$(curl -s --http1.1 "http://127.0.0.1:$port/"), $(curl -s --http2-prior-knowledge "http://127.0.0.1:$port/"), $(curl -sI "http://127.0.0.1:$port/" | tr -d '\r' | sed -n 's/^server: //Ip')" \
        "Hello from HttpAsm, Hello from HttpAsm, HttpAsm"
      finish
    else
      fail "HttpAsm.AspNetCore.Kestrel's README, $kind: did not start"
    fi
  done
  if docker_here mcr.microsoft.com/dotnet/aspnet:10.0-alpine; then
    if serve "$work/server-alpine.out" on_alpine mcr.microsoft.com/dotnet/aspnet:10.0-alpine "$work/server-portable" -e ASPNETCORE_URLS=http://127.0.0.1:0 -- dotnet /app/web.dll; then
      expect "on Alpine, the server: HTTP/2" "$(curl -s --http2-prior-knowledge "http://127.0.0.1:$port/")" "Hello from HttpAsm"
      finish
    else
      fail "on Alpine, the server"
    fi
  else
    no_docker "the server"
  fi
}

# docker_here IMAGE: whether containers of the image run here; it is fetched now, so that nothing of the fetching is among what a program says.
# Without docker what needs one is left out, or fails where HTTPASM_REQUIRE_DOCKER=1 says so.
docker_here() { docker info > /dev/null 2>&1 && docker pull -q "$1" > /dev/null; }
# on_alpine IMAGE FOLDER [-e NAME=VALUE]... -- COMMAND...: a command in the image, on the machine's own network, with the folder as /app.
on_alpine() {
  local image="$1" app="$2" more=(); shift 2
  while [ "$1" != -- ]; do more+=("$1"); shift; done; shift
  exec docker run --rm --init --network host -v "$app:/app:ro" -v "$work/examples/ca.pem:/ca.pem:ro" "${more[@]}" "$image" "$@"
}
# alpine WHAT IMAGE FOLDER WANTED COMMAND...: what the command says on Alpine, held to what it has to say.
alpine() {
  local name="$1" image="$2" app="$3" wanted="$4"; shift 4
  if docker_here "$image"; then
    expect "on Alpine, $name" "$(on_alpine "$image" "$app" -e SSL_CERT_FILE=/ca.pem -- "$@" 2>&1)" "$wanted"
  else
    no_docker "$name"
  fi
}
# no_docker WHAT: says that it was left out, or that it had to run.
no_docker() {
  if [ "${HTTPASM_REQUIRE_DOCKER:-}" = 1 ]; then fail "on Alpine, $1: docker or its image is not there, and HTTPASM_REQUIRE_DOCKER=1"
  else echo "left out: on Alpine, $1 (no docker here)"; fi
}

case "$what" in
  pack) pack ;;
  check) check ;;
  use) use ;;
  all) pack; [ "$failures" -eq 0 ] && check; [ "$failures" -eq 0 ] && use ;;
  *) sed -n '2,27p' "$0"; exit 2 ;;
esac
if [ "$failures" -ne 0 ]; then
  echo "run.sh: $failures failed" >&2
  exit 1
fi
echo "run.sh: $what $version: all good"
