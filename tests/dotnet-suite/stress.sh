#!/usr/bin/env bash
# =============================================================================
# stress.sh - .NET's own stress program for its HttpClient handler, HttpStress, over HttpAsmHandler or over .NET's: fifteen kinds of request, drawn by lot - contents that come an octet at a time, answers cut off, both sides talking at once, trailers, a 100
# that is waited for - to Kestrel in the same process, many at the same time, each answer looked at, and one request in ten given up at any moment. It meets by chance what no test thought of. So it is for whoever changes the handler, not for every change:
# what it finds becomes a test.
#
# The program is compiled as it is, out of the clone that run.sh makes, but for two lines: its server shows a certificate of a root that the handler is told to trust (HttpAsm has no way to accept any), and its option -connectionLifetime is read as the whole
# number that it is defined as (as they stand, the program ends on it). Shims.cs, Relay.cs and ../grpc-suite/Aliases.cs put HttpAsmHandler in the place of .NET's, as for the tests.
#
# Usage (on Linux, from anywhere): tests/dotnet-suite/stress.sh dotnet|httpasm VERSION MINUTES        VERSION: 1.1, 2.0 or 3.0
# Environment: AT_ONCE (default 32), the requests in flight; CANCEL (default 0.1), the part of them that is given up; KINDS (default: every one), the numbers of the kinds to send, commas between them: the report names them; SIZE (default 20000), the octets of a
#   content at the most; SEED (default 1113); WORKERS (default 1), HttpAsmHandler's; RUNTIME, the clone, and DOTNET, as for run.sh; LD_LIBRARY_PATH with a libmsquic.so.2 for HTTP/3. It needs openssl.
# Output: the program's last report: what became of the requests of each kind, how long they took, and the exceptions that nobody looked at; before it, the processor time of the whole process, the server's part among it.
# Exit status: 0 when no request failed and no exception of the handler's was lost; 1 otherwise; 2 for what kept the program from running. (Kestrel loses exceptions of its own over HTTP/3, with .NET's handler as with this one: they are shown, and change nothing.)
# =============================================================================
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; root="$(cd "$here/../.." && pwd)"
tag=v10.0.16; commit=e90aefe1c96f1632dd6892fb72fc179ef60d64a6      # (as run.sh has them)
runtime="${RUNTIME:-$root/refs/dotnet}"; dotnet="${DOTNET:-dotnet}"
handler="${1:-}"; version="${2:-}"; minutes="${3:-}"
case "$handler" in dotnet|httpasm) ;; *) echo "stress.sh: whose handler? dotnet or httpasm" >&2; exit 2 ;; esac
case "$version" in 1.1|2.0|3.0) ;; *) echo "stress.sh: which version? 1.1, 2.0 or 3.0" >&2; exit 2 ;; esac
[[ "$minutes" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "stress.sh: for how many minutes?" >&2; exit 2; }

stress=src/libraries/System.Net.Http/tests/StressTests/HttpStress
interop=src/libraries/System.Net.Quic/src/System/Net/Quic/Interop
if [ ! -f "$runtime/$stress/Program.cs" ] || [ ! -d "$runtime/$interop" ]; then
  if [ ! -d "$runtime/.git" ]; then
    git clone -q --depth 1 --branch "$tag" --filter=blob:none --sparse https://github.com/dotnet/runtime "$runtime" || exit 2
  fi
  git -C "$runtime" sparse-checkout add "$stress" "$interop" || exit 2
fi
[ "$(git -C "$runtime" rev-parse HEAD 2>/dev/null)" = "$commit" ] || { echo "stress.sh: $runtime is not at $tag, $commit" >&2; exit 2; }

# The project lies outside this repository, whose own settings for every project would be its as well.
work="$(mktemp -d)"; trap 'rm -rf "${work:?}"' EXIT
mkdir "$work/app"; cp "$runtime/$stress"/*.cs "$work/app/"

# replaced FILE TEXT NEW: one passage of the program's put otherwise, which has to be there, once.
replaced() {
  python3 - "$work/app/$1" "$2" "$3" <<'PY' || { echo "stress.sh: $1 is not what it was: $2" >&2; exit 2; }
import sys
path, old, new = sys.argv[1:]
text = open(path, encoding="utf-8-sig", newline="").read()
if text.count(old) != 1:
    sys.exit(1)
open(path, "w", encoding="utf-8", newline="").write(text.replace(old, new))
PY
}
replaced StressServer.cs 'certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddMonths(-1), DateTimeOffset.UtcNow.AddMonths(1))' \
  'X509CertificateLoader.LoadPkcs12FromFile(Environment.GetEnvironmentVariable("STRESS_CERTIFICATE")!, "1111")'
replaced Program.cs 'cmdline.GetValue<double?>("-connectionLifetime")' '((double?)cmdline.GetValue<int?>("-connectionLifetime"))'
ours=
if [ "$handler" = httpasm ]; then
  cp "$here/Shims.cs" "$here/Relay.cs" "$here/../grpc-suite/Aliases.cs" "$work/app/"
  ours="<ProjectReference Include=\"$root/src/HttpAsm.Net.Http/HttpAsm.Net.Http.csproj\" />"
fi
# (the packages, and the feed that has the parser of the command line, are those of the program's own project)
cat > "$work/app/HttpStress.csproj" <<END
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <LangVersion>preview</LangVersion>
    <Nullable>enable</Nullable>
    <ImplicitUsings>disable</ImplicitUsings>
    <AllowUnsafeBlocks>true</AllowUnsafeBlocks>
    <TreatWarningsAsErrors>false</TreatWarningsAsErrors>
    <NoWarn>\$(NoWarn);CS8600;CS8602;CS8603;CS8604;CS8618;CS8625;CS0618;SYSLIB0057;ASPDEPR004;ASPDEPR008</NoWarn>
    <RestoreSources>https://api.nuget.org/v3/index.json;https://pkgs.dev.azure.com/dnceng/public/_packaging/dotnet-libraries/nuget/v3/index.json</RestoreSources>
  </PropertyGroup>
  <ItemGroup>
    <FrameworkReference Include="Microsoft.AspNetCore.App" />
    <PackageReference Include="Serilog.AspNetCore" Version="3.4.0" />
    <PackageReference Include="Serilog.Extensions.Logging.File" Version="2.0.0" />
    <PackageReference Include="Serilog.Sinks.File" Version="4.1.0" />
    <PackageReference Include="System.CommandLine" Version="2.0.0-beta5.25208.1" />
    <PackageReference Include="System.Net.Http.WinHttpHandler" Version="10.0.0" />
    <Compile Include="$runtime/$interop/*.cs" LinkBase="MsQuicInterop" />
    $ours
  </ItemGroup>
</Project>
END
"$dotnet" build "$work/app/HttpStress.csproj" -c Release -v q --nologo -p:NuGetAudit=false -p:RunAnalyzers=false > "$work/build.txt" 2>&1 \
  || { grep -E 'error' "$work/build.txt" | sort -u | head -30; echo "stress.sh: the build failed" >&2; exit 2; }

# A root, and the server's certificate under it.
( cd "$work" && openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=stress root" -keyout root.key -out root.pem -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign &&
  openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout leaf.key -out leaf.csr &&
  printf 'subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n' > leaf.ext &&
  openssl x509 -req -in leaf.csr -CA root.pem -CAkey root.key -CAcreateserial -days 30 -extfile leaf.ext -out leaf.pem &&
  openssl pkcs12 -export -inkey leaf.key -in leaf.pem -certfile root.pem -passout pass:1111 -out server.pfx ) > "$work/openssl.txt" 2>&1 || { tail -5 "$work/openssl.txt"; echo "stress.sh: no certificate" >&2; exit 2; }
export HTTPASM_GRPC_ROOT="$work/root.pem" STRESS_CERTIFICATE="$work/server.pfx" HTTPASM_SUITE_WORKERS="${WORKERS:-1}"

# (its -ops, the kinds to send, does nothing: the parser gives an empty list for the -xops that nobody wrote, and that list goes first. So the others are named, as those to leave out.)
leave=()
if [ -n "${KINDS:-}" ]; then
  for kind in $(seq 0 14); do [[ ",$KINDS," == *",$kind,"* ]] || leave+=(-xops "$kind"); done
fi
echo "$handler over HTTP/$version for $minutes minutes, on $(nproc) processors ($(sed -n 's/^model name[^:]*: //p' /proc/cpuinfo | head -1))"
TIMEFORMAT='%U s of processor in the programs, %S s in the kernel for them, within %R s'
time timeout "$(awk "BEGIN { print int($minutes * 60) + 180 }")" "$dotnet" "$work/app/bin/Release/net10.0/HttpStress.dll" -serverUri https://127.0.0.1:5001 -http "$version" -maxExecutionTime "$minutes" -displayInterval 60 \
  -n "${AT_ONCE:-32}" -cancelRate "${CANCEL:-0.1}" -maxContentLength "${SIZE:-20000}" -seed "${SEED:-1113}" -connectionLifetime 10000 -numParameters 8 "${leave[@]}" < /dev/null > "$work/said.txt" 2>&1
status=$?
sed -i 's/\x1b\[[0-9;]*m//g' "$work/said.txt"
report="$(sed -n '/HttpStress Run Final Report/,$p' "$work/said.txt")"
if [ -z "$report" ] || [ "$status" -gt 1 ]; then
  tail -40 "$work/said.txt"; echo "stress.sh: the program did not come to its report (status $status)" >&2; exit 2
fi
echo "$report"
grep -qE 'TOTAL .*Fail: 0$' <<< "$report" || exit 1
! grep -q '^   at HttpAsm\.' <<< "$report"
