#!/usr/bin/env bash
# =============================================================================
# run.sh - (M5's client, C5) which roots HttpAsmHandler trusts on a machine as somebody set it up, and .NET's own handler beside it: the system's bundle, a root beside it as a file of
# its own, as a container's mount leaves it, and SSL_CERT_FILE and SSL_CERT_DIR in each of their forms.
#
# Usage: tests/interop/roots/run.sh COMMAND...
#   Makes four roots and a server's certificate under each: "bundled" is added to a copy of the system's bundle, "beside" lies in that copy's folder, "named" is the file that SSL_CERT_FILE
#   names, "own" lies in a folder for SSL_CERT_DIR. The copy is laid over /etc/ssl/certs in a mount namespace that ends with this script: the machine's own folder is never touched, and
#   nobody else sees the other one. In there it runs COMMAND once for each setting of the two variables - each in a process of its own, for .NET's handler reads them once -, with
#     HTTPASM_ROOTS          the folder that holds NAME.pfx for each root, which HttpClientSystemRootsTests looks for (password "roots");
#     HTTPASM_ROOTS_TRUSTED  the names of the roots that a handler is to trust under this setting.
#   The status: 0 when every run ended with 0; 1 when one did not; 2 when something needed is missing.
#   Needed: Debian's or Ubuntu's ca-certificates and openssl, unshare (util-linux), and the right to a mount namespace: root's, sudo's without a password, or a user namespace of one's own.
#
# In the test project's output folder:
#   ../../../../interop/roots/run.sh dotnet HttpAsm.Tests.dll -class HttpAsm.Tests.HttpClientSystemRootsTests
# =============================================================================
set -u
system=/etc/ssl/certs bundle=ca-certificates.crt

# ---- the second half, in the namespace: `run.sh --inside FOLDER USER GROUP PATH HOME DOTNET_ROOT COMMAND...`, as root there; COMMAND runs as USER where that is another one
if [ "${1:-}" = --inside ]; then
  d="$2" user="$3" group="$4" path="$5" home="$6" dotnet="$7"; shift 7
  mount --bind "$d/system" "$system" || { echo "run.sh: $system could not be replaced in a namespace of its own" >&2; exit 2; }
  as=(); [ "$user" = "$(id -u)" ] || as=(setpriv --reuid "$user" --regid "$group" --init-groups)
  status=0
  # setting WHAT TRUSTED [VARIABLE=VALUE]...: one run.
  setting() {
    local what="$1" trusted="$2"; shift 2
    echo "== $what: ${trusted:-no root at all}"
    "${as[@]}" env -u SSL_CERT_FILE -u SSL_CERT_DIR PATH="$path" HOME="$home" ${dotnet:+"DOTNET_ROOT=$dotnet"} HTTPASM_ROOTS="$d" HTTPASM_ROOTS_TRUSTED="$trusted" "$@" "${command[@]}" < /dev/null || status=1
  }
  command=("$@")
  setting 'neither variable is set'                    'bundled beside'
  setting 'SSL_CERT_FILE names a root'                 'bundled beside named'     SSL_CERT_FILE="$d/named.pem"
  setting 'SSL_CERT_FILE names nothing that is there'  'bundled beside'           SSL_CERT_FILE="$d/missing.pem"
  setting 'SSL_CERT_FILE is set to nothing'            'bundled beside'           SSL_CERT_FILE=
  setting 'SSL_CERT_DIR names a folder'                'bundled own'              SSL_CERT_DIR="$d/own"
  setting 'SSL_CERT_DIR names two folders'             'own bundled beside'       SSL_CERT_DIR="$d/own:$system"
  setting 'SSL_CERT_DIR is set to nothing'             'bundled'                  SSL_CERT_DIR=
  setting 'both are set to nothing'                    ''                         SSL_CERT_FILE= SSL_CERT_DIR=
  setting 'both are set'                               'named own'                SSL_CERT_FILE="$d/named.pem" SSL_CERT_DIR="$d/own"
  exit $status
fi

# ---- the first half: what the namespace is to hold
[ $# -gt 0 ] || { sed -n '2,21p' "$0"; exit 2; }
for tool in openssl unshare setpriv; do command -v "$tool" > /dev/null || { echo "run.sh: $tool is missing" >&2; exit 2; }; done
[ -f "$system/$bundle" ] || { echo "run.sh: $system/$bundle is missing (Debian's and Ubuntu's package ca-certificates)" >&2; exit 2; }
d=$(mktemp -d "${TMPDIR:-/tmp}/httpasm-roots-XXXXXX")
trap 'rm -rf "${d:?}"' EXIT
chmod 755 "$d"
mkdir "$d/own"
# (the links that lead out of the folder go on leading there, and those inside it to the copy's own files)
cp -a "$system" "$d/system" || exit 2
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n' > "$d/leaf.cnf"
for name in bundled beside named own; do
  {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=roots interop: $name" -addext keyUsage=critical,keyCertSign -keyout "$d/$name-key.pem" -out "$d/$name.pem" &&
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=localhost -keyout "$d/leaf-key.pem" -out "$d/leaf.csr" &&
    openssl x509 -req -in "$d/leaf.csr" -CA "$d/$name.pem" -CAkey "$d/$name-key.pem" -CAcreateserial -days 2 -extfile "$d/leaf.cnf" -out "$d/leaf.pem" &&
    openssl pkcs12 -export -inkey "$d/leaf-key.pem" -in "$d/leaf.pem" -passout pass:roots -out "$d/$name.pfx"
  } > "$d/openssl.log" 2>&1 || { echo 'run.sh: no certificates:' >&2; cat "$d/openssl.log" >&2; exit 2; }
done
chmod 644 "$d"/*.pfx
# (the bundle is a file of its own in the copy, whatever it was)
cat "$system/$bundle" "$d/bundled.pem" > "$d/bundle" && rm -f "$d/system/$bundle" && mv "$d/bundle" "$d/system/$bundle" && chmod 644 "$d/system/$bundle" || exit 2
cp "$d/beside.pem" "$d/system/internal-root.pem"
cp "$d/own.pem" "$d/own/root.crt"

inside=(bash "$0" --inside "$d")
rest=("$PATH" "$HOME" "${DOTNET_ROOT:-}" "$@")
if [ "$(id -u)" = 0 ]; then unshare --mount "${inside[@]}" 0 0 "${rest[@]}"
elif sudo -n true 2> /dev/null; then sudo -n unshare --mount "${inside[@]}" "$(id -u)" "$(id -g)" "${rest[@]}"
else unshare --user --map-root-user --mount "${inside[@]}" 0 0 "${rest[@]}"; fi
