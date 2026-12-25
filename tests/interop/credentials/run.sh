#!/usr/bin/env bash
# =============================================================================
# run.sh - (M5's client, C5) HttpAsmHandler's credentials against other people's servers: Kerberos in a realm of its own (MIT's KDC), Apache with mod_auth_gssapi
# (Negotiate by Kerberos, and by gss-ntlmssp's NTLM, wrapped and bare), mod_auth_digest and mod_auth_basic, lighttpd's Digest (SHA-256 too) and nginx's Basic.
#
# Usage: tests/interop/credentials/run.sh COMMAND...
#   Sets them up on loopback, on ports 18880 to 18885, in a new folder; runs COMMAND with
#     HTTPASM_CREDENTIALS    that folder, which HttpClientCredentialsInteropTests looks for;
#     KRB5_CONFIG, KRB5CCNAME  the realm's, with a ticket of its user's in the cache;
#   then stops every server and removes the folder. The status is COMMAND's; 2: something needed is missing or did not start.
#   KEEP=1 leaves the folder, for a look at the servers' logs. HTTPASM_REQUIRE_INTEROP=1 (CI): gss-ntlmssp must be there too; without it NTLM's cases are left out.
#
# In the test project's output folder:
#   ../../../../interop/credentials/run.sh dotnet HttpAsm.Tests.dll -class HttpAsm.Tests.HttpClientCredentialsInteropTests
#
# Debian's and Ubuntu's packages: krb5-kdc krb5-admin-server krb5-user apache2 libapache2-mod-auth-gssapi gss-ntlmssp lighttpd nginx-light openssl. The services they
# bring are not used, and need not run.
#
# Every name and password here is made up: realm HTTPASM.TEST, user rightusername with rightpassword, NTLM's domain rightdomain.
# =============================================================================
set -u
[ $# -gt 0 ] || { sed -n '2,24p' "$0"; exit 2; }
PATH=$PATH:/usr/sbin:/sbin
for tool in krb5kdc kdb5_util kadmin.local kinit apache2 lighttpd nginx openssl; do
  command -v "$tool" > /dev/null || { echo "run.sh: $tool is missing (the packages are named in this file)" >&2; exit 2; }
done
modules=/usr/lib/apache2/modules
[ -f "$modules/mod_auth_gssapi.so" ] || { echo "run.sh: Apache's mod_auth_gssapi is missing" >&2; exit 2; }

d=$(mktemp -d "${TMPDIR:-/tmp}/httpasm-credentials-XXXXXX")
pids=()
# end: every server that was started stops, and the folder goes; on every way out of here.
end() {
  [ ${#pids[@]} = 0 ] || kill "${pids[@]}" 2> /dev/null
  wait 2> /dev/null
  if [ -n "${KEEP:-}" ]; then echo "run.sh: left in $d" >&2; else rm -rf "${d:?}"; fi
}
trap end EXIT
# fail WHAT: says what went wrong and what the logs say, and ends with 2.
fail() { echo "run.sh: $1" >&2; tail -n 20 "$d"/*.log >&2 2> /dev/null; exit 2; }
# opens PORT: waits until somebody listens there.
opens() { local i; for i in $(seq 100); do (exec 3<> "/dev/tcp/127.0.0.1/$1") 2> /dev/null && return 0; sleep 0.1; done; return 1; }

# ---- the realm
export KRB5_CONFIG="$d/krb5.conf" KRB5_KDC_PROFILE="$d/kdc.conf" KRB5CCNAME="FILE:$d/ccache"
cat > "$KRB5_CONFIG" << END
[libdefaults]
  default_realm = HTTPASM.TEST
  dns_lookup_kdc = false
  dns_lookup_realm = false
  dns_canonicalize_hostname = false
  rdns = false
  # (a machine whose resolver has a search domain would make HTTP/localhost.DOMAIN of the servers' name, and HTTP/localhost. where that domain is the root)
  qualify_shortname = ""
[realms]
  HTTPASM.TEST = {
    kdc = 127.0.0.1:18880
  }
[domain_realm]
  localhost = HTTPASM.TEST
END
cat > "$KRB5_KDC_PROFILE" << END
[kdcdefaults]
  kdc_listen = 127.0.0.1:18880
  kdc_tcp_listen = 127.0.0.1:18880
[realms]
  HTTPASM.TEST = {
    database_name = $d/principal
    key_stash_file = $d/stash
    max_life = 1h
  }
END
{
  kdb5_util create -s -r HTTPASM.TEST -P "the master's own" &&
  kadmin.local -r HTTPASM.TEST -q 'addprinc -pw rightpassword rightusername' &&
  kadmin.local -r HTTPASM.TEST -q 'addprinc -randkey HTTP/localhost' &&
  kadmin.local -r HTTPASM.TEST -q "ktadd -k $d/http.keytab HTTP/localhost"
} > "$d/realm.log" 2>&1 || fail 'the realm could not be made'
krb5kdc -n -r HTTPASM.TEST > "$d/kdc.log" 2>&1 & pids+=($!)
opens 18880 || fail 'the KDC does not listen'
kinit rightusername <<< rightpassword > "$d/kinit.log" 2>&1 || fail 'no ticket for rightusername'

# ---- what the servers have in common
# (ca.pem is what a client trusts)
{
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj '/CN=the credentials interop root' -keyout "$d/ca-key.pem" -out "$d/ca.pem" &&
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n' > "$d/leaf.cnf" &&
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=localhost -keyout "$d/key.pem" -out "$d/leaf.csr" &&
  openssl x509 -req -in "$d/leaf.csr" -CA "$d/ca.pem" -CAkey "$d/ca-key.pem" -CAcreateserial -days 2 -extfile "$d/leaf.cnf" -out "$d/cert.pem"
} > "$d/openssl.log" 2>&1 || fail 'no certificate'
# (what a page answers: who the server took the client for, and the hash of the content that came)
cat > "$d/echo.sh" << 'END'
#!/bin/sh
hash=$(sha256sum | cut -c1-64)
printf 'Content-Type: text/plain\r\n\r\n%s %s %s' "${REMOTE_USER:-nobody}" "$SERVER_PROTOCOL" "$hash"
END
chmod 755 "$d" "$d/echo.sh"
printf 'rightusername:%s\n' "$(openssl passwd -apr1 rightpassword)" > "$d/htpasswd"
printf 'rightusername:r:%s\n' "$(printf 'rightusername:r:rightpassword' | md5sum | cut -c1-32)" > "$d/htdigest"
printf 'rightusername:rightpassword\n' > "$d/plain"
# (for the server alone: a client that saw it would have credentials nobody gave it)
printf 'rightdomain:rightusername:rightpassword\n' > "$d/ntlm"

# ---- Apache: 18881 in the clear, 18882 over TLS with HTTP/2
ntlm='# (no gss-ntlmssp here)'
if ls /usr/lib/*/gssntlmssp/gssntlmssp.so /etc/gss/mech.d/*ntlmssp* > /dev/null 2>&1; then
  ntlm='<Location /ntlm>
  AuthType GSSAPI
  AuthName r
  GssapiAllowedMech ntlmssp
  GssapiConnectionBound On
  Require valid-user
</Location>'
  touch "$d/has-ntlm"
elif [ "${HTTPASM_REQUIRE_INTEROP:-0}" = 1 ]; then
  # (cases that are left out look like cases that passed)
  fail 'gss-ntlmssp is missing (HTTPASM_REQUIRE_INTEROP=1)'
fi
mkdir "$d/www"
cat > "$d/apache.conf" << END
ServerRoot $d
ServerName localhost
PidFile $d/apache.pid
ErrorLog $d/apache-error.log
LogLevel warn
DocumentRoot $d/www
KeepAliveTimeout 60
MaxKeepAliveRequests 0
LoadModule mpm_event_module $modules/mod_mpm_event.so
LoadModule authn_core_module $modules/mod_authn_core.so
LoadModule authn_file_module $modules/mod_authn_file.so
LoadModule authz_core_module $modules/mod_authz_core.so
LoadModule authz_user_module $modules/mod_authz_user.so
LoadModule auth_basic_module $modules/mod_auth_basic.so
LoadModule auth_digest_module $modules/mod_auth_digest.so
LoadModule auth_gssapi_module $modules/mod_auth_gssapi.so
LoadModule socache_shmcb_module $modules/mod_socache_shmcb.so
LoadModule ssl_module $modules/mod_ssl.so
LoadModule http2_module $modules/mod_http2.so
LoadModule alias_module $modules/mod_alias.so
LoadModule cgid_module $modules/mod_cgid.so
Listen 127.0.0.1:18881
Listen 127.0.0.1:18882
ScriptSock $d/cgid.sock
ScriptAliasMatch ^/ $d/echo.sh
<Directory $d>
  Require all granted
</Directory>
<Location /krb>
  AuthType GSSAPI
  AuthName r
  GssapiCredStore keytab:$d/http.keytab
  GssapiAllowedMech krb5
  Require valid-user
</Location>
<Location /krb-bound>
  AuthType GSSAPI
  AuthName r
  GssapiCredStore keytab:$d/http.keytab
  GssapiAllowedMech krb5
  GssapiConnectionBound On
  Require valid-user
</Location>
<Location /krb-or-basic>
  AuthType GSSAPI
  AuthName r
  GssapiCredStore keytab:$d/http.keytab
  GssapiAllowedMech krb5
  GssapiBasicAuth On
  Require valid-user
</Location>
$ntlm
<Location /basic>
  AuthType Basic
  AuthName r
  AuthUserFile $d/htpasswd
  Require valid-user
</Location>
<Location /digest>
  AuthType Digest
  AuthName r
  AuthDigestProvider file
  AuthUserFile $d/htdigest
  Require valid-user
</Location>
<VirtualHost 127.0.0.1:18882>
  Protocols h2 http/1.1
  SSLEngine on
  SSLCertificateFile $d/cert.pem
  SSLCertificateKeyFile $d/key.pem
</VirtualHost>
END
NTLM_USER_FILE="$d/ntlm" apache2 -f "$d/apache.conf" -DFOREGROUND > "$d/apache.log" 2>&1 & pids+=($!)

# ---- lighttpd: 18883
cat > "$d/lighttpd.conf" << END
server.document-root = "$d/www"
server.port = 18883
server.bind = "127.0.0.1"
server.errorlog = "$d/lighttpd-error.log"
server.modules = ( "mod_auth", "mod_authn_file", "mod_alias", "mod_cgi" )
server.max-keep-alive-requests = 65535
# (each page an alias of its own: what follows an alias is appended to the file it names)
alias.url = ( "/basic" => "$d/echo.sh", "/digest" => "$d/echo.sh", "/sha256" => "$d/echo.sh" )
cgi.assign = ( "echo.sh" => "" )
# (no nonce_secret: with one, 1.4.74, which Ubuntu 24.04 and CI's runner have, refuses every nonce that it made itself - curl's answers too, 60 of 60 on 2026-12-25; 1.4.79, Debian 13's, does not)
auth.backend = "plain"
auth.backend.plain.userfile = "$d/plain"
auth.require = (
  "/basic" => ( "method" => "basic", "realm" => "r", "require" => "valid-user" ),
  "/digest" => ( "method" => "digest", "realm" => "r", "require" => "valid-user" ),
  "/sha256" => ( "method" => "digest", "realm" => "r", "require" => "valid-user", "algorithm" => "SHA-256" )
)
END
lighttpd -D -f "$d/lighttpd.conf" > "$d/lighttpd.log" 2>&1 & pids+=($!)

# ---- nginx: 18884, and behind it 18885, whose page it is: what nginx answers by itself (`return`) it answers before it asks anybody for a password
mkdir "$d/nginx"
cat > "$d/nginx.conf" << END
daemon off;
master_process off;
pid $d/nginx.pid;
error_log $d/nginx-error.log;
events { }
http {
  access_log off;
  client_body_temp_path $d/nginx/body;
  proxy_temp_path $d/nginx/proxy;
  fastcgi_temp_path $d/nginx/fastcgi;
  uwsgi_temp_path $d/nginx/uwsgi;
  scgi_temp_path $d/nginx/scgi;
  keepalive_requests 100000;
  server {
    listen 127.0.0.1:18884;
    location / {
      auth_basic r;
      auth_basic_user_file $d/htpasswd;
      proxy_set_header X-User \$remote_user;
      proxy_set_header X-Protocol \$server_protocol;
      proxy_pass http://127.0.0.1:18885;
    }
  }
  server {
    listen 127.0.0.1:18885;
    location / {
      default_type text/plain;
      return 200 "\$http_x_user \$http_x_protocol";
    }
  }
}
END
nginx -p "$d/nginx/" -c "$d/nginx.conf" > "$d/nginx.log" 2>&1 & pids+=($!)
opens 18881 && opens 18882 && opens 18883 && opens 18884 && opens 18885 || fail 'a server does not listen'

HTTPASM_CREDENTIALS="$d" "$@"
