// The ECH interop peer (M2 step 4f5): Go's standard library alone, no other module. The
// toolchain line pins the Go release whose crypto/tls the tests meet (tests/run-linux.sh builds
// with GOTOOLCHAIN=go1.24.4, which any Go 1.21 or later fetches and checks against Go's checksum
// database).
module httpasm/echpeer

go 1.24

toolchain go1.24.4
