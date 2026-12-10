# The Unicode Character Database 3.2.0: UnicodeData.txt

[UnicodeData.txt 3.2.0](https://www.unicode.org/Public/3.2-Update/UnicodeData-3.2.0.txt) is pinned by its SHA-256, `5e444028b6e76d96f9dc509609c5e3222bf609056f35e5fcde7e6fb8a58cd446`: the requirement registry is extracted from exactly that file, and the extraction fails when the file differs.

Its text holds no BCP 14 keyword and no grammar block, so it gives the registry no rows. What proves it:

RFC 4518's tables are built from it by `specs/ldapprep.cs`, which CI runs with `--check`: the inputs proven consistent, every code point read back, NFKC held to .NET's on 200,000 strings. `NameTests` holds the library's preparation to an oracle written apart (`tests/oracles/ldapprep.py`) over Python's own Unicode 3.2 data.
