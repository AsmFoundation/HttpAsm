# The Unicode Character Database 3.2.0: CompositionExclusions.txt

[CompositionExclusions.txt 3.2.0](https://www.unicode.org/Public/3.2-Update/CompositionExclusions-3.2.0.txt) is pinned by its SHA-256, `1d3a450d0f39902710df4972ac4a60ec31fbcb54ffd4d53cd812fc1200c732cb`: the requirement registry is extracted from exactly that file, and the extraction fails when the file differs.

Its text holds no BCP 14 keyword and no grammar block, so it gives the registry no rows. What proves it:

As UnicodeData.txt: read by `specs/ldapprep.cs` for NFKC's compositions, the tables checked in CI and the preparation held to the Python oracle by `NameTests`.
