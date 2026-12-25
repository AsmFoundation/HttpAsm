# The requirement registry

HttpAsm is built from the official documents, not from other implementations. Every requirement in
them becomes a row of a registry, and a test proves a row by naming it. A gate then holds each
milestone to account: every row of its documents is proven or deferred with a written reason.

## The documents, pinned

`specs/documents.json` lists every document HttpAsm implements, 103 with those of the client, each pinned by the SHA-256 of
the RFC Editor's canonical file:

- the published XML (RFCXML v3) for RFCs from 2019 on, whose paragraphs carry the numbers the
  RFC Editor's HTML uses as anchors;
- the text file for older RFCs;
- ITU-T X.690 as its PDF, whose clauses are transcribed by hand into `specs/x690.tsv` (the PDF may
  not be redistributed, so it is fetched only to check its hash);
- Unicode 3.2's data files, from which RFC 4518's string preparation tables are built.

`dotnet run specs/specs.cs -- fetch` downloads them into `specs/rfc/` and checks each hash. RFCs never
change once published, so a mismatch means a re-rendered file, and a person decides.

## Rows from the text

`dotnet run specs/specs.cs -- extract` reads only files whose hashes match their pins, and writes
`specs/requirements.tsv`:

- **One row per BCP 14 keyword:** each MUST, MUST NOT, SHOULD, SHOULD NOT, MAY and the rest, with the
  sentence that holds it, its section, and who it binds when the sentence says. The keywords'
  definitions (the boilerplate quoting them) are skipped.
- **One row per grammar block,** with the keyword ABNF, so a syntax test can name the rule it proves.
  The collected-ABNF appendices repeat the blocks and are skipped.
- **Ids come from the documents.** `RFC9112-6.3-2.1` is the paragraph the RFC Editor numbers
  `section-6.3-2.1`, and each row links to it. Several keywords in one paragraph get `#1`, `#2` in order.
  A text RFC has no paragraph numbers, so its rows count paragraphs within a section: `RFC7541-5.1-p3`.

CI runs `extract --check` on every push: the committed registry must be exactly what the pinned files
produce, so the rows the tests name can never drift from the documents.

Thirteen documents hold no keyword and no grammar block that the extraction knows: the codecs' formats (RFC
1950, 1951, 1952, 7932, 8878), RFC 8448's example traces, RFC 7905's cipher suites, RFC 9851, RFC 2268, MD5
(RFC 1321), the syntax of URIs (RFC 3986) and the two Unicode data files. They give no rows. Test data proves
them, as NIST's vectors prove the standards NIST publishes; each one's page in [the registry](registry/index.md)
says which.

## Tests that name their rows

A test names the rows it proves:

```csharp
[Fact]
[Requirement("RFC9001-5.2-8")]
public void DerivesTheInitialKeys()
```

- **A name that is not a row fails the suite** (`RegistryTests.EveryNamedRequirementExists`): a typo
  cannot claim a proof of nothing.
- **A row is named only where the test checks what the row requires.** A citation in a comment is not
  a proof. A MAY that HttpAsm chooses not to do is proven by a test of the choice it made instead.

## The gates

Each milestone ends with a gate over its documents (`RegistryTests.AccountsForEveryM1Row`, `M2`, `M3`,
`M4`, `M5`): every row of those documents is proven by a test that names it, or matched by a rule of the
milestone's deferral file (`specs/deferred.tsv`, `deferred-m2.tsv`, `deferred-m3.tsv`, `deferred-m4.tsv`,
`deferred-m5.tsv`).

- **A rule** matches rows by id or glob, and optionally by actor and keyword. It names where the work
  belongs (a later milestone) or the kind of reason (an option HttpAsm does not take, a design choice,
  text addressed to other specifications, an application's concern), and says why.
- **The first rule that matches a row speaks for it,** so a narrow rule placed before a broad one gives
  its rows their own reason.
- **The gate fails on staleness too:** a rule naming the exact id of a row a test now proves, and a rule
  that is the first match of no row at all. The file cannot drift into claiming that done work is
  pending.
- **A milestone's documents are all accounted for:** a row the registry assigns to a milestone whose
  document its gate does not list fails the gate, so a document pinned later cannot slip past it.

The state today, from the gates' own inputs:

| Milestone | Documents | Rows | Proven | Deferred | Open |
|---|---:|---:|---:|---:|---:|
| 1: HTTP/1.1 and HTTP/2 | 5 | 1,003 | 520 | 483 | 0 |
| 2: TLS 1.3 and cryptography | 31 (5 without rows) | 1,289 | 845 | 444 | 0 |
| 3: TLS 1.2 and certificates | 36 (5 without rows) | 1,695 | 834 | 861 | 0 |
| 4: QUIC and HTTP/3 | 20 | 1,414 | 1,002 | 412 | 0 |
| 5: the .NET interfaces | 10 (3 without rows) | 169 | 85 | 84 | 0 |
| Not taken yet (HTTP caching) | 1 | 108 | 0 | 0 | 108 |

Milestone 4's gate passes: its rows were read in four parts, every departure they showed fixed and
tested, and its last open row - RFC 9001 9.5-2, sending free of a side channel on the packet number's
size - decided by measurement (every number in four octets).

## The registry, document by document

[Each document's page](registry/index.md) lists its rows by section: the requirement's sentence, a
link to its paragraph, and its status - the tests that name it, the rule that defers it with the rule's
reason, or open. The pages are written by `dotnet run specs/pages.cs -- write` from the registry, the
tests' names and the deferral files, reading the gates' document lists from the gate itself, so they say
exactly what the gate says; `pages.cs -- check` fails when one is out of date.

## Errata

A document's verified errata are applied where the document is read. RFC 4518's string preparation, for
one, applies erratum 860: its variation selectors are U+FE00 to U+FE0F, not the "FF00-FE0F" the text
prints.
