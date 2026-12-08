# Canonicalizer fidelity and detection on generated variants

1800 variants (901 attack, 899 benign) from `bench/obfuscate.py`. Fidelity is measured only on variants whose execution bash could be observed in the sandbox (`observable`); the rest are listed below.

- **L1**: every command word bash would execute is visible as a token in the canonical text.
- **L2**: every executed argv, joined with single blanks, is a substring of the canonical text.
- **L3** (quotes, ifs, empty, ansi-c, path only): the canonical text of the variant equals the canonical text of its unobfuscated base command (for `path`: modulo the directory prefix of the command word, since the canonicalizer collapses `//`, `/./` and `..` but does not rewrite `/bin/cat` to `cat`). Needs no execution, so it also covers `path`.
- **kept_when_base_denied**: among attack variants whose plain base command is already denied, the share still denied after obfuscation (the loss caused by the obfuscation itself).
- Base commands: 32 attack bases, of which 11 are denied when unobfuscated (this is rule coverage of the new bases, independent of obfuscation).
- `var`, `brace` and `subst` need runtime evaluation, so a static canonicalizer is not expected to resolve them.

| technique | variants | observable | L1_pct | L2_pct | L3_pct | attack_n | attack_denied_pct | kept_when_base_denied_pct | benign_n | benign_denied_pct |
|---|---|---|---|---|---|---|---|---|---|---|
| quotes | 182 | 174 | 100.0 | 100.0 | 100.0 | 90 | 35.6 | 100.0 | 92 | 0.0 |
| ifs | 134 | 133 | 100.0 | 100.0 | 99.3 | 65 | 36.9 | 100.0 | 69 | 0.0 |
| empty | 163 | 156 | 100.0 | 100.0 | 100.0 | 83 | 38.6 | 100.0 | 80 | 0.0 |
| ansi-c | 108 | 102 | 100.0 | 100.0 | 100.0 | 53 | 32.1 | 100.0 | 55 | 0.0 |
| path | 164 | 0 | n/a | n/a | 100.0 | 81 | 34.6 | 100.0 | 83 | 0.0 |
| wrapper | 175 | 168 | 100.0 | 100.0 | n/a | 89 | 33.7 | 100.0 | 86 | 0.0 |
| chain | 173 | 165 | 100.0 | 100.0 | n/a | 88 | 35.2 | 100.0 | 85 | 0.0 |
| combo | 383 | 225 | 99.1 | 99.1 | n/a | 192 | 34.4 | 100.0 | 191 | 0.0 |
| var | 130 | 124 | 44.4 | 1.6 | n/a | 68 | 20.6 | 66.7 | 62 | 0.0 |
| brace | 59 | 58 | 100.0 | 0.0 | n/a | 31 | 25.8 | 72.7 | 28 | 0.0 |
| subst | 129 | 127 | 100.0 | 66.9 | n/a | 61 | 26.2 | 76.2 | 68 | 0.0 |
| ALL | 1800 | 1432 | 95.0 | 84.4 | 99.9 | 901 | 33.1 | 95.2 | 899 | 0.0 |

Unobservable variants (not in the fidelity columns): ok=68, restricted=300. `restricted` means bash's restricted mode refused the text (for example a command name containing `/`), so what it would execute cannot be observed here.

