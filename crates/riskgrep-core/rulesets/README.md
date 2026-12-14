# Rulesets

Each subdirectory with a `ruleset.toml` is a ruleset, embedded into the binary at build time. A ruleset holds `*.yar` YARA-X sources and optional `stopwords/<list>.txt` files (one word per line).

## Manifest (`ruleset.toml`)

`id` (a YARA identifier; it becomes the namespace, so rules are keyed `<id>:<rule>`), `version`, `licence`, `description`, `categories`, and optionally `enabled_by_default` (default `true`).

A ruleset with `enabled_by_default = false` runs only when the configuration names it: its id in `rulesets` (or `--ruleset`), or one of its categories in `categories` (or `--category`). With neither set, only the rulesets enabled by default run. A new category ships this way, with its own default thresholds in the configuration, so enabling it is the user's choice (`financial-core` is the first; `cargo test -p riskgrep-core --test config a_ruleset_off_by_default_runs_only_when_named` and `an_extra_ruleset_may_be_off_by_default`). `riskgrep scan --category` and `--fail-at` accept the categories of every ruleset available, enabled or not (`cargo test -p riskgrep --test financial`).

The compiled-rules cache and the evidence cache are keyed by each enabled ruleset's id and its `ruleset.toml`, `*.yar`, and `stopwords/*.txt` files (with the YARA-X and riskgrep versions and the platform); other files in a ruleset directory do not invalidate them.

Stopword lists are merged by name across the selected rulesets. Two rulesets that ship a list with the same name and different words fail the bundle compile (`stopword list ... differs between rulesets`), so give lists a ruleset-specific name (`secrets_core_*` in `secrets-core`).

## Rule metadata

Every rule needs these `meta:` keys:

| Key | Meaning |
|---|---|
| `category` | Score category the rule contributes to |
| `weight` | -100..=100; positive weights combine by noisy-or, negative weights dampen |
| `tiers` | Optional `"count:weight,..."` (ascending counts); replaces `weight` by match count, so a `weight_overrides` entry for a tiered rule has no effect |
| `family` | Optional group name; weights in a family combine first |
| `family_cap` | Optional 0..=100 ceiling for the family's combined weight. Give every rule of a family the same cap: when the rules that fired carry different caps, the cap of the last of them in evidence order applies (a rule without a cap leaves the family's cap unchanged) |
| `post` | Optional comma-separated post-processors, applied in order |
| `low_entropy` | Optional `true`: a match can take few enough values (a card, IBAN, routing, or account number) that its baseline fingerprint, a keyed hash whose key is stored in the baseline file, could be reversed by trying every value. Such evidence is never written to a baseline (`riskgrep baseline`), so it is reported on every scan until a fingerprint scheme for such values is chosen (#38; `cargo test -p riskgrep-core --test ruleset_financial low_entropy_findings_are_never_written_to_a_baseline`). Its matches carry no digest in the cache, and content that is almost all its matches (at most 64 bytes besides them, not counting whitespace) is not cached at all, nor is an archive with such a member (`cargo test -p riskgrep-core --test ruleset_financial not_cached`). A custom rule that matches values like these (PINs, short account or member numbers, or dates of birth) should set it |
| `unmaskable` | Optional `true`: the rule's locations do not cover the secrets it stands for (a header row, a layout, or one of several values), so `riskgrep show` refuses a text file the rule matches, and the Claude Code hook does not offer the masked view (`cargo test -p riskgrep-core --test show_unmaskable`). Set it on a custom rule that matches an export by its structure. A file read by structure, such as a key store, is summarised whether or not it is set |
| `show_group` | Optional `"yaml_mapping"`, `"json_object"`, or `"kubernetes_secret"`: the rule reads a group of values through a bounded window. After masking, `riskgrep show` finds each group of that layout under a credential name (or each `Secret` manifest) whole, and refuses the file if the rule's value post-processors would keep anything left in one. The group names are the built-in ones, so the key suits the built-in rules and copies of them |
| `path_allowlist` | Optional `true`: the rule is a path allowlist that other rules exclude with `not <rule>`, usually a `private` rule, conditioned on `path_allowlist_enabled` (below). It yields no evidence; when it matches, the target (or container member) reports `path_allowlisted`, so a consumer can tell that the rules excluding it did not run there. gitleaks' global path allowlist, `gitleaks_global_path_allowlist` in `secrets-core/gitleaks.yar`, is one |

Keys not listed here and in the post-processor table below are ignored without a warning, so a misspelt optional key (`min_entorpy`) silently leaves the default in place; a misspelt required key fails the load.

Post-processors and their arguments:

| `post` | Arguments |
|---|---|
| `span` | `span_regex` (required), `secret_group` (a capture group index, default 0 for the whole match, or `"first_nonempty"`: the first group that took part in the match and is non-empty, else the whole match, as gitleaks does without `secretGroup`): narrows the match to that part |
| `entropy` | `min_entropy` (required): drops matches below the Shannon entropy |
| `stopwords` | `stopwords` (required): list name; drops matches containing a listed word (anywhere inside, ASCII case-insensitive). `stopwords_hex_min_len` (optional uint, needs `stopwords`): for a match made only of hex digits, only listed words of at least that many characters count |
| `allow_regex` | `allow_regex` (required): drops matches the regex accepts |
| `checksum` | `checksum` (required): `card`, `iban`, or `aba`; `checksum_allow` (optional): a stopword list name; `checksum_find` (optional `true`, `card` and `iban`): find candidates in one pass over the content instead of using the rule's matches, like `float_run`, so the rule's condition is only a trigger; `checksum_expiry` (optional `true`, `card`): keep only numbers followed on their line, after 1 to 12 bytes that are not digits, by an expiry date `MM/YY` or `MM/YYYY`. Keeps a match that is a valid identifier: `card`, 14 to 19 digits (separated by one kind of separator, space or `-`) in a card network's issuer range and length (Visa 16 or 19, Mastercard, American Express, Discover, Diners Club, JCB, UnionPay, Mir) with a valid Luhn check digit; `iban`, a registered country code, that country's IBAN length, its account part's character classes for the countries whose registry structure is digits only or a four-letter bank code and digits, and the mod 97 check (separators: single spaces between groups of four); `aba`, nine digits with a Federal Reserve routing symbol and the 3-7-1 weighted check. A match that continues a number or word (a digit, letter, or `_` beside it, or a decimal point between it and a digit) is dropped, and for `card` also one that continues a grouped number (`1234 ` before it) or lies inside a valid IBAN. Listed values (compared with separators removed) are dropped |
| `float_run` | `min_floats` (required): finds maximal runs of at least that many printed floats (separators: commas, whitespace, brackets) in one linear pass. It supplies the evidence ranges itself, so the rule's patterns (any name) are only a cheap trigger |
| `code_lines` | `min_codes` (required): finds lines shaped like two-factor recovery codes (two groups of five lowercase hex characters joined by `-`, two groups of four digits joined by a space, or ten letters and digits with at least one digit; each after optional indentation and a list number or bullet) and keeps the lines of the most common shape when at least `min_codes` have it. It supplies its own evidence ranges, like `float_run` |
| `float_array` | `embedding_dims` (required): finds single bracketed arrays (`[...]`, also inside `array([...])` and JSON) holding only floats separated by commas or whitespace, whose element count is in `embedding_dims`; each innermost row of a nested array is judged on its own. Supplies its own evidence ranges, like `float_run` |
| `npy_header` | `min_dim` (required), `embedding_dims` (optional): `.npy` float array with a dimension >= `min_dim`; with `embedding_dims`, also embedding-shaped (below) |
| `npz_members` | `min_dim` (required), `embedding_dims`, `exclude_name_regex`, `min_bank`, `min_bank_share` (optional): `.npz` with such a float member and, if given, an embedding shape and a member name (without `.npy`) not matching `exclude_name_regex`; with `min_bank`, at least that many qualifying members of one identical shape (an embedding bank) |
| `safetensors_header` | `min_dim` (required), `name_regex`, `embedding_dims`, `exclude_name_regex`, `min_bank`, `min_bank_share` (optional): float tensor with such a dimension and, if given, a name matching `name_regex`, an embedding shape, and a name not matching `exclude_name_regex`; with `min_bank`, at least that many such tensors of one identical shape |

`min_bank` is at least 2. `min_bank_share` (a percentage, 1 to 99, only with `min_bank`) also requires the bank to make up more than that share of the file's float tensors (`.npz`: float members), counting excluded and differently shaped ones.

`embedding_dims` is a comma-separated list of widths, e.g. `"128,192,256,512"`. A tensor is embedding-shaped when its last dimension is in the list and at most two dimensions precede it (`[d]`, `[n, d]`, `[a, b, d]`).

## Anchors

Pattern identifiers starting with `$re`, `$hdr`, or `$hit` are evidence anchors: their matches become evidence locations and are refined by the post-processors. Other identifiers are helpers and produce no locations. A rule with no anchor (condition only, for example on the `path` external) yields one evidence item with count 1. Header rules anchor with `$hdr at 0` (or at the fixed header offset).

## Externals

`path` holds the path being scanned, for path heuristics (`path matches /.../i`). For a file inside a git repository it is the path from the repository's root (`config/app.ini`), whatever the working directory; for a file outside any repository it is the absolute path (`/srv/app/config/app.ini`). So the same file gives the same result from any working directory, and a rule that matches a parent directory's name (`(?:^|/)node_modules/`) sees the directories above the file only up to the repository root. The repository is the nearest ancestor of the file's directory (symbolic links resolved) holding a `.git` directory or file, found with the checks that decide which repository's configuration is read: the walk stops at a `GIT_CEILING_DIRECTORIES` entry, at the parent of `$HOME`, and at a filesystem boundary unless `GIT_DISCOVERY_ACROSS_FILESYSTEM` is set, a file inside a `.git` directory has no repository, and a repository whose root or `.git` entry another user owns does not count, so its files are seen by their absolute path. A git blob checked by `riskgrep git pre-commit` is seen by its path in the index, which is the same form. A container member is the container's path, `!/`, and the member's path inside it (`backup.zip!/config/app.ini`, nested `backup.zip!/inner.tar!/x`; a SQLite column `app.db!/table/column`). Standard input is `<stdin>`. Suppressions (`[ignore]`, baselines) use their own form: relative to the root of the repository the scan was started in, else to the working directory. Checked by `cargo test -p riskgrep-core --test path_allowlist` and `cargo test -p riskgrep --test cli the_working_directory_does_not_change_a_files_result`; the search's own checks are tested in `crates/riskgrep-core/src/repo.rs`.

`path_allowlist_enabled` is `true` unless the `path_allowlist` setting is off for the integration (`path_allowlist = false` at the top level of a configuration file, overridden by `path_allowlist` under `[claude_code]` or `[git]`, or `riskgrep scan --path-allowlist off`). A path allowlist rule (meta `path_allowlist`, above) puts it first in its condition, so turning the setting off makes every rule that excludes the allowlist apply on those paths.

Header conditions that read integers (`uint32(0)`, `uint32(4)`) must guard against short files and unrelated data themselves: the safetensors rules check `uint32(4) == 0` (a header length below 2^32), `uint32(0) > 1`, and `uint32(0) + 8 <= filesize` before the post-processor parses the header.

`include` is not supported: a ruleset is its own files, and one that uses `include` fails to compile (`include statements not allowed`). Checked by `cargo test -p riskgrep --test cli a_ruleset_using_include_fails_to_compile`.

Regexes are compiled without Unicode, so use `(?i)` for ASCII case folding; YARA-X regexes have no lookaround.

YARA-X picks a pattern's atoms where it judges them most selective, and a required run of six or more digits wins over a label of a few letters (measured with `riskgrep scan --no-cache` and a one-rule ruleset on a generated 7.7 MB file of printed floats, which none of these patterns matches: `account[^\n0-9]{0,12}[0-9]{6,17}` took 0.7 s, `account[^\n0-9]{0,12}[0-9]{2}[0-9]*` 0.02 s, as did the literal alone), as does a two-letter alternative in an alternation (`cc`). A pattern meant to fire on a label should end in at most two required digits, with a `span` regex taking the number; a value with no label (a card number, an IBAN) is better found by a post-processor's own pass (`checksum_find`).

A regex in a condition (`path matches /…/`) is compiled by each scanner on its first use, so a scanner that handles one file, as `riskgrep git pre-commit` does, pays about 1M to 3M instructions per regex for every file, whether or not the name matches (`eval/README.md`, round 9). In a path rule, prefer the string operators (`iequals`, `iendswith`, `icontains`), or put a string prefilter before the regex.

UTF-16 and UTF-32 text reaches the rules transcoded to UTF-8, without its byte-order mark, so text patterns need no `wide` modifier, and `filesize` and offsets in conditions refer to the transcoded text. Evidence locations are moved back to byte offsets in the file after the scan.

## Rule tests (`tests.toml`)

A ruleset directory may hold a `tests.toml`; `riskgrep rules test` runs it against the embedded rulesets. Each `[[case]]` generates a sample file, scans it with only that ruleset enabled, and checks the result:

| Key | Meaning |
|---|---|
| `rule` | Bare rule id the case is about (must exist in the ruleset) |
| `synth` | Generator spec for the sample's content (below) |
| `expect` | A score: the rule must fire and the rule's category must score that (to 0.1). `"none"`: the rule must not fire |
| `path` | Optional. Sample file name, written to `caseN/<path>` in a scratch directory that is a repository root, so path rules see `caseN/<path>`. Default `sample.txt` |

Samples are generated at run time from fixed seeds, so nothing sensitive is stored. A sample also passes through file classification, so a case whose content classification skips (an unknown binary) has no evidence at all: a `"none"` case passes vacuously for any rule, and a positive case fails. Check that a negative case's content is scanned (for example with `riskgrep scan --format json`, status `scanned`) before relying on it. Positive cases count towards the "rules have a passing positive case" figure that `rules test` prints; the secrets ruleset's generated gitleaks rules are covered only where a generator below can produce a matching sample.

### Generator specs

| Spec | Content |
|---|---|
| `secret:KIND[:SEED]` | `riskgrep_core::synth::fake_secret`, inside a few lines of source code (tokens as `let id = "...";`; block and whole-line kinds as they are). Seed default 7 |
| `keyed:NAME[:SEED]` | `NAME = "<value>"` on one line, with a random 32-character base62 value (the value of `secret:generic_api_key_assignment`); for key-name cases of the generic rule. Seed default 7 |
| `npy:DTYPE:DIMS` | `.npy` file, e.g. `npy:<f4:10x192` |
| `npz:DTYPE:DIMS` | `.npz` holding one `.npy` member, e.g. `npz:<f4:4x256` |
| `safetensors:NAME=DTYPE@DIMS[;...]` | safetensors file, e.g. `safetensors:speaker_embedding=F32@1x192;other=F32@1x128` |
| `floats:N:STYLE` | N printed floats; style `python`, `numpy`, or `json` |
| `csv:ROWSxCOLS` | CSV of random floats |
| `der:HEX[:SEED]` | The hex bytes, then 300 random bytes (DER key and key-store headers) |
| `prices:N`, `log:N` | N lines of price-list CSV or log text with small decimals (hard negatives for float rules) |
| `financial:KIND[:SEED]` | Whole-file text from `riskgrep_core::synth::financial_file`: card numbers, IBANs, and routing numbers with valid check digits, OFX, QFX, and QIF exports, statement CSV exports, tax and payroll forms, and hard negatives (`near_` and `plain_` kinds; kinds in `synth::FINANCIAL_FILE_KINDS`) |
| `file:KIND[:SEED]` | Whole-file text from `riskgrep_core::synth::credential_file`: one-time-password URIs, password-manager exports, and two-factor recovery codes, each with a hard-negative variant (kinds in `synth::CREDENTIAL_FILE_KINDS`) |
| `text:LITERAL` | The literal text; `\n` and `\t` are escapes |
| `zip:MEMBER=SPEC` | A deflated zip archive whose one member, named `MEMBER`, holds the sample `SPEC` generates (which may be another `zip:`), e.g. `zip:config/.env=secret:aws_access_key`; give the case a `path` ending in `.zip` |
| `sqlite:TABLE.COLUMN=SPEC` | A SQLite database with one row, holding the sample `SPEC` generates as text in that column (`sqlite:notes.body=secret:aws_access_key`); give the case a `path` that says it is a database, such as `app.db` |
