//! E5 increment 3 (#19, ADR-0026 §8): the PURE SQL statement classifier
//! behind `lake_query` / `lake_execute`. Everything here is a pure function
//! of the input string — no I/O, no config — so the whole bypass surface is
//! unit-testable without a container.
//!
//! ac249 (owner decision 2026-12-15, increment 3 r3): the classifier is an
//! ALLOW-LIST, not a deny-list — two review rounds kept finding ways around
//! the deny-list, so the surface shrank to exactly what is listed:
//! - STATEMENT FORMS: Select (SELECT / WITH...SELECT / VALUES),
//!   RowWrite (INSERT/UPDATE/DELETE), Ddl (CREATE TABLE/VIEW, ALTER TABLE
//!   ... ADD/RENAME), Drop (DROP TABLE/VIEW, ALTER TABLE ... DROP ...,
//!   CREATE OR REPLACE TABLE/VIEW — all destroy data, behind the ac226
//!   step-up). Everything else is Forbidden: MERGE, CREATE/DROP
//!   SCHEMA/INDEX/SECRET/MACRO, ALTER VIEW/SCHEMA/INDEX, ATTACH, COPY,
//!   SET, PRAGMA, SHOW, USE, BEGIN/COMMIT, ... `WITH RECURSIVE` and a
//!   depth-0 set operation (UNION/EXCEPT/INTERSECT) are refused too — row
//!   GENERATION belongs to INSERT ... SELECT from an existing table or
//!   VALUES, not to recursive CTEs;
//! - FUNCTION CALLS: an identifier directly followed by `(` must name a
//!   function of the pinned ALLOWED_FN array (lowercase, checked
//!   case-insensitively). Window functions (WINDOW_FN, a subset) are
//!   allowed only with OVER. cast/try_cast and CASE/COALESCE work. A
//!   QUALIFIED call `x.f(` is always refused; a call in a TABLE position
//!   (table_pos — after FROM/JOIN, a FROM-list comma, JOIN/LATERAL/ONLY,
//!   inside a join-tree paren group) is a TABLE FUNCTION and refused
//!   whatever its name, allow-listed scalar names included — FROM only
//!   names tables or views (optionally qualified, e.g. `lake.rows`) plus
//!   subqueries.
//!   Keyword parentheses are not calls: VALUES (...), IN (...), EXISTS
//!   (...), OVER (...), FILTER (...), and the table/DDL argument lists
//!   (INSERT INTO t (cols), CREATE TABLE|VIEW t (cols)) stay usable —
//!   the table-argument skip applies ONLY there: a word followed by `(`
//!   after any OTHER keyword (ON getenv(, IN getenv(, IN main.getenv() is a
//!   CALL and is checked, never skipped (review r3 red-team 3). The
//!   deny-list (FORBIDDEN_FN_*) runs FIRST on every call;
//!   review r4 N3: type names followed by `(` in a TYPE position (after
//!   AS, after `::`, inside a table/DDL argument list — DECIMAL(10,2),
//!   VARCHAR(20), ...), clause/operator keywords followed by `(`
//!   (THEN/WHEN/ELSE/CASE/LIKE/ILIKE/SIMILAR/BETWEEN/IS/LATERAL, AND/OR/
//!   NOT, ...) and the `* EXCLUDE (...)` / `* REPLACE (...)` star
//!   modifiers are not calls either; `from` in IS [NOT] DISTINCT FROM and
//!   in substring(x FROM y) / extract(x FROM y) / trim(... FROM y) is
//!   not a table position;
//! - a refusal names the function or form (`refusal_detail`) and the
//!   caller tells the agent to ask the platform owner to add it;
//! - the old ac245 deny-list STAYS as a second net (FORBIDDEN_FN_*), and
//!   the literal scans stay, SCOPED (review r4 N3/DS8): a string literal
//!   containing a forbidden name directly followed by `(`, anywhere in
//!   the statement (defense in depth — the engine cannot run a literal,
//!   but this guards the one path where literal content becomes code: a
//!   string-interpreting function, which the allow-list refuses at the
//!   call site today); a string literal in any TABLE position is
//!   refused outright — duckdb replacement-scans literals in table
//!   position as files (after FROM/JOIN, a comma in a FROM list — also
//!   after ON/USING, review r4 N4 — LATERAL/ONLY, INTO/UPDATE/TABLE/VIEW/
//!   DESCRIBE/SUMMARIZE, inside subqueries too); and a QUOTED identifier
//!   in a table position carrying a path/glob/URL shape (an external
//!   path or URL: '../' or '/..', a './' or 'proc/' start, a URL scheme or
//!   'file:'; or pathish: `/`, `\\`, `://`, a standalone `..` (a maximal
//!   run of exactly two dots), a glob char together with a `.`, or an
//!   extension-shaped suffix '.' + 2..=8 alphanumerics) is refused.
//!   Everywhere ELSE a literal or quoted identifier is plain DATA
//!   ('bob@example.com', '1.25', '12/31/2026', 'text/plain', '%d/%m/%Y',
//!   'What? Ok.' are accepted — review r4 N3/DS8: with the engine
//!   lockdown in place, nothing outside a table position can make duckdb
//!   open a file) — EXCEPT URL/lake-shaped content (review pass 6,
//!   red-team r5 HIGH-1/HIGH-2): ANY string literal or quoted identifier,
//!   in ANY position, whose content contains (case-insensitive) `s3://`,
//!   `s3a://`, `s3n://`, `gcs://`, `gs://`, `r2://`, `az://`, `abfss://`,
//!   `hf://`, `http://`, `https://`, `/lake/` or `s3_endpoint` is refused —
//!   duckdb's allowed_directories check on s3 URLs is only a textual
//!   PREFIX match (`..` segments and `?s3_endpoint=` query parameters
//!   bypass it), and duckdb only opens remote/lake storage through such a
//!   literal, so this literal refusal is the control (ADR-0026 pass-6
//!   amendment); it intentionally refuses URL-shaped DATA too — an agent
//!   storing 'https://example.com' as a value must use a different
//!   representation or ask the owner;
//! - review r4 N1 (HIGH): any NON-ASCII character OUTSIDE a string
//!   literal or quoted identifier is refused naming its code point
//!   ("non-ASCII character U+XXXX outside a string literal") — duckdb
//!   treats U+200B/U+2060/U+FEFF/U+00A0 between a name and `(` as a
//!   token separator, so `repeat<ZWSP>(...)` would be a call for duckdb
//!   while this lexer sees a Punct, bypassing the whole allow-list.
//!   Literals and quoted identifiers keep Unicode data (accented letters, CJK, emoji)
//!   byte-exact; a quoted identifier used as a CALL name (`"repeat"(`)
//!   is still checked as a call. Any ASCII control char other than
//!   tab/CR/LF outside literals is refused too;
//! - review r4 N2 / DS11 (HIGH), scoped in review pass 4: an identifier —
//!   Word or Quoted, case-insensitive — starting with `__ducklake` is
//!   refused in ANY position, reads and writes alike; one starting with
//!   `ducklake_` is refused in a TABLE position, as any part of a qualified
//!   name (`x.ducklake_*`, `ducklake_*.y`) and as a function name, but a
//!   bare column named e.g. `ducklake_id` in an expression is allowed (it
//!   can only name a column of a FROM table, and the metadata tables are
//!   unreachable there): the DuckLake metadata catalog is never exposed
//!   (a DELETE/UPDATE on __ducklake_metadata_lake.* bricks the lake and
//!   bypasses the Drop step-up);
//! - statement-form keywords are refused ANYWHERE, including inside
//!   subqueries (review r3 red-team 6): SHOW / DESCRIBE / SUMMARIZE /
//!   PRAGMA / PIVOT / ATTACH / ... `SELECT * FROM (SHOW ALL
//!   TABLES)` dies here; keyword parenthesized forms (LIMIT (...),
//!   ROW(1,2), ANY (...), ...) are refused naming the KEYWORD, not a
//!   "function" (review r3 DeepSeek 10); unbalanced parentheses are
//!   refused (review r3 red-team 5); ALTER TABLE is Ddl only for the
//!   ADD/RENAME verbs — any other verb is Forbidden naming the form
//!   (review r3 red-team 4 / DeepSeek 6), and `ALTER TABLE IF EXISTS t
//!   ADD|RENAME ...` is Ddl (review r4 N3). Review r4 N3/DS8: LOAD/COPY/
//!   USE/BEGIN/COMMIT/ROLLBACK/MERGE/TRANSACTION/SECRET are NOT banned
//!   as bare words anymore — they cannot start a nested statement inside
//!   a single SELECT (the leading-keyword classifier refuses them at
//!   statement start), so a column named `secret`, `load` or `copy`
//!   stays usable in an expression context;
//! - LEXER-DESYNC REFUSAL (structural, first): any statement containing a
//!   backslash, a `$` or a backtick is refused outright (Forbidden), as is
//!   any string literal prefixed by E/e/X/x/B/b/U&/u& (E'..', x'..', ...)
//!   — the classifier and duckdb must never disagree on where a string
//!   ends (`SELECT E'\'' ; DROP TABLE t; --'` and `$$..$$` payloads die
//!   here, never at duckdb);
//! - `--` line comments and (nested) `/* */` block comments are stripped
//!   OUTSIDE string literals and quoted identifiers;
//! - the input is split on `;` outside literals; 0 or more than 1 statement
//!   is refused (a proof never unlocks multi-statement input —
//!   `SELECT 1; DROP TABLE t` must never reach duckdb);
//! - the statement returned (and sent to duckdb, via `to_exec_statement`)
//!   is the CLEANED statement: comments blanked, CR/LF replaced by spaces
//!   OUTSIDE string literals and quoted identifiers (inside them they stay
//!   byte-exact, review r2 N1), followed by `;`. A literal containing a
//!   newline makes the statement multi-line: it is refused when any line
//!   after the first would begin with `.` after leading whitespace (a
//!   potential dot-command line), otherwise sent as is — inside a literal
//!   it cannot start a dot-command line.

/// The class of a single SQL statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatementClass {
    Select,
    RowWrite,
    Ddl,
    Drop,
    Forbidden,
}

/// Stable lowercase name of a class, for tool answers.
pub fn class_name(c: StatementClass) -> &'static str {
    match c {
        StatementClass::Select => "select",
        StatementClass::RowWrite => "row_write",
        StatementClass::Ddl => "ddl",
        StatementClass::Drop => "drop",
        StatementClass::Forbidden => "forbidden",
    }
}

/// Why classification refused the input outright (0 or >1 statements).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassifyError {
    Empty,
    MultipleStatements,
}

impl ClassifyError {
    pub fn message(&self) -> String {
        match self {
            ClassifyError::Empty => {
                "empty SQL: exactly one statement per call is required (0 statements refused)".to_string()
            }
            ClassifyError::MultipleStatements => {
                "multiple statements refused: exactly one statement per call — a step-up proof never unlocks multi-statement input".to_string()
            }
        }
    }
}

/// One lexical token. `Word` covers keywords, identifiers and numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Word(String),
    /// String literal '...' (quotes stripped, '' unescaped).
    Str(String),
    /// Quoted identifier "..." (quotes stripped). A backtick is NOT a
    /// quote here (review r1 correctness 5): duckdb does not accept
    /// backtick identifiers, so a backtick lexes as Punct and a `;`
    /// inside it splits the statement (MultipleStatements) — never runs.
    Quoted(String),
    Punct(char),
}

/// A token with its byte span in the input.
#[derive(Debug, Clone)]
struct Spanned {
    tok: Tok,
    start: usize,
    end: usize,
}

/// Tokenize, stripping comments. Returns the tokens and the byte spans of
/// every comment (so the caller can blank them out of the original text —
/// byte-for-byte, keeping every UTF-8 boundary intact).
fn tokenize(input: &str) -> (Vec<Spanned>, Vec<(usize, usize)>) {
    let mut toks: Vec<Spanned> = Vec::new();
    let mut comments: Vec<(usize, usize)> = Vec::new();
    let mut word = String::new();
    let mut word_start = 0usize;
    let mut chars = input.char_indices().peekable();
    let flush = |word: &mut String, start: &mut usize, toks: &mut Vec<Spanned>| {
        if !word.is_empty() {
            let end = *start + word.len();
            toks.push(Spanned {
                tok: Tok::Word(std::mem::take(word)),
                start: *start,
                end,
            });
            *start = 0;
        }
    };
    while let Some((i, c)) = chars.next() {
        match c {
            '-' if chars.peek().map(|(_, c2)| *c2 == '-').unwrap_or(false) => {
                flush(&mut word, &mut word_start, &mut toks);
                let start = i;
                // line comment: up to (not including) the newline
                while let Some(&(_, c2)) = chars.peek() {
                    if c2 == '\n' {
                        break;
                    }
                    chars.next();
                }
                let end = chars.peek().map(|(j, _)| *j).unwrap_or(input.len());
                comments.push((start, end));
            }
            '/' if chars.peek().map(|(_, c2)| *c2 == '*').unwrap_or(false) => {
                flush(&mut word, &mut word_start, &mut toks);
                let start = i;
                chars.next(); // consume '*'
                let mut depth = 1usize;
                while depth > 0 {
                    match chars.next() {
                        Some((_, '/')) if chars.peek().map(|(_, c2)| *c2 == '*').unwrap_or(false) => {
                            chars.next();
                            depth += 1;
                        }
                        Some((_, '*')) if chars.peek().map(|(_, c2)| *c2 == '/').unwrap_or(false) => {
                            chars.next();
                            depth -= 1;
                        }
                        Some(_) => {}
                        None => break,
                    }
                }
                let end = chars.peek().map(|(j, _)| *j).unwrap_or(input.len());
                comments.push((start, end));
            }
            '\'' | '"' => {
                flush(&mut word, &mut word_start, &mut toks);
                let quote = c;
                let start = i;
                let mut s = String::new();
                loop {
                    match chars.next() {
                        Some((_, c2)) if c2 == quote && chars.peek().map(|(_, c3)| *c3 == quote).unwrap_or(false) => {
                            chars.next();
                            s.push(quote);
                        }
                        Some((_, c2)) if c2 == quote => break,
                        Some((_, c2)) => s.push(c2),
                        None => break,
                    }
                }
                let end = chars.peek().map(|(j, _)| *j).unwrap_or(input.len());
                let tok = if quote == '\'' {
                    Tok::Str(s)
                } else {
                    Tok::Quoted(s)
                };
                toks.push(Spanned { tok, start, end });
            }
            _ if c.is_alphanumeric() || c == '_' => {
                if word.is_empty() {
                    word_start = i;
                }
                word.push(c);
            }
            _ if c.is_whitespace() => {
                flush(&mut word, &mut word_start, &mut toks);
            }
            _ => {
                flush(&mut word, &mut word_start, &mut toks);
                toks.push(Spanned {
                    tok: Tok::Punct(c),
                    start: i,
                    end: i + c.len_utf8(),
                });
            }
        }
    }
    flush(&mut word, &mut word_start, &mut toks);
    (toks, comments)
}

/// Split the token stream on top-level `;` (the tokenizer already kept
/// `;` inside literals out of the stream as Str/Quoted tokens).
fn split_statements(toks: &[Spanned]) -> Vec<&[Spanned]> {
    let mut out: Vec<&[Spanned]> = Vec::new();
    let mut start = 0usize;
    for (i, t) in toks.iter().enumerate() {
        if t.tok == Tok::Punct(';') {
            if i > start {
                out.push(&toks[start..i]);
            }
            start = i + 1;
        }
    }
    if start < toks.len() {
        out.push(&toks[start..]);
    }
    out
}

fn word_of(t: &Spanned) -> Option<&str> {
    match &t.tok {
        Tok::Word(w) | Tok::Quoted(w) => Some(w.as_str()),
        _ => None,
    }
}

/// Forbidden function names, EXACT (review r1 B.5 + r2 Sonnet A): the
/// dynamic-SQL entry points, the secret/env readers and glob, plus the
/// DuckLake maintenance functions by exact name (bare `expire_snapshots(`
/// and qualified `lake.expire_snapshots(` both die). `current_setting` is
/// here — any call of it is refused, whatever the argument (review r1
/// correctness 1: the old first-literal-only inspection missed
/// `current_setting('s3'||'_secret_access_key')`).
const FORBIDDEN_FN_EXACT: [&str; 13] = [
    "query",
    "query_table",
    "glob",
    "getenv",
    "which_secret",
    "current_setting",
    "expire_snapshots",
    "cleanup_old_files",
    "delete_orphaned_files",
    "merge_adjacent_files",
    "rewrite_data_files",
    "set_option",
    "flush_inlined_data",
];

/// Forbidden function-name PREFIXES (review r1 B.5): every reader and
/// catalog/introspection family — `read_parquet`/`parquet_scan` included
/// (agents read DuckLake TABLES, never raw files). Suffix `_scan` is
/// checked separately.
const FORBIDDEN_FN_PREFIX: [&str; 6] = [
    "read_",
    "ducklake_",
    "duckdb_",
    "sqlite_",
    "parquet_",
    "pragma_",
];

/// True when the word is a forbidden function name (exact, prefix or the
/// `_scan` suffix), case-insensitive — applied to identifier tokens in
/// CALL shape AND to words inside string literals (see
/// `forbidden_in_literal`). Review r2 Sonnet D: leading digits are stripped
/// first, so `1getenv` cannot slip past the name checks as a "number word".
/// ac249: this deny-list STAYS as a second net under the allow-list — every
/// call must be in ALLOWED_FN anyway, so the two only ever agree.
fn forbidden_fn(word: &str) -> bool {
    let stripped = word.trim_start_matches(|c: char| c.is_ascii_digit());
    let l = stripped.to_ascii_lowercase();
    FORBIDDEN_FN_EXACT.contains(&l.as_str())
        || FORBIDDEN_FN_PREFIX.iter().any(|p| l.starts_with(p))
        || l.ends_with("_scan")
}

/// The pinned FUNCTION ALLOW-LIST (ac249, owner decision 2026-12-15): an
/// identifier directly followed by `(` must name one of these — lowercase,
/// checked case-insensitively. One const array: aggregates, scalar string
/// functions, numeric functions, date/time functions, conditional
/// functions, cast/try_cast, and the window functions (a WINDOW_FN subset
/// that additionally requires OVER). Anything else is refused with a
/// message naming the function and saying to ask the platform owner to
/// add it.
const ALLOWED_FN: [&str; 55] = [
    // aggregates
    "count", "sum", "avg", "min", "max", "string_agg", "list",
    // scalar string
    "lower", "upper", "length", "trim", "ltrim", "rtrim", "substr", "substring",
    "replace", "concat", "starts_with", "ends_with", "contains", "strpos",
    "left", "right", "lpad", "rpad",
    // numeric
    "abs", "round", "floor", "ceil", "greatest", "least",
    // date/time
    "now", "current_date", "current_timestamp", "date_trunc", "date_part",
    "extract", "strftime", "strptime", "epoch",
    // conditional + cast
    "coalesce", "nullif", "ifnull", "cast", "try_cast",
    // window functions — only with OVER (WINDOW_FN)
    "row_number", "rank", "dense_rank", "percent_rank", "ntile",
    "lag", "lead", "first_value", "last_value", "nth_value",
];

/// The window-function subset of ALLOWED_FN: a call of one of these names is
/// allowed ONLY when the call's closing paren is followed by OVER.
const WINDOW_FN: [&str; 10] = [
    "row_number", "rank", "dense_rank", "percent_rank", "ntile",
    "lag", "lead", "first_value", "last_value", "nth_value",
];

/// True when the word names an allow-listed function (case-insensitive).
/// No digit-stripping here (unlike the deny-list): `1count(` is not the
/// name `count`, so it is simply not in the list and is refused.
fn allowed_fn(word: &str) -> bool {
    let l = word.to_ascii_lowercase();
    ALLOWED_FN.contains(&l.as_str())
}

/// True when the word names a window function (a WINDOW_FN subset member).
fn is_window_fn(word: &str) -> bool {
    let l = word.to_ascii_lowercase();
    WINDOW_FN.contains(&l.as_str())
}

/// The ONLY previous words whose following `<name>(` is a table/DDL
/// argument list, not a call (review r3 red-team 3 / DeepSeek 1):
/// `INSERT INTO <name>(cols)` and `CREATE TABLE|VIEW <name>(cols)`. A word
/// followed by `(` after any OTHER keyword — ON, IN, EXISTS, USING,
/// VALUES, ... — is a CALL and is checked below (`ON getenv(`,
/// `IN getenv(`, `IN main.getenv(` are all refused); the keyword's OWN `(`
/// is skipped via KW_CALL below. The old KW_PAREN list (values/in/exists/
/// on/into/using/table/view) let `ON getenv('HOME')` slip past every check.
const TABLE_ARG_PREV: [&str; 3] = ["into", "table", "view"];

/// Keywords whose OWN `(` is a keyword parenthesis, never a function call:
/// the table/DDL argument-list keywords (their `<name>(` is skipped via
/// TABLE_ARG_PREV above) plus OVER (the window clause) and the clause /
/// operator keywords that may open a parenthesized expression or subquery —
/// SELECT (…), FROM (…), JOIN (…), WHERE (…), GROUP BY (…), ORDER BY (…),
/// HAVING (…), AND/OR/NOT (…), AS (the CTE header `WITH x AS (…)`),
/// DISTINCT (…), FILTER (…), WITHIN GROUP (…), SET (…). None of these
/// names an allow-listed function, so treating them as non-calls never
/// unlocks a call. (`FROM lake.rows(1)` stays a refused qualified call.)
/// Review r4 N3: the clause/operator keywords that may open a
/// parenthesized expression are keyword parens too — THEN/WHEN/ELSE/
/// CASE (`CASE WHEN (b) THEN (1) ELSE (2) END`), LIKE/ILIKE/SIMILAR
/// (`x LIKE ('x%')`), BETWEEN (`x BETWEEN (1) AND (2)`), IS (`x IS
/// (DISTINCT FROM y)`) and LATERAL (`LEFT JOIN LATERAL (…)`).
const KW_CALL: [&str; 35] = [
    "values", "in", "exists", "on", "into", "using", "table", "view",
    "over", "select", "from", "where", "group", "order", "by", "having",
    "join", "as", "and", "or", "not", "distinct", "filter", "within", "set",
    "then", "when", "else", "case", "like", "ilike", "similar", "between",
    "is", "lateral",
];

/// Type names followed by `(` are TYPES, not calls (review r4 N3): a
/// column definition (`CREATE TABLE t (a DECIMAL(10,2), b VARCHAR(20))`),
/// a cast (`cast(x AS decimal(10,2))`, `x::varchar(10)`). The skip applies
/// only in a TYPE position — after AS, after `::`, or inside a table/DDL
/// argument list — so a scalar call of the same name (`SELECT char(65)`)
/// is still checked against the allow-list. None of these names is a
/// forbidden function, so skipping them never bypasses the deny-list (which
/// runs first anyway).
const TYPE_NAME: [&str; 18] = [
    "decimal", "numeric", "varchar", "char", "character", "nvarchar", "bit",
    "timestamp", "time", "interval", "float", "double", "list", "struct",
    "map", "union", "enum", "array",
];

/// Statement-form keywords that can NEVER appear inside an allow-listed
/// statement and are refused ANYWHERE, including inside subqueries
/// (review r3 red-team 6): `SELECT * FROM (SHOW ALL TABLES)` dies here.
/// Word tokens only — a QUOTED identifier named "show" is a column name,
/// not a statement. Leading-keyword classification still refuses the same
/// forms at statement start with its own detail.
/// Review r4 N3/DS8: LOAD/COPY/USE/BEGIN/COMMIT/ROLLBACK/MERGE/TRANSACTION/
/// SECRET are NOT banned as bare words anymore — they cannot start a
/// nested statement inside a single SELECT (the leading-keyword
/// classifier refuses them at statement start), so a column named
/// `secret`, `load` or `copy` stays usable in an expression context
/// (after a dot, in a SELECT list, in SET col =, quoted).
const KW_FORM_ANYWHERE: [&str; 15] = [
    "show", "describe", "summarize", "pragma", "pivot", "unpivot",
    "install", "attach", "detach", "export", "import",
    "call", "checkpoint", "vacuum", "explain",
];

/// Keywords whose PARENTHESIZED form is a keyword form, not a function
/// call (review r3 DeepSeek 10): `LIMIT (SELECT 1)`, `ROW(1, 2)`,
/// `x = ANY (...)` are refused with a message naming the KEYWORD — never
/// "function `limit` is not in the pinned allow-list".
const KW_LIMIT_FORM: [&str; 6] = ["limit", "offset", "row", "any", "all", "some"];

/// True when the CONTENT of a string literal names a forbidden function in
/// CALL shape (review r2 Sonnet C): a word of the literal that is a
/// forbidden name, directly followed by `(` (optionally spaces between them).
/// Defeats `query('select * from duckdb_secrets()')`, which never shows the
/// name as an identifier token; prose like 'my query' or 'Hello...' (no
/// `(` after the name) is plain data.
fn forbidden_in_literal(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    let b = l.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphanumeric() || b[i] == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let mut j = i;
            while j < b.len() && b[j] == b' ' {
                j += 1;
            }
            if j < b.len() && b[j] == b'(' && forbidden_fn(&l[start..i]) {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

/// True when the literal looks like an external path or URL (review r2
/// Sonnet C) — applied ONLY to a QUOTED identifier in a TABLE position
/// (review r4 N3): it contains '../' or '/..', starts with './' or
/// 'proc/', matches a URL scheme `^[a-z][a-z0-9+.-]*://`
/// (case-insensitive), or starts with 'file:'. Everywhere else a
/// literal is plain data (EXCEPT URL/lake-shaped content — refused in
/// ANY position, review pass 6: `url_shaped_literal`).
fn external_path_literal(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    if l.contains("../") || l.contains("/..") || l.starts_with("./") || l.starts_with("proc/") {
        return true;
    }
    if l.starts_with("file:") {
        return true;
    }
    let b = l.as_bytes();
    if b.first().is_some_and(|c| c.is_ascii_alphabetic()) {
        let mut i = 1;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'+' | b'.' | b'-')) {
            i += 1;
        }
        if l[i..].starts_with("://") {
            return true;
        }
    }
    false
}

/// True when a string literal or quoted identifier carries a
/// file-path/glob/URL shape — applied ONLY to a QUOTED identifier in a
/// TABLE position (review r4 N3: a string literal in a table position is
/// refused outright anyway, and duckdb replacement-scans quoted names
/// there as files — review r3 red-team 2). Everywhere else a literal
/// is plain DATA (review r4 N3/DS8: with the engine lockdown in place,
/// nothing outside a table position can make duckdb open a file) —
/// EXCEPT URL/lake-shaped content, refused in ANY position (review
/// pass 6: `url_shaped_literal`):
/// contains `/`, `\`, `://`, OR a standalone `..` (a maximal run of
/// exactly two dots — a parent-directory segment; a single dot or an
/// ellipsis like 'Hello...' is prose), OR a glob char (`*?[]{}`)
/// together with a `.` (e.g. `/etc/passw[.csv?d]`), OR ends with a
/// file-extension-shaped suffix (`.` + 2..=8 alphanumerics, e.g. `.csv`
/// `.parquet` `.ducklake`).
fn pathish_literal(s: &str) -> bool {
    if s.contains('/') || s.contains('\\') || s.contains("://") {
        return true;
    }
    // a maximal run of EXACTLY two dots is a `..` path segment ('see ..
    // inside', '..', 'a..b'); a run of one dot or of 3+ dots ('v1.2',
    // 'Hello...') is ordinary prose
    let b = s.as_bytes();
    let mut i = 0usize;
    while i + 2 <= b.len() {
        if b[i] == b'.' && b[i + 1] == b'.' {
            let mut e = i + 2;
            while e < b.len() && b[e] == b'.' {
                e += 1;
            }
            if e == i + 2 {
                return true;
            }
            i = e;
        } else {
            i += 1;
        }
    }
    let has_glob = s.chars().any(|c| matches!(c, '*' | '?' | '[' | ']' | '{' | '}'));
    if has_glob && s.contains('.') {
        return true;
    }
    // an extension-shaped suffix — '.' + 2..=8 alphanumerics at the end
    // (.csv .json .txt .gz .db .sqlite .parquet .ducklake ...) — refused
    // anywhere: duckdb replacement-scans such literals in table position
    // and glob tricks make table-position detection fragile
    if let Some(dot) = s.rfind('.') {
        let suffix = &s[dot + 1..];
        let n = suffix.chars().count();
        if (2..=8).contains(&n) && suffix.chars().all(|c| c.is_ascii_alphanumeric()) {
            return true;
        }
    }
    false
}

/// Review pass 6 (red-team r5 HIGH-1/HIGH-2): markers that make a string
/// literal or quoted identifier URL/lake-shaped, matched
/// case-insensitively in ANY position (rule 7 of `refusal_scan`).
/// Rationale: DuckDB's allowed_directories check on s3 URLs is a TEXTUAL
/// PREFIX match — `..` segments and `?s3_endpoint=` query parameters
/// bypass it (red-team r5, run against duckdb 1.5.0 with a fake S3:
/// 's3://bkt/data/../../other/x.csv?s3_endpoint=HOST:PORT' read outside
/// data/ and retargeted the endpoint) — and DuckDB only opens remote/lake
/// storage through such a literal; table-position tracking is
/// best-effort (rule 5). So the URL-literal refusal is the control
/// (ADR-0026 pass-6 amendment); it intentionally refuses URL-shaped DATA
/// too.
const URL_LITERAL_MARKERS: [&str; 13] = [
    "s3://", "s3a://", "s3n://", "gcs://", "gs://", "r2://", "az://", "abfss://",
    "hf://", "http://", "https://", "/lake/", "s3_endpoint",
];

/// True when a string literal or quoted identifier contains a
/// remote-storage/URL/lake marker (case-insensitive) — applied in ANY
/// position, not only in a table position (review pass 6).
fn url_shaped_literal(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    URL_LITERAL_MARKERS.iter().any(|m| l.contains(m))
}

/// True when the call opened by the `(` at `open` is followed by OVER —
/// window functions are allowed only with OVER (ac249). Finds the matching
/// closing paren, then checks the next token is the word `over`.
fn call_has_over(toks: &[Spanned], open: usize) -> bool {
    let mut depth = 0i32;
    for (j, t) in toks.iter().enumerate().skip(open) {
        match &t.tok {
            Tok::Punct('(') => depth += 1,
            Tok::Punct(')') => {
                depth -= 1;
                if depth == 0 {
                    return toks
                        .get(j + 1)
                        .and_then(word_of)
                        .map(|w| w.eq_ignore_ascii_case("over"))
                        .unwrap_or(false);
                }
            }
            _ => {}
        }
    }
    false
}

/// The ac249 token scan over the whole statement (not just the leading
/// keyword). Returns Some(detail) — naming the function or form — when the
/// statement must be refused as Forbidden. Order (each refusal names what
/// it caught):
/// 1. unbalanced parentheses (negative depth at any point or non-zero at
///    the end) — review r3 red-team 5: `SELECT 1 i) UNION ...` must not
///    break out of the LIMIT wrapper;
/// 2. a statement-form keyword ANYWHERE (SHOW/DESCRIBE/PRAGMA/...) —
///    review r3 red-team 6, inside subqueries too;
/// 3. a depth-0 set operation (UNION/EXCEPT/INTERSECT) — not an
///    allow-listed form;
/// 2b. review r4 N2 / DS11 (HIGH), scoped in review pass 4 (DeepSeek LOW):
///    `__ducklake*` is refused in ANY position, reads and writes alike;
///    `ducklake_*` only in a TABLE position, as any part of a qualified
///    name, or as a function name — a bare `ducklake_*` column in an
///    expression is allowed;
/// 4. a refused CALL: a qualified call `<ident>.<fn>(` (except a
///    table/DDL argument list directly after INTO/TABLE/VIEW), a call in a
///    TABLE position `table_pos[i]` (a table function — whatever its name,
///    allow-listed scalar names included; FROM names tables or views only),
///    a keyword parenthesized form (LIMIT (...), ROW(...), ...),
///    a deny-list name (FORBIDDEN_FN_* runs FIRST on every call — review
///    r3 red-team 3: `ON getenv(`, `IN getenv(`, `IN main.getenv(` are
///    calls and refused), a star-modifier-shaped word that is not one
///    (`* COLUMNS (...)` — EXCLUDE/REPLACE after `*` are skipped, review
///    r4 N3), a type name followed by `(` outside a type position, a bare
///    call whose name is not in ALLOWED_FN, or a window function without
///    OVER;
/// 5. a string literal in any TABLE position — duckdb replacement-scans
///    it as a file (review r3 red-team 1) — and a QUOTED identifier in a
///    table position carrying a path/glob/URL shape (review r3 red-team
///    2), and a table reference to an engine introspection view that
///    exposes the catalog path / metadata DDL (review pass 4 red-team D).
///    Review r4 N3/N4 + pass 4: everywhere else a literal is plain data;
///    table position is computed in ONE forward pass (a per-paren-depth
///    stack, `table_pos[j]`) — it opens after FROM/JOIN/USING-in-DELETE/
///    a comma in a FROM list/LATERAL/ONLY/`name:`-prefix-alias and
/// tab position is computed in ONE forward pass (a per-paren-depth
///    stack, `table_pos[j]`) — it opens after FROM/JOIN/USING-in-DELETE/
///    a comma in a FROM list/LATERAL/ONLY/`name:`-prefix-alias and
///    INTO/UPDATE/TABLE/VIEW/DESCRIBE/SUMMARIZE, and a clearing word
///    (where/group/having/order/limit/offset/qualify/window/returning/
///    select/union/except/intersect, not preceded by `.`) ends the FROM
///    list at THAT depth (review pass 5 A3: `set`/`values` are legal
///    aliases and no longer clear it); `)` pops the depth's state.
///    Review pass 5: a `(` that is itself in table position keeps the
///    consumed flag (`FROM (F CROSS JOIN t)` — the tokens inside are table
///    positions), IF/NOT/EXISTS pass a pending expectation through to the
///    real object name, `from` is suppressed only for the unquoted Word
///    sequence IS [NOT] DISTINCT FROM, and every part of a qualified name
///    gets the literal/path check.
///    Review pass 6 (DeepSeek r5 BLOCKER): a `(` in table position
///    followed by VALUES/SELECT/WITH/FROM opens a SUBQUERY — it pushes a
///    clean scope (in_from_list:false, expect_table:false), so a comma
///    between the subquery's own rows (`FROM (VALUES (1,'a'),(2,'b')) v`)
///    is not a FROM-list comma; only a `(` in table position NOT followed
///    by those keywords is a join-tree group;
/// 6. a forbidden (deny-list) name directly followed by `(` inside a string
///    literal, anywhere (the path/glob/URL shape rules apply ONLY in
///    table position — review r4 N3/DS8);
/// 7. review pass 6 (red-team r5 HIGH-1/HIGH-2) ROBUST NET: ANY string
///    literal or quoted identifier, in ANY position, whose content contains
///    a remote-storage/URL/lake marker (`URL_LITERAL_MARKERS`,
///    case-insensitive) is refused — duckdb's allowed_directories check on
///    s3 URLs is only a textual prefix match (`..` and `?s3_endpoint=`
///    bypass it) and duckdb only opens remote/lake storage through such a
///    literal, so this refusal is the control; it intentionally refuses
///    URL-shaped DATA too.
fn refusal_scan(toks: &[Spanned]) -> Option<String> {
    // depth before each token, to keep the FROM/arg-list rules at any depth
    let mut depths = vec![0i32; toks.len()];
    let mut depth = 0i32;
    for (j, t) in toks.iter().enumerate() {
        depths[j] = depth;
        match &t.tok {
            Tok::Punct('(') => depth += 1,
            Tok::Punct(')') => depth -= 1,
            _ => {}
        }
    }
    // 1. review r3 red-team 5: unbalanced parentheses (a `)` at depth 0
    // makes the following depths negative; a non-zero final depth means an
    // unclosed `(`)
    if depth != 0 || depths.iter().any(|&d| d < 0) {
        return Some("unbalanced parentheses".to_string());
    }
    // 2. statement-form keywords anywhere — Word tokens only (a QUOTED
    // identifier named "show" is a column name, not a statement)
    for t in toks.iter() {
        if let Tok::Word(w) = &t.tok {
            let l = w.to_ascii_lowercase();
            if KW_FORM_ANYWHERE.contains(&l.as_str()) {
                return Some(format!(
                    "statement form `{}` is not allowed anywhere in the statement (also inside subqueries)",
                    l.to_uppercase()
                ));
            }
        }
    }
    // 5. TABLE POSITION — computed in ONE forward pass here (review pass
    // 4), before rule 2b and the rule-5 checks below need it. The old
    // two-pass form built `from_depths` over ALL tokens first and then read
    // the END state, so a trailing WHERE/ORDER erased the FROM list (a
    // literal in table position was accepted -> replacement scan) and a
    // closed subquery leaked its FROM state to the outer/sibling level
    // (ordinary SQL refused). Now a stack of per-paren-depth states is
    // walked once and `table_pos[j]` records whether token j is a table
    // reference, with the state AT token j: pushed on `(`, popped on `)`.
    // the table/DDL argument-list skip: ONLY after INTO/TABLE/VIEW (a real
    // table-name column list: INSERT INTO <name>(, CREATE TABLE|VIEW <name>()
    // — defined BEFORE the table-position pass because `from_in_fn_call`
    // needs it (review pass 5 A4)
    let table_arg = |i: usize| {
        // CREATE TABLE|VIEW [IF NOT EXISTS] <name>( — walk back over the
        // IF / NOT / EXISTS words to the object keyword: `CREATE TABLE IF
        // NOT EXISTS lake.t (...)` carries a table argument list, not a
        // call (EXISTS here is not a function and not a forbidden form)
        let mut j = i;
        while j >= 1 {
            // review pass 4 red-team C: a QUALIFIED object name — step
            // back over the `.` word parts of `schema.name(` too, so
            // `CREATE TABLE lake.d (a DECIMAL(10,2))` is a table argument
            // list, not a qualified call
            if j >= 2 && toks[j - 1].tok == Tok::Punct('.') && word_of(&toks[j - 2]).is_some() {
                j -= 2;
                continue;
            }
            match word_of(&toks[j - 1]).map(|w| w.to_ascii_lowercase()) {
                Some(w) if matches!(w.as_str(), "if" | "not" | "exists") => j -= 1,
                _ => break,
            }
        }
        j >= 1
            && depths[i] == 0
            && word_of(&toks[j - 1])
                .map(|w| TABLE_ARG_PREV.contains(&w.to_ascii_lowercase().as_str()))
                .unwrap_or(false)
    };
    // a `from` inside one of those function calls is not a table position:
    // find the innermost paren enclosing the token and check the word
    // before it (ac249, extended r4 to substring/trim). Review pass 5 A4:
    // the exemption applies ONLY when that word really is one of those
    // functions — NOT when it is a table name after INTO/TABLE/VIEW
    // (possibly qualified: `INSERT INTO lake.trim (FROM F)` — the `from`
    // inside the table-arg parens IS a table position) and NOT when `from`
    // directly follows the `(` (`... (FROM F)`).
    // Review pass 6 (red-team r5 HIGH-2): NO exemption when the function
    // name is preceded by `as` — `INSERT INTO lake.s AS trim (SELECT ...
    // FROM 's3://...')` parses as the ALIAS `trim` on the target plus a
    // parenthesized source query, so that `(` opens a subquery and its
    // FROM IS a table position — or when the `(` is followed by
    // select/with/values/from (again a subquery: `trim (SELECT ... FROM
    // ...)`, the comma-join form `FROM a, trim (SELECT ...)`).
    // DeepSeek r5 nit 1: the old `!table_arg(k - 1)` clause is DROPPED as
    // redundant — k-1 is the name index table_arg walks back from, but a
    // `from` inside a table/DDL argument list always directly follows the
    // `(`, which the next-token check below already refuses.
    // the unquoted Word at i, lowercased (a QUOTED identifier is a name,
    // never a keyword)
    let word_lc = |i: usize| -> Option<String> {
        match toks.get(i) {
            Some(t) => match &t.tok {
                Tok::Word(w) => Some(w.to_ascii_lowercase()),
                _ => None,
            },
            None => None,
        }
    };
    let from_in_fn_call = |j: usize| -> bool {
        let d = depths[j];
        let mut k = j;
        while k > 0 {
            k -= 1;
            if toks[k].tok == Tok::Punct('(') && depths[k] == d - 1 {
                // the word directly before the `(` must really be one of
                // the FROM-taking functions
                if !word_lc(k.wrapping_sub(1))
                    .map(|l| matches!(l.as_str(), "extract" | "date_part" | "substring" | "trim"))
                    .unwrap_or(false)
                {
                    return false;
                }
                // ... and not an ALIAS after `as` (`AS trim (` — the paren
                // then opens a subquery, not an argument list)
                if k >= 2 && word_lc(k - 2).as_deref() == Some("as") {
                    return false;
                }
                // ... and the `(` must not open a SUBQUERY (followed by
                // select/with/values/from) — its FROM is a table position
                if word_lc(k + 1)
                    .map(|w| matches!(w.as_str(), "select" | "with" | "values" | "from"))
                    .unwrap_or(false)
                {
                    return false;
                }
                return true;
            }
        }
        false
    };
    // review pass 5 A2: `from` is suppressed ONLY for the unquoted Word
    // sequence IS [NOT] DISTINCT FROM (one parenthesized group allowed
    // around [NOT] DISTINCT: `x IS (DISTINCT FROM 'b')`) — a QUOTED
    // "distinct" or an alias named `distinct` (`SELECT s AS distinct FROM
    // F`, `SELECT s "distinct" FROM F`) must NOT suppress the table opener
    let is_distinct_from = |j: usize| -> bool {
        let word = |k: usize| -> Option<String> {
            match toks.get(k) {
                Some(t) => match &t.tok {
                    Tok::Word(w) => Some(w.to_ascii_lowercase()),
                    _ => None,
                },
                None => None,
            }
        };
        let is_open = |k: usize| matches!(toks.get(k), Some(t) if t.tok == Tok::Punct('('));
        if word(j.wrapping_sub(1)).as_deref() != Some("distinct") {
            return false;
        }
        // walk back from `distinct` over an optional `not`, an optional
        // `(`, an optional `not` inside the paren — and require `is`
        let mut k = j - 1; // at `distinct` (j >= 1: the check above matched)
        if word(k.wrapping_sub(1)).as_deref() == Some("not") {
            k -= 1;
        }
        if is_open(k.wrapping_sub(1)) {
            k -= 1;
            if word(k.wrapping_sub(1)).as_deref() == Some("not") {
                k -= 1;
            }
        }
        word(k.wrapping_sub(1)).as_deref() == Some("is")
    };
    // the per-depth state: `in_from_list` (this paren depth is inside a
    // FROM list — opened by FROM / JOIN / USING-in-DELETE / LATERAL / ONLY
    // and kept across a FROM-list comma and ON/USING conditions) and
    // `expect_table` (the next token is a table reference)
    #[derive(Clone, Copy)]
    struct DepthState {
        in_from_list: bool,
        expect_table: bool,
    }
    let mut stack = vec![DepthState {
        in_from_list: false,
        expect_table: false,
    }];
    let mut table_pos = vec![false; toks.len()];
    for (j, t) in toks.iter().enumerate() {
        let d = depths[j];
        if d < 0 || d as usize >= stack.len() {
            continue; // unreachable: rule 1 refused unbalanced parens
        }
        let d = d as usize;
        // review pass 5 E: IF / NOT / EXISTS between an opener
        // (INTO/UPDATE/TABLE/VIEW/DESCRIBE/SUMMARIZE/FROM/JOIN/USING/
        // LATERAL/ONLY, a FROM-list comma, a prefix alias) and the object
        // name are MODIFIERS, not the name — the pending table expectation
        // passes THROUGH them to the real name, so `ALTER TABLE IF EXISTS
        // 't' RENAME TO t9` and `DROP TABLE IF EXISTS 't'` refuse the literal
        let passthrough = stack[d].expect_table
            && matches!(&t.tok, Tok::Word(w) if matches!(w.to_ascii_lowercase().as_str(), "if" | "not" | "exists"));
        // the pending expectation is consumed by this token
        table_pos[j] = stack[d].expect_table && !passthrough;
        if !passthrough {
            stack[d].expect_table = false;
        }
        match &t.tok {
            Tok::Punct('(') => {
                // review pass 5 A1 (red-team r4 + DeepSeek blocker): a `(`
                // that is ITSELF in table position opens a parenthesized
                // FROM group (`FROM (F CROSS JOIN t)`, nested,
                // POSITIONAL JOIN, `JOIN (F ...) ON true`, `INSERT ...
                // FROM (F ...)`, `FROM ('s3://...')`) — keep the consumed
                // flag, so the tokens directly inside are table positions
                // too. A `(` NOT in table position (IN (...), ON (...),
                // substring(...)) still starts clean, so `ON a IN
                // ('x','y')` stays accepted.
                // review pass 6 (DeepSeek r5 BLOCKER): a `(` in table
                // position followed by VALUES/SELECT/WITH/FROM opens a
                // SUBQUERY, not a join-tree group — push a CLEAN scope
                // (in_from_list:false, expect_table:false), so a comma
                // between the subquery's own rows (`FROM (VALUES
                // (1,'a'),(2,'b')) v`) is not read as a FROM-list comma
                // and the row literals are not table positions. Only a
                // `(` in table position NOT followed by those keywords is
                // a join-tree group.
                let was = table_pos[j];
                let subquery = was
                    && word_lc(j + 1)
                        .map(|w| matches!(w.as_str(), "values" | "select" | "with" | "from"))
                        .unwrap_or(false);
                stack.push(DepthState {
                    in_from_list: !subquery && was && stack[d].in_from_list,
                    expect_table: !subquery && was,
                });
            }
            Tok::Punct(')') => {
                // the closed subquery's state never leaks to the outer or a
                // sibling level
                stack.pop();
            }
            Tok::Punct(',') => {
                // a comma inside a FROM list at this depth makes the NEXT
                // token a table reference (a FROM-list comma — ON/USING do
                // not end the list, review r4 N4)
                if stack[d].in_from_list {
                    stack[d].expect_table = true;
                }
            }
            Tok::Punct(':') => {
                // a single `:` (not the first of `::`) after an identifier
                // in table position is a duckdb PREFIX ALIAS (`FROM a: 'x'`)
                // — the token after `:` is in table position too (review
                // pass 4 red-team A.2)
                if toks
                    .get(j + 1)
                    .map(|n| n.tok != Tok::Punct(':'))
                    .unwrap_or(true)
                    && j >= 1
                    && table_pos[j - 1]
                    && word_of(&toks[j - 1]).is_some()
                {
                    stack[d].expect_table = true;
                }
            }
            Tok::Word(w) => {
                let l = w.to_ascii_lowercase();
                // a clearing word preceded by `.` is an identifier
                // (`t.order`), not a keyword
                let prev_is_dot = j >= 1 && toks[j - 1].tok == Tok::Punct('.');
                if !prev_is_dot
                    && matches!(
                        l.as_str(),
                        "where" | "group" | "having" | "order" | "limit" | "offset"
                            | "qualify" | "window" | "returning" | "select"
                            | "union" | "except" | "intersect"
                    )
                {
                    // a clearing word ends the FROM list at THIS depth —
                    // when/then/else/end/on/using do NOT clear it: a comma
                    // after `ON a=b` or `ON CASE WHEN ... END` is still a
                    // FROM-list comma (review r4 N4 / pass 4 red-team A.3).
                    // Review pass 5 A3: `set` and `values` are NOT clearing
                    // words anymore — they are legal aliases (`FROM lake.t
                    // set, F` is a FROM-list comma) and UPDATE ... SET never
                    // opens a FROM list; VALUES lists stay accepted.
                    stack[d].in_from_list = false;
                } else if l == "from" && !from_in_fn_call(j) && !is_distinct_from(j) {
                    stack[d].in_from_list = true;
                    stack[d].expect_table = true;
                } else if matches!(l.as_str(), "join" | "using" | "lateral" | "only") {
                    // USING-in-DELETE opens a table list too
                    stack[d].in_from_list = true;
                    stack[d].expect_table = true;
                } else if !prev_is_dot
                    && matches!(
                        l.as_str(),
                        "into" | "update" | "table" | "view" | "describe" | "summarize"
                    )
                {
                    stack[d].expect_table = true;
                }
            }
            _ => {}
        }
    }
    // 2b. review r4 N2 / DS11 (HIGH), scoped in review pass 4 (DeepSeek
    // LOW): `__ducklake*` is refused in ANY position, reads and writes
    // alike — DELETE/UPDATE/INSERT on __ducklake_metadata_lake.* bricks the
    // lake and bypasses the Drop step-up (the catalog is only ever touched
    // through the ATTACH). `ducklake_*` is refused in a TABLE position, as
    // any part of a qualified name (`x.ducklake_*`, `ducklake_*.y`) and as a
    // function name; a bare column named e.g. `ducklake_id` in an expression
    // is allowed (it can only name a column of a FROM table, and metadata
    // tables are unreachable there).
    for (j, t) in toks.iter().enumerate() {
        if let Some(w) = word_of(t) {
            let l = w.to_ascii_lowercase();
            if l.starts_with("__ducklake") {
                return Some(format!(
                    "identifier `{w}` names the DuckLake metadata catalog — metadata tables are refused in reads and writes alike"
                ));
            }
            if l.starts_with("ducklake_")
                && (table_pos[j]
                    || (j >= 1 && toks[j - 1].tok == Tok::Punct('.'))
                    || toks.get(j + 1).map(|n| n.tok == Tok::Punct('.')).unwrap_or(false)
                    || toks.get(j + 1).map(|n| n.tok == Tok::Punct('(')).unwrap_or(false))
            {
                return Some(format!(
                    "identifier `{w}` names the DuckLake metadata catalog — metadata tables are refused in reads and writes alike"
                ));
            }
        }
    }
    // 3. a depth-0 set operation is not an allow-listed form
    for (j, t) in toks.iter().enumerate() {
        if depths[j] == 0 {
            if let Some(w) = word_of(t) {
                let l = w.to_ascii_lowercase();
                if matches!(l.as_str(), "union" | "except" | "intersect") {
                    return Some(format!("set operation `{}` is not in the allow-list", l.to_uppercase()));
                }
            }
        }
    }
    let is_word = |t: &Spanned| matches!(t.tok, Tok::Word(_) | Tok::Quoted(_));
    // 4. the call scan — a word directly followed by `(`
    // (the table/DDL argument-list skip `table_arg` is defined ABOVE, before
    // the table-position pass — `from_in_fn_call` needs it, review pass 5 A4)
    // review r4 N3: is the word at `i` in a TYPE position — after AS
    // (cast), after `::`, or anywhere inside a table/DDL argument list?
    // (`CREATE TABLE t (a DECIMAL(10,2), b VARCHAR(20))`, including nested
    // types like STRUCT(b DECIMAL(10,2)))
    let type_position = |i: usize| -> bool {
        if i >= 1 {
            if word_of(&toks[i - 1]).map(|p| p.eq_ignore_ascii_case("as")).unwrap_or(false) {
                return true;
            }
            if toks[i - 1].tok == Tok::Punct(':') {
                return true; // the second ':' of `::`
            }
        }
        // walk back over the enclosing parens of i (a ')' seen while walking
        // back closes one level); any of them being a table/DDL argument
        // list makes i a type position
        let mut close = 0i32;
        let mut k = i;
        while k > 0 {
            k -= 1;
            match &toks[k].tok {
                Tok::Punct(')') => close += 1,
                Tok::Punct('(') => {
                    if close == 0 {
                        if k >= 1 && word_of(&toks[k - 1]).is_some() && table_arg(k - 1) {
                            return true;
                        }
                    } else {
                        close -= 1;
                    }
                }
                _ => {}
            }
        }
        // review r4 N3: `ALTER TABLE t ADD COLUMN [IF NOT EXISTS] c
        // VARCHAR(10)` — the type after the new column's name is a type
        // position too (the ADD COLUMN definition is not a paren list).
        // Gated on a leading ALTER; the deny-list runs first on every
        // call and no TYPE_NAME is an allow-listed call, so this skip
        // never unlocks a function.
        if depths[i] == 0
            && toks
                .first()
                .and_then(word_of)
                .map(|w| w.eq_ignore_ascii_case("alter"))
                .unwrap_or(false)
        {
            let mut k = i;
            while k > 0 {
                k -= 1;
                match word_of(&toks[k]).map(|w| w.to_ascii_lowercase()) {
                    Some(w) if matches!(w.as_str(), "if" | "not" | "exists") => {}
                    Some(_) => {
                        // the new column's name at k — `ADD COLUMN [IF NOT
                        // EXISTS] <name> <type>(`: walk back over any
                        // IF/NOT/EXISTS between COLUMN and the name (review
                        // pass 4 red-team C: `... ADD COLUMN IF NOT EXISTS
                        // c varchar(10)` — the walk-back used to expect
                        // `column` directly before the name and found
                        // `exists`)
                        let mut m = k;
                        while m > 0 {
                            m -= 1;
                            match word_of(&toks[m]).map(|w| w.to_ascii_lowercase()) {
                                Some(w) if matches!(w.as_str(), "if" | "not" | "exists") => {}
                                Some(w) if w == "column" => {
                                    return m >= 1
                                        && word_of(&toks[m - 1])
                                            .map(|w| w.eq_ignore_ascii_case("add"))
                                            .unwrap_or(false);
                                }
                                // review pass 5 (DeepSeek r4 nit): COLUMN is
                                // optional in duckdb — `ALTER TABLE lake.t
                                // ADD c varchar(10)` — the type after the new
                                // column's name is a type position too
                                Some(w) if w == "add" => return true,
                                _ => return false,
                            }
                        }
                        return false;
                    }
                    None => return false,
                }
            }
        }
        false
    };
    for i in 0..toks.len() {
        if !is_word(&toks[i]) {
            continue;
        }
        let Some(w) = word_of(&toks[i]) else { continue };
        let next_is_open = toks.get(i + 1).map(|t| t.tok == Tok::Punct('(')).unwrap_or(false);
        if !next_is_open {
            continue;
        }
        let l = w.to_ascii_lowercase();
        // keyword parentheses are not calls — see KW_CALL: VALUES (...),
        // IN (...), EXISTS (...), the CTE header `WITH x AS (...)`, OVER (...)
        // of a window function, FROM (subquery), JOIN (subquery), AND (…), …
        if KW_CALL.contains(&l.as_str()) {
            continue;
        }
        // a CTE header `WITH [RECURSIVE] name (cols)` — the name's parens
        // are a column-alias list, not a call (WITH RECURSIVE itself is
        // refused later, by classify_leading, with its own named detail)
        if i >= 1
            && word_of(&toks[i - 1])
                .map(|p| matches!(p.to_ascii_lowercase().as_str(), "with" | "recursive"))
                .unwrap_or(false)
        {
            continue;
        }
        // qualified call `<head>.<fn>(`: the fn word's previous token is '.'
        if i >= 2 && toks[i - 1].tok == Tok::Punct('.') && is_word(&toks[i - 2]) {
            if table_arg(i - 2) {
                continue; // table/DDL argument list, not a call
            }
            let head = word_of(&toks[i - 2]).unwrap_or("?");
            return Some(format!("qualified call `{head}.{w}(...)` — qualified calls are refused"));
        }
        // a bare word directly after INTO/TABLE/VIEW is a table/DDL
        // argument list (CREATE TABLE t (cols), INSERT INTO t (cols)) —
        // after ANY other keyword (on/in/exists/using/values/...) it is a
        // CALL and falls through to the checks below (review r3 red-team 3)
        if table_arg(i) {
            continue;
        }
        // a call in a TABLE position is a table function — whatever its
        // name, allow-listed scalar names included (verified on duckdb
        // 1.5.0: a COMPUTED value only becomes a file path through a table
        // function, never through a subquery/CTE/view/column). Keyed on
        // `table_pos[i]`, not on the previous token, so a FROM-list comma,
        // a join-tree paren group and JOIN/LATERAL/ONLY are covered too
        // (`SELECT * FROM lake.rows, concat('a','b')` is refused). FROM
        // names tables or views (optionally qualified) plus subqueries only
        if table_pos[i] {
            return Some(format!(
                "table function `{w}(...)` in a table position — FROM names tables or views only"
            ));
        }
        // a keyword parenthesized form (review r3 DeepSeek 10): the
        // KEYWORD takes no parentheses here — named as a keyword, not a
        // "function"
        if KW_LIMIT_FORM.contains(&l.as_str()) {
            return Some(format!(
                "the keyword `{w}` does not take a parenthesized form here — `{w}(...)` is refused as a keyword form, not a function call"
            ));
        }
        // the deny-list runs FIRST on every call (review r3 red-team 3)
        if forbidden_fn(w) {
            return Some(format!("function `{w}` is on the deny-list (forbidden)"));
        }
        // review r4 N3: `* EXCLUDE (...)` / `* REPLACE (...)` are star
        // modifiers, not calls (`replace(` as a function is allow-listed
        // anyway). `* COLUMNS (...)` is NOT a star modifier — `columns`
        // stays refused below.
        if matches!(l.as_str(), "exclude" | "replace")
            && i >= 1
            && toks[i - 1].tok == Tok::Punct('*')
        {
            continue;
        }
        // review r4 N3: a TYPE name followed by `(` in a type position
        // (after AS / `::` / inside a table-arg list) is a type, not a call
        if TYPE_NAME.contains(&l.as_str()) && type_position(i) {
            continue;
        }
        // a bare call must name a function of the pinned allow-list
        if !allowed_fn(w) {
            return Some(format!("function `{w}` is not in the pinned allow-list"));
        }
        // a window function is allowed only with OVER
        if is_window_fn(w) && !call_has_over(toks, i + 1) {
            return Some(format!("window function `{w}` without OVER"));
        }
    }
    // 5. TABLE POSITION checks (the `table_pos` pass ran above, before
    // rule 2b): a string literal in any table position is refused outright
    // — duckdb replacement-scans it as a file (review r3 red-team 1); a
    // QUOTED identifier in a table position is refused when it carries a
    // path/glob/URL shape (a quoted name is replacement-scanned there too —
    // review r3 red-team 2). Everywhere else a literal or quoted identifier
    // is plain DATA (review r4 N3/DS8: with the engine lockdown in place,
    // nothing outside a table position can make duckdb open a file) —
    // `"My Table"` is a plain table name.
    // Review pass 4 red-team D (info), corrected in review pass 5 F: a table
    // reference to an engine introspection view that exposes the catalog path
    // / metadata DDL is refused naming it — every `duckdb_*` / `sqlite_*` /
    // `pragma_*` reference BY PREFIX (not just the enumerated names below),
    // and information_schema.* — EXCEPT information_schema.tables / .columns,
    // which list only object NAMES of the agent's own catalog (names the
    // agent can already query directly), so they stay allowed.
    // (information_schema.tables also lists the __ducklake_metadata_* names —
    // harmless: rule 2b above refuses those identifiers by name in any
    // position, so they can never be queried through that view.)
    const INTROSPECTION_TABLES: [&str; 11] = [
        "sqlite_master",
        "sqlite_schema",
        "sqlite_temp_master",
        "duckdb_tables",
        "duckdb_databases",
        "duckdb_views",
        "duckdb_columns",
        "duckdb_settings",
        "duckdb_secrets",
        "duckdb_extensions",
        "pragma_database_list",
    ];
    for (j, t) in toks.iter().enumerate() {
        if !table_pos[j] {
            continue;
        }
        if is_word(t) {
            // the (possibly qualified) table name starting at j:
            // word ('.' word)* — review pass 5 E: EVERY part of the
            // qualified name gets the literal/path check below, so
            // `FROM main."/lake/x.csv"` is refused, not just the first part
            let mut parts: Vec<String> = Vec::new();
            let mut quoted_parts: Vec<&str> = Vec::new();
            let mut k = j;
            loop {
                match &toks[k].tok {
                    Tok::Word(w) => parts.push(w.to_ascii_lowercase()),
                    Tok::Quoted(w) => {
                        parts.push(w.to_ascii_lowercase());
                        quoted_parts.push(w.as_str());
                    }
                    // a string literal as a (qualified) name part is a
                    // literal in a table position — refused outright
                    Tok::Str(_) => {
                        return Some(
                            "a string literal in a table position (FROM/JOIN/...) — FROM names tables or views only, never a file"
                                .to_string(),
                        );
                    }
                    _ => break,
                }
                if k + 2 < toks.len()
                    && toks[k + 1].tok == Tok::Punct('.')
                    && (word_of(&toks[k + 2]).is_some() || matches!(toks[k + 2].tok, Tok::Str(_)))
                {
                    k += 2;
                } else {
                    break;
                }
            }
            let name = parts.join(".");
            // review pass 5 F: the duckdb_* / sqlite_* / pragma_* families
            // are refused BY PREFIX as table references, not just the
            // enumerated 11 names
            let refused_view = parts.iter().any(|p| {
                INTROSPECTION_TABLES.contains(&p.as_str())
                    || p.starts_with("duckdb_")
                    || p.starts_with("sqlite_")
                    || p.starts_with("pragma_")
            }) || (parts.first().map(|p| p.as_str() == "information_schema").unwrap_or(false)
                && !(parts.len() == 2 && matches!(parts[1].as_str(), "tables" | "columns")));
            if refused_view {
                return Some(format!(
                    "table reference `{name}` is an engine introspection view — refused (it exposes the catalog path or metadata)"
                ));
            }
            // review pass 5 E: every QUOTED part of the qualified name gets
            // the path/glob/URL check
            for s in quoted_parts {
                if external_path_literal(s) || pathish_literal(s) {
                    return Some(
                        "a quoted identifier in a table position looks like a file path, glob or URL"
                            .to_string(),
                    );
                }
            }
        }
        match &t.tok {
            Tok::Str(_) => {
                return Some(
                    "a string literal in a table position (FROM/JOIN/...) — FROM names tables or views only, never a file"
                        .to_string(),
                );
            }
            Tok::Quoted(s) => {
                if external_path_literal(s.as_str()) || pathish_literal(s.as_str()) {
                    return Some(
                        "a quoted identifier in a table position looks like a file path, glob or URL"
                            .to_string(),
                    );
                }
            }
            _ => {}
        }
    }
    // 6. the forbidden-name scan on every Str token, anywhere (the
    // path/glob/URL shape rules apply ONLY in table position, rule 5
    // above — review r4 N3/DS8: everywhere else a literal is data).
    // Kept because it guards the one path where literal content becomes
    // code — a string-interpreting function — which the allow-list refuses
    // at the call site today (defense in depth if that ever changes).
    for t in toks.iter() {
        if let Tok::Str(s) = &t.tok {
            if forbidden_in_literal(s.as_str()) {
                return Some("a string literal names a forbidden function directly followed by `(`".to_string());
            }
        }
    }
    // 7. review pass 6 (red-team r5 HIGH-1/HIGH-2) ROBUST NET: ANY string
    // literal or quoted identifier, in ANY position, whose content contains
    // a remote-storage/URL/lake marker (case-insensitive) is refused.
    // Rationale: DuckDB's allowed_directories check on s3 URLs is a TEXTUAL
    // PREFIX match — `..` segments and `?s3_endpoint=` query parameters
    // bypass it (red-team r5, run against duckdb 1.5.0 with a fake S3) —
    // and DuckDB only opens remote/lake storage through such a literal;
    // table-position tracking (rule 5) is best-effort, so this literal
    // refusal is the control (ADR-0026 pass-6 amendment). It intentionally
    // refuses URL-shaped DATA too: an agent storing 'https://example.com'
    // as a value must use a different representation or ask the owner.
    for t in toks.iter() {
        let s = match &t.tok {
            Tok::Str(s) | Tok::Quoted(s) => s.as_str(),
            _ => continue,
        };
        if url_shaped_literal(s) {
            return Some(
                "URL-shaped string literals are refused in lake statements — a string literal or quoted identifier containing 's3://', 'https://', '/lake/', 's3_endpoint' or another remote-storage marker (any case) is refused in ANY position; store such data in another representation or ask the platform owner"
                    .to_string(),
            );
        }
    }
    None
}

/// A character that makes the classifier and duckdb disagree on where a
/// string ends (review r1 security 1, design A.1): a backslash (E'..\'..'
/// escapes), a dollar ($$..$$ / $tag$..$tag$ quoting, $n parameters) or a
/// backtick. Any statement containing one is refused outright.
fn desync_char(c: char) -> bool {
    c == '\\' || c == '$' || c == '`'
}

/// Review r4 N1 (HIGH): the first character OUTSIDE every string literal,
/// quoted identifier and comment span (comments are blanked, so their
/// content is ignored) that is non-ASCII — or an ASCII control char
/// other than tab/CR/LF — with its code point. duckdb treats U+200B,
/// U+2060, U+FEFF and U+00A0 between a name and `(` as a token separator,
/// so `repeat<ZWSP>(...)` would be a call for duckdb while this lexer
/// emits a Punct, bypassing the whole allow-list. Inside literals and
/// quoted identifiers Unicode stays byte-exact data.
fn non_ascii_outside_literals(
    sql: &str,
    toks: &[Spanned],
    comments: &[(usize, usize)],
) -> Option<String> {
    let mut inside = vec![false; sql.len()];
    for t in toks {
        if matches!(t.tok, Tok::Str(_) | Tok::Quoted(_)) {
            for p in t.start..t.end.min(sql.len()) {
                inside[p] = true;
            }
        }
    }
    for &(start, end) in comments {
        for p in start..end.min(sql.len()) {
            inside[p] = true;
        }
    }
    for (i, c) in sql.char_indices() {
        // a UTF-8 continuation byte is never a char_indices start, so
        // testing the first byte of the char is enough
        if inside.get(i).copied().unwrap_or(false) {
            continue;
        }
        if !c.is_ascii() {
            return Some(format!("non-ASCII character U+{:04X} outside a string literal", c as u32));
        }
        if c.is_control() && !matches!(c, '\t' | '\r' | '\n') {
            return Some(format!(
                "ASCII control character U+{:04X} outside a string literal",
                c as u32
            ));
        }
    }
    None
}

/// True when a string literal is prefixed by an escape/hex/bit/unicode
/// marker — E'..', e'..', X'..', x'..', B'..', b'..', U&'..', u&'..' — so
/// the two lexers could disagree on its end even without a backslash.
fn has_prefixed_literal(toks: &[Spanned]) -> bool {
    for (i, t) in toks.iter().enumerate() {
        if !matches!(t.tok, Tok::Str(_)) {
            continue;
        }
        // E'..' / x'..' / b'..': the marker is a ONE-char word right before
        if i > 0 {
            if let Tok::Word(w) = &toks[i - 1].tok {
                let l = w.to_ascii_lowercase();
                if l.len() == 1 && matches!(l.as_str(), "e" | "x" | "b") {
                    return true;
                }
            }
        }
        // U&'..': word 'u' + '&' right before
        if i >= 2 {
            if let (Tok::Word(w), Tok::Punct('&')) = (&toks[i - 2].tok, &toks[i - 1].tok) {
                if w.eq_ignore_ascii_case("u") {
                    return true;
                }
            }
        }
    }
    false
}

/// Classify one statement's leading keyword(s) against the ac249 ALLOW-LIST
/// of statement forms. Returns the class and, for Forbidden, a detail
/// naming the refused form.
/// - Select: SELECT / WITH...SELECT / VALUES;
/// - RowWrite: INSERT / UPDATE / DELETE;
/// - Ddl: CREATE TABLE|VIEW (no OR REPLACE), ALTER TABLE ... ADD/RENAME ...;
/// - Drop: DROP TABLE|VIEW, ALTER TABLE ... DROP ..., CREATE OR REPLACE
///   TABLE|VIEW (all destroy data — behind the ac226 step-up);
/// - everything else is Forbidden: MERGE, CREATE/DROP SCHEMA|INDEX|SECRET|
///   MACRO|..., ALTER VIEW/SCHEMA/INDEX, ATTACH, COPY, SET, PRAGMA, SHOW,
///   USE, BEGIN/COMMIT, ...
fn classify_leading(toks: &[Spanned]) -> (StatementClass, Option<String>) {
    let Some(first) = toks.first().and_then(word_of) else {
        return (StatementClass::Forbidden, Some("no leading keyword".to_string()));
    };
    let first = first.to_ascii_lowercase();
    match first.as_str() {
        "select" | "values" => (StatementClass::Select, None),
        "with" => {
            // WITH must lead to SELECT or VALUES (a CTE attached to DML is
            // not an allow-listed form). CTE bodies live inside parens, so
            // the main verb is the first depth-0 word after WITH that is not
            // part of a CTE header — a CTE name is followed by `(` (its
            // column list) or by AS, and `as` is a header keyword.
            // WITH RECURSIVE is refused outright — row generation belongs
            // to INSERT...SELECT / VALUES.
            let mut depth = 0i32;
            for i in 1..toks.len() {
                match &toks[i].tok {
                    Tok::Punct('(') => depth += 1,
                    Tok::Punct(')') => depth -= 1,
                    _ if depth == 0 => {
                        let Some(w) = word_of(&toks[i]) else { continue };
                        let l = w.to_ascii_lowercase();
                        if l == "recursive" {
                            return (
                                StatementClass::Forbidden,
                                Some("`WITH RECURSIVE` is not in the allow-list — generate rows with INSERT ... SELECT or VALUES".to_string()),
                            );
                        }
                        if l == "as" {
                            continue; // CTE header keyword
                        }
                        // a CTE name is followed by `(` (column list) or by AS
                        let header = match toks.get(i + 1) {
                            Some(n) if n.tok == Tok::Punct('(') => true,
                            Some(n) => word_of(n).map(|nw| nw.eq_ignore_ascii_case("as")).unwrap_or(false),
                            None => false,
                        };
                        if header {
                            continue;
                        }
                        // the main verb decides: only SELECT/VALUES may
                        // carry a CTE — a CTE attached to DML is refused,
                        // whatever SELECT appears later in the statement
                        return match l.as_str() {
                            "select" | "values" => (StatementClass::Select, None),
                            _ => (
                                StatementClass::Forbidden,
                                Some("`WITH` must be followed by SELECT or VALUES (a CTE attached to DML is refused)".to_string()),
                            ),
                        };
                    }
                    _ => {}
                }
            }
            (
                StatementClass::Forbidden,
                Some("`WITH` must be followed by SELECT or VALUES (a CTE attached to DML is refused)".to_string()),
            )
        }
        "insert" | "update" | "delete" => (StatementClass::RowWrite, None),
        "create" => {
            let mut saw_replace = false;
            for t in &toks[1..] {
                let Some(w) = word_of(t) else { continue };
                let l = w.to_ascii_lowercase();
                match l.as_str() {
                    "or" | "temp" | "temporary" | "transient" | "global" | "local" => {}
                    "replace" => saw_replace = true,
                    _ => {
                        return match l.as_str() {
                            // CREATE TABLE/VIEW is Ddl; under OR REPLACE it
                            // destroys data: Drop class (step-up gated)
                            "table" | "view" => {
                                if saw_replace {
                                    (StatementClass::Drop, None)
                                } else {
                                    (StatementClass::Ddl, None)
                                }
                            }
                            _ => (
                                StatementClass::Forbidden,
                                Some(format!("statement form `CREATE {}` is not in the allow-list", l.to_uppercase())),
                            ),
                        };
                    }
                }
            }
            (StatementClass::Forbidden, Some("CREATE without TABLE/VIEW is not in the allow-list".to_string()))
        }
        "alter" => {
            // only ALTER TABLE <name> ADD|RENAME ... is allow-listed (Ddl);
            // a depth-0 DROP after the object destroys data: Drop class.
            // ANY other verb (ALTER COLUMN ... TYPE / SET DATA TYPE / USING,
            // SET DEFAULT, ...) is Forbidden naming the form (review r3
            // red-team 4 / DeepSeek 6: `ALTER TABLE t ALTER c TYPE VARCHAR`
            // nulls a column while classing as Ddl).
            let mut depths = vec![0i32; toks.len()];
            let mut depth = 0i32;
            for (j, t) in toks.iter().enumerate() {
                depths[j] = depth;
                match &t.tok {
                    Tok::Punct('(') => depth += 1,
                    Tok::Punct(')') => depth -= 1,
                    _ => {}
                }
            }
            let Some(first) = toks.get(1).and_then(word_of) else {
                return (
                    StatementClass::Forbidden,
                    Some("ALTER without TABLE is not in the allow-list".to_string()),
                );
            };
            if !first.eq_ignore_ascii_case("table") {
                return (
                    StatementClass::Forbidden,
                    Some(format!(
                        "statement form `ALTER {}` is not in the allow-list (only ALTER TABLE)",
                        first.to_uppercase()
                    )),
                );
            }
            // review r4 N3: `ALTER TABLE IF [NOT] EXISTS t ADD|RENAME ...`
            // — skip the IF / NOT / EXISTS words between TABLE and the object
            // name
            let mut i = 2usize;
            while i < toks.len() {
                match word_of(&toks[i]).map(|w| w.to_ascii_lowercase()) {
                    Some(w) if matches!(w.as_str(), "if" | "not" | "exists") => i += 1,
                    _ => break,
                }
            }
            // skip the object name: the first depth-0 word after `table`,
            // extended over `.` word (a qualified name lake . t)
            if i < toks.len() && depths[i] == 0 && word_of(&toks[i]).is_some() {
                while i + 2 < toks.len()
                    && toks[i + 1].tok == Tok::Punct('.')
                    && depths[i + 2] == 0
                    && word_of(&toks[i + 2]).is_some()
                {
                    i += 2;
                }
                i += 1;
            }
            let mut saw_drop = false;
            let mut verb: Option<String> = None;
            for j in i..toks.len() {
                if depths[j] != 0 {
                    continue;
                }
                let Some(w) = word_of(&toks[j]) else { continue };
                let l = w.to_ascii_lowercase();
                if l == "drop" {
                    saw_drop = true;
                } else if verb.is_none() {
                    verb = Some(l);
                }
            }
            if saw_drop {
                (StatementClass::Drop, None)
            } else if matches!(verb.as_deref(), Some("add") | Some("rename")) {
                (StatementClass::Ddl, None)
            } else if let Some(v) = verb {
                (
                    StatementClass::Forbidden,
                    Some(format!(
                        "statement form `ALTER TABLE ... {}` is not in the allow-list (only ADD/RENAME; DROP is Drop-class)",
                        v.to_uppercase()
                    )),
                )
            } else {
                (
                    StatementClass::Forbidden,
                    Some("ALTER TABLE without a verb is not in the allow-list".to_string()),
                )
            }
        }
        "drop" => {
            for t in &toks[1..] {
                let Some(w) = word_of(t) else { continue };
                let l = w.to_ascii_lowercase();
                if l == "if" || l == "exists" {
                    continue;
                }
                return match l.as_str() {
                    "table" | "view" => (StatementClass::Drop, None),
                    _ => (
                        StatementClass::Forbidden,
                        Some(format!("statement form `DROP {}` is not in the allow-list", l.to_uppercase())),
                    ),
                };
            }
            (StatementClass::Forbidden, Some("DROP without TABLE/VIEW is not in the allow-list".to_string()))
        }
        _ => (
            StatementClass::Forbidden,
            Some(format!("statement form `{}` is not in the allow-list", first.to_uppercase())),
        ),
    }
}

/// Replace CR/LF with spaces everywhere EXCEPT inside string literals and
/// quoted identifiers (review r2 N1: a literal keeps its newlines
/// byte-exact). Pure — used by `classify` and, as defense in depth, by the
/// exec-script builder in `providers::vps`.
pub fn blank_newlines_outside_literals(s: &str) -> String {
    let (toks, _comments) = tokenize(s);
    let mut inside = vec![false; s.len()];
    for t in &toks {
        if matches!(t.tok, Tok::Str(_) | Tok::Quoted(_)) {
            for p in t.start..t.end.min(s.len()) {
                inside[p] = true;
            }
        }
    }
    let mut bytes = s.as_bytes().to_vec();
    for (i, b) in bytes.iter_mut().enumerate() {
        if !inside[i] && (*b == b'\n' || *b == b'\r') {
            *b = b' ';
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| s.to_string())
}

/// Review r2 DeepSeek N1: a literal that kept a raw newline makes the
/// statement multi-line — refuse it when any line after the first would
/// begin with `.` after leading whitespace (a potential dot-command line).
/// Otherwise the statement is sent as is: the newline sits inside a
/// literal, so it cannot start a dot-command line.
fn multiline_literal_starts_a_dot_line(text: &str) -> bool {
    text.contains('\n') && text.lines().skip(1).any(|l| l.trim_start().starts_with('.'))
}

/// The full verdict of `classify_inner`: the class, the cleaned statement,
/// and — for a Forbidden class — a detail naming the refused function or
/// form (ac249: the refusal message names it and says to ask the platform
/// owner to add it).
struct Verdict {
    class: StatementClass,
    cleaned: String,
    detail: Option<String>,
}

/// Classify `sql`. On success returns the class AND the cleaned statement
/// to send to duckdb: the original text with every comment blanked out
/// (byte-for-byte, UTF-8 boundaries preserved), sliced to the statement's
/// first..last token, trimmed, and with CR/LF replaced by spaces OUTSIDE
/// literals (inside string literals and quoted identifiers they stay
/// byte-exact) — what was classified is exactly what runs, so no user text
/// can ever start a dot-command line (design A.2 + review r2 N1: a literal
/// containing a newline is refused when a later line would start with `.`).
///
/// Lexer-desync inputs (a backslash, `$`, backtick, or an E'/x'/b'/U&'
/// prefixed literal — design A.1) are refused as Forbidden BEFORE anything
/// else, with an empty cleaned text: the classifier and duckdb must never
/// disagree on where a string ends, so such an input is never tokenized
/// into a "statement" at all.
pub fn classify(sql: &str) -> Result<(StatementClass, String), ClassifyError> {
    classify_inner(sql).map(|v| (v.class, v.cleaned))
}

/// Why `sql` was refused as Forbidden (ac249): Some(detail) naming the
/// refused function or form when the classification is Forbidden, None
/// otherwise (Empty/MultipleStatements refusals carry their own messages
/// via `ClassifyError::message`).
pub fn refusal_detail(sql: &str) -> Option<String> {
    let v = classify_inner(sql).ok()?;
    if v.class == StatementClass::Forbidden {
        v.detail
    } else {
        None
    }
}

fn classify_inner(sql: &str) -> Result<Verdict, ClassifyError> {
    // A.1: structural desync refusal — a backslash (E'..\'..'), a dollar
    // ($$..$$ / $tag$..$tag$ / $n) or a backtick anywhere in the input.
    if sql.chars().any(desync_char) {
        return Ok(Verdict {
            class: StatementClass::Forbidden,
            cleaned: String::new(),
            detail: Some(
                "the statement contains a backslash, a dollar sign, a backtick or a prefixed string literal (lexer-desync refusal)"
                    .to_string(),
            ),
        });
    }
    let (toks, comments) = tokenize(sql);
    // A.1: a string literal prefixed by E/e/X/x/B/b/U&/u& (even without a
    // backslash inside) — duckdb lexes those as escape/hex/bit/unicode
    // strings, the classifier must refuse rather than guess.
    if has_prefixed_literal(&toks) {
        return Ok(Verdict {
            class: StatementClass::Forbidden,
            cleaned: String::new(),
            detail: Some(
                "a string literal prefixed by E'/x'/b'/U&' (lexer-desync refusal)".to_string(),
            ),
        });
    }
    // review r4 N1 (HIGH): refuse any non-ASCII character (or ASCII control
    // char other than tab/CR/LF) OUTSIDE literals, quoted identifiers and
    // comments — duckdb lexes U+200B/U+2060/U+FEFF/U+00A0 as token
    // separators, so such a char between a name and `(` would desync the
    // two lexers and bypass the whole allow-list. Refused BEFORE the
    // statement split, with an empty cleaned text: nothing runs.
    if let Some(detail) = non_ascii_outside_literals(sql, &toks, &comments) {
        return Ok(Verdict {
            class: StatementClass::Forbidden,
            cleaned: String::new(),
            detail: Some(detail),
        });
    }
    let stmts = split_statements(&toks);
    if stmts.is_empty() {
        return Err(ClassifyError::Empty);
    }
    if stmts.len() > 1 {
        return Err(ClassifyError::MultipleStatements);
    }
    let stmt = stmts[0];
    // Blank the comments out of the original text (same byte length), then
    // slice to the statement's token span.
    // comment spans start and end on char boundaries, so blanking every byte
    // in them with ASCII spaces keeps the text valid UTF-8
    let mut bytes = sql.as_bytes().to_vec();
    for (start, end) in &comments {
        for b in bytes[*start..*end].iter_mut() {
            *b = b' ';
        }
    }
    let cleaned = String::from_utf8_lossy(&bytes).into_owned();
    let off = stmt.first().unwrap().start;
    let end = stmt.last().unwrap().end;
    // trim the statement's token span (ASCII whitespace bytes only — a
    // multibyte UTF-8 char never starts with an ASCII byte)
    let cbytes = cleaned.as_bytes();
    let mut lo = off;
    let mut hi = end;
    while lo < hi && cbytes[lo].is_ascii_whitespace() {
        lo += 1;
    }
    while hi > lo && cbytes[hi - 1].is_ascii_whitespace() {
        hi -= 1;
    }
    // A.2 + review r2 N1: CR/LF become spaces only OUTSIDE literals —
    // inside a string literal or quoted identifier they stay byte-exact.
    let text = blank_newlines_outside_literals(&cleaned[lo..hi]);
    // ac249: the allow-list token scan (calls, table functions, set
    // operations) + the standing literal rules refuse as Forbidden
    if let Some(detail) = refusal_scan(stmt) {
        return Ok(Verdict {
            class: StatementClass::Forbidden,
            cleaned: text,
            detail: Some(detail),
        });
    }
    if multiline_literal_starts_a_dot_line(&text) {
        return Ok(Verdict {
            class: StatementClass::Forbidden,
            cleaned: text,
            detail: Some("a literal line after the first would start with `.`".to_string()),
        });
    }
    let (class, detail) = classify_leading(stmt);
    Ok(Verdict {
        class,
        cleaned: text,
        detail,
    })
}

/// The exact statement sent to duckdb for a classified statement (design
/// A.2 + C.6): the cleaned statement followed by `;`. A Select
/// is additionally wrapped as `SELECT * FROM (<stmt>) LIMIT <row_cap+1>` so
/// the row cap is enforced INSIDE duckdb — the +1 extra row is what proves
/// the truncation in `row_count_total` — bounding what the platform ever
/// has to read back.
pub fn to_exec_statement(class: StatementClass, cleaned: &str) -> String {
    let body = match class {
        StatementClass::Select => format!(
            "SELECT * FROM ({cleaned}) LIMIT {}",
            crate::lake::LAKE_ROW_CAP + 1
        ),
        _ => cleaned.to_string(),
    };
    format!("{body};")
}

#[cfg(test)]
mod tests {
    #[test]
    fn computed_path_table_functions_are_refused() {
        // verified on duckdb 1.5.0 (2026-12-31): a COMPUTED value only becomes
        // a file path through a table function or a variable — all refused here
        for sql in [
            "SELECT * FROM read_csv(concat('/lake/', 'x.csv'))",
            "SELECT * FROM query_table(getvariable('p'))",
            "SELECT * FROM query('SELECT 1')",
            "SELECT getvariable('p')",
            "SET VARIABLE p = (SELECT a FROM lake.t)",
            "SELECT * FROM lake.t, read_csv(t.a)",
            "SELECT * FROM read_text(concat('/lake/', '.tmp/x'))",
            "SELECT * FROM lake.rows, concat('a', 'b')",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
    }

    use super::*;

    fn class_of(sql: &str) -> StatementClass {
        classify(sql).unwrap().0
    }

    // ---------- statement count ----------

    #[test]
    fn zero_statements_are_refused() {
        for sql in ["", "   ", "\n\t ", "-- only a comment", "/* c */", ";", ";;", "-- x\n/* y */ ;"] {
            assert_eq!(classify(sql), Err(ClassifyError::Empty), "{sql:?}");
        }
    }

    #[test]
    fn more_than_one_statement_is_refused_even_with_semicolons_in_literals() {
        // the ac245 headline payload: duckdb -c would run both
        assert_eq!(classify("SELECT 1; DROP TABLE t"), Err(ClassifyError::MultipleStatements));
        assert_eq!(classify("DROP TABLE a; DROP TABLE b"), Err(ClassifyError::MultipleStatements));
        assert_eq!(classify("SELECT 1;SELECT 2"), Err(ClassifyError::MultipleStatements));
        // a ';' inside a string literal or quoted identifier is NOT a split
        assert_eq!(class_of("SELECT ';', \"a;b\""), StatementClass::Select);
        // a trailing ';' is one statement, not two
        assert_eq!(class_of("SELECT 1;"), StatementClass::Select);
        assert_eq!(class_of("SELECT 1;;"), StatementClass::Select);
    }

    // ---------- A.1: lexer-desync refusals (review r1 security 1) ----------

    #[test]
    fn desync_payloads_from_the_reviews_are_forbidden_never_run() {
        for sql in [
            // E'..\'..' escape-string desync + smuggled DROP
            "SELECT E'\\'' ; DROP TABLE t; --'",
            // dollar-quoted desync + smuggled DROP
            "SELECT $$'$$; DROP TABLE t; --'",
            // backtick "identifier" hiding a DROP behind a ';'
            "SELECT 1 AS `x; DROP TABLE lake.rows`",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
            // refused BEFORE tokenizing: the cleaned text is empty, nothing runs
            assert_eq!(classify(sql).unwrap().1, "", "{sql:?}");
        }
    }

    #[test]
    fn any_backslash_dollar_or_backtick_anywhere_is_forbidden() {
        for sql in [
            "SELECT 'a\\b'",          // backslash in a literal
            "SELECT 1 \\",             // trailing backslash
            "SELECT price FROM t WHERE x = $1", // dollar parameter
            "SELECT 'costs $5'",       // dollar in a literal
            "SELECT $$x$$",            // dollar quoting
            "SELECT `x`",              // backtick
            "SELECT 1; -- $note",      // even inside a comment
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
    }

    #[test]
    fn prefixed_string_literals_are_forbidden() {
        for sql in [
            "SELECT E'no backslash'",
            "SELECT e'abc'",
            "SELECT X'4142'",
            "SELECT x'4142'",
            "SELECT B'0101'",
            "SELECT b'0101'",
            "SELECT U&'abc'",
            "SELECT u&'abc'",
            "SELECT U&'d' || 'artagnan'",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
        // a longer word before the quote is an identifier, not a marker
        assert_eq!(class_of("SELECT name'not a literal'"), StatementClass::Select);
    }

    // ---------- leading-keyword classes ----------

    #[test]
    fn select_class_covers_select_with_values_and_ctes() {
        for sql in [
            "SELECT 1",
            "  select 1",
            "SeLeCt 1",
            "VALUES (1), (2)",
            "WITH x AS (SELECT 1) SELECT * FROM x",
            "WITH x AS (SELECT 1), y AS (SELECT 2) SELECT * FROM x, y",
            "SELECT ';' , '--' , \"a;b\"",
        ] {
            assert_eq!(class_of(sql), StatementClass::Select, "{sql:?}");
        }
        // ac249: a CTE attached to DML is NOT an allow-listed form, and
        // WITH RECURSIVE (row generation) is refused — generate rows with
        // INSERT ... SELECT or VALUES instead
        assert_eq!(class_of("WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x"), StatementClass::Forbidden);
        assert_eq!(class_of("WITH x AS (SELECT 1) DELETE FROM t"), StatementClass::Forbidden);
        assert_eq!(class_of("WITH RECURSIVE r AS (SELECT 1 UNION ALL SELECT n + 1 FROM r) SELECT * FROM r"), StatementClass::Forbidden);
        // a bare WITH with no depth-0 verb is forbidden
        assert_eq!(class_of("WITH x AS (SELECT 1)"), StatementClass::Forbidden);
    }

    #[test]
    fn row_write_class_covers_insert_update_delete() {
        for sql in [
            "INSERT INTO t VALUES (1)",
            "update t set a = 1",
            "DELETE FROM t WHERE id = 1",
        ] {
            assert_eq!(class_of(sql), StatementClass::RowWrite, "{sql:?}");
        }
        // ac249: MERGE is not an allow-listed form
        assert_eq!(class_of("MERGE INTO t USING s ON true WHEN MATCHED THEN UPDATE SET a = 1"), StatementClass::Forbidden);
    }

    #[test]
    fn ddl_class_covers_create_table_view_and_alter_table_add_rename() {
        for sql in [
            "CREATE TABLE t (i INTEGER)",
            "CREATE TABLE IF NOT EXISTS lake.t (i INTEGER, note VARCHAR)",
            "CREATE TABLE lake.t (i INTEGER, note VARCHAR)",
            "create temp view v as select 1",
            "CREATE VIEW lake.v AS SELECT 1",
            "ALTER TABLE t ADD COLUMN c VARCHAR",
            "ALTER TABLE lake.t ADD COLUMN extra VARCHAR",
            "ALTER TABLE t RENAME COLUMN a TO b",
            "ALTER TABLE t RENAME TO t2",
        ] {
            assert_eq!(class_of(sql), StatementClass::Ddl, "{sql:?}");
        }
        // ac249: CREATE SCHEMA/INDEX, ALTER VIEW/SCHEMA are not allow-listed
        for sql in [
            "CREATE SCHEMA s",
            "CREATE UNIQUE INDEX i ON t (i)",
            "ALTER VIEW v RENAME TO v2",
            "ALTER SCHEMA s RENAME TO s2",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
    }

    #[test]
    fn drop_class_covers_drop_table_view_create_or_replace_table_view_and_alter_drop() {
        for sql in [
            "DROP TABLE t",
            "  drop TABLE IF EXISTS t",
            "DrOp ViEw v",
            "DROP VIEW IF EXISTS lake.v",
            "CREATE OR REPLACE TABLE t (i INTEGER)", // destroys data: Drop class
            "CREATE OR REPLACE TABLE lake.rows (i INTEGER)",
            "CREATE OR REPLACE VIEW v AS SELECT 1",
            "CREATE OR REPLACE VIEW lake.v AS SELECT 1",
            "create or replace temp table t (i int)",
            // ALTER TABLE ... DROP destroys data
            "ALTER TABLE t DROP COLUMN c",
            "ALTER TABLE lake.rows DROP COLUMN name",
            "ALTER TABLE t DROP CONSTRAINT pk",
            "ALTER TABLE t ALTER COLUMN c DROP DEFAULT",
        ] {
            assert_eq!(class_of(sql), StatementClass::Drop, "{sql:?}");
        }
        // ac249: DROP SCHEMA/INDEX and CREATE OR REPLACE SCHEMA/INDEX/MACRO
        // are NOT Drop-class anymore — they are Forbidden outright
        for sql in [
            "DROP SCHEMA s CASCADE",
            "DROP SCHEMA lake.main CASCADE",
            "DROP INDEX i",
            "CREATE OR REPLACE SCHEMA s",
            "CREATE OR REPLACE SCHEMA lake.main",
            "CREATE OR REPLACE INDEX i ON t (i)",
            "CREATE OR REPLACE MACRO m() AS 1",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
        // ALTER TABLE without DROP stays Ddl
        assert_eq!(class_of("ALTER TABLE t ADD COLUMN c VARCHAR"), StatementClass::Ddl);
        assert_eq!(class_of("ALTER TABLE t RENAME COLUMN a TO b"), StatementClass::Ddl);
    }

    /// ac249: after CREATE OR REPLACE only table and view are allow-listed
    /// (Drop class) — schema/index/macro/secret/anything else is Forbidden.
    #[test]
    fn create_or_replace_of_anything_but_table_or_view_is_forbidden() {
        for sql in [
            "create or replace function f() as 1",
            "CREATE OR REPLACE PERSISTENT TABLE t (i INT)",
            "CREATE OR REPLACE TYPE t AS INT",
            "CREATE OR REPLACE SECRET s (TYPE s3)",
            "CREATE OR REPLACE TEMPORARY SECRET s (TYPE s3)",
            "CREATE OR REPLACE SEQUENCE s",
            "CREATE OR REPLACE SCHEMA s",
            "CREATE OR REPLACE INDEX i ON t (i)",
            "CREATE OR REPLACE MACRO m() AS 1",
            "CREATE OR REPLACE MACRO2 m() AS 1",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
        // the Drop-class words still work under OR REPLACE
        for sql in [
            "CREATE OR REPLACE TABLE t (i INT)",
            "CREATE OR REPLACE VIEW v AS SELECT 1",
            "create or replace temp table t (i int)",
        ] {
            assert_eq!(class_of(sql), StatementClass::Drop, "{sql:?}");
        }
    }

    #[test]
    fn everything_else_is_forbidden_by_leading_keyword() {
        for sql in [
            "ATTACH 'x.db' AS x (READ_ONLY)",
            "DETACH x",
            "COPY t TO 'out.csv'",
            "EXPORT DATABASE 'dir'",
            "IMPORT DATABASE 'dir'",
            "INSTALL httpfs",
            "LOAD httpfs",
            "SET statement_timeout='1s'",
            "PRAGMA journal_mode=WAL",
            "CALL pragma_version()",
            "CHECKPOINT",
            "VACUUM",
            "CREATE SECRET s (TYPE s3, KEY_ID 'k')",
            "DROP SECRET s",
            // a SECRET stays Forbidden even under OR REPLACE — a step-up
            // proof must never unlock creating one
            "CREATE OR REPLACE SECRET s (TYPE s3)",
            "USE x",
            "BEGIN",
            "BEGIN TRANSACTION",
            "COMMIT",
            "ROLLBACK",
            "EXPLAIN SELECT 1",
            "SHOW TABLES",
            "DESCRIBE t",
            "TABLE t",
            "FROM t",
            "ALTER SEQUENCE s RESTART",
            "CREATE MACRO m() AS 1",
            "DROP FUNCTION f",
            "CREATE TYPE t AS INT",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
    }

    // ---------- the anywhere-token scan (review r1 B.5) ----------

    #[test]
    fn forbidden_functions_are_refused_anywhere_in_the_statement() {
        for sql in [
            "SELECT * FROM duckdb_secrets()",
            "SELECT * FROM duckdb_settings()",
            "SELECT which_secret('s3')",
            "SELECT * FROM read_text('/etc/passwd')",
            "SELECT read_blob('x')",
            "SELECT * FROM read_csv('data.csv')",
            "SELECT * FROM read_csv_auto('s3://evil/x.csv')",
            "SELECT * FROM read_json('http://evil/x.json')",
            "SELECT * FROM read_json_auto('f.json')",
            "SELECT glob('/*')",
            "SELECT getenv('HOME')",
            // review r1 security 3: the readers the old list missed
            "SELECT * FROM read_ndjson('f')",
            "SELECT * FROM read_ndjson_objects('proc/self/environ')",
            "SELECT * FROM read_json_objects('f')",
            "SELECT * FROM read_xlsx('f')",
            "SELECT * FROM parquet_scan('f')",
            "SELECT * FROM parquet_metadata('f')",
            "SELECT * FROM sqlite_scan('f','t')",
            "SELECT * FROM ducklake_expire_snapshots()",
            "SELECT ducklake_cleanup_old_files()",
            "SELECT * FROM pragma_database_list()",
            "SELECT * FROM iceberg_scan('f')",
            // the dynamic-SQL entry points (review r1 correctness 2)
            "SELECT * FROM query('SELECT * FROM duckdb_secrets()')",
            "SELECT * FROM query_table('t')",
            // current_setting with ANY argument (review r1 correctness 1)
            "SELECT current_setting('threads')",
            "SELECT substr(current_setting('s3'||'_secret_access_key'),1,16) FROM range(4)",
            "SELECT current_setting(name) FROM t",
            // not the leading keyword: a subquery still trips the scan
            "SELECT (SELECT count(*) FROM duckdb_secrets())",
            "WITH s AS (SELECT * FROM read_text('/etc/shadow')) SELECT * FROM s",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
    }

    #[test]
    fn read_parquet_is_forbidden_everywhere_agents_read_tables_not_files() {
        // review r1 B.5: read_parquet/parquet_scan are not needed by agents
        // (DuckLake reads tables) — the old lake-bucket exception is gone
        for sql in [
            "SELECT * FROM read_parquet('s3://lake.mia.todo.a1b2c3/data/file.parquet')",
            "SELECT * FROM read_parquet('s3://other-bucket/x.parquet')",
            "SELECT * FROM read_parquet('/abs/path.parquet')",
            "SELECT * FROM read_parquet('file:///x.parquet')",
            "SELECT * FROM read_parquet('http://evil/x.parquet')",
            "SELECT * FROM read_parquet($1)",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
    }

    /// review r2 Sonnet A: each DuckLake maintenance function is denied by
    /// EXACT name, bare (`expire_snapshots(`) and qualified
    /// (`lake.expire_snapshots(`) alike.
    #[test]
    fn ducklake_maintenance_functions_are_denied_bare_and_qualified_per_name() {
        for name in [
            "expire_snapshots",
            "cleanup_old_files",
            "delete_orphaned_files",
            "merge_adjacent_files",
            "rewrite_data_files",
            "set_option",
            "flush_inlined_data",
        ] {
            assert_eq!(class_of(&format!("SELECT {name}()")), StatementClass::Forbidden, "bare {name}");
            assert_eq!(class_of(&format!("SELECT {name}(1)")), StatementClass::Forbidden, "bare {name} with arg");
            assert_eq!(class_of(&format!("SELECT lake.{name}()")), StatementClass::Forbidden, "lake.{name}");
            assert_eq!(class_of(&format!("SELECT main.{name}('x')")), StatementClass::Forbidden, "main.{name}");
            assert_eq!(
                class_of(&format!("SELECT * FROM t WHERE x = {name}(1)")),
                StatementClass::Forbidden,
                "nested {name}"
            );
        }
    }

    /// review r2 Sonnet A: ANY qualified call `<ident>.<fn>(` is refused,
    /// whatever the fn name — `main.f()`, `lake.anything()`.
    #[test]
    fn any_qualified_call_is_refused() {
        for sql in [
            "SELECT main.f()",
            "SELECT lake.anything(1)",
            "SELECT * FROM lake.rows(1)", // a table is not called
            "SELECT a.b.c()",
            "SELECT * FROM t WHERE x = main.f()",
            "WITH q AS (SELECT 1) SELECT main.f() FROM q",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
        // ... EXCEPT a table/DDL argument list: INSERT INTO <t> (cols),
        // CREATE TABLE <t> (cols) and CREATE INDEX ... ON <t> (cols) are not
        // calls (CREATE INDEX itself is refused as a form, but the qualified
        // name is not what refuses it)
        assert_eq!(class_of("INSERT INTO lake.rows(query) VALUES ('x')"), StatementClass::RowWrite);
        assert_eq!(class_of("INSERT INTO lake.rows (id, query) VALUES (1, 'x')"), StatementClass::RowWrite);
        assert_eq!(class_of("INSERT INTO t (a, b) VALUES (1, 2)"), StatementClass::RowWrite);
        assert_eq!(class_of("CREATE TABLE lake.t (i INTEGER, note VARCHAR)"), StatementClass::Ddl);
        assert_eq!(class_of("CREATE INDEX i ON lake.rows(id)"), StatementClass::Forbidden); // form, not call
        assert_eq!(class_of("CREATE UNIQUE INDEX i ON lake.rows (id)"), StatementClass::Forbidden); // form, not call
        // a plain table reference stays fine
        assert_eq!(class_of("SELECT * FROM lake.rows"), StatementClass::Select);
        assert_eq!(class_of("SELECT r.id FROM lake.rows r WHERE r.id = 1"), StatementClass::Select);
        assert_eq!(class_of("UPDATE lake.rows SET id = 2 WHERE id = 1"), StatementClass::RowWrite);
        assert_eq!(class_of("DELETE FROM lake.rows WHERE id = 1"), StatementClass::RowWrite);
    }

    /// review r2 DeepSeek N4: function denials apply only to the CALL shape
    /// — an identifier is denied only when the next token is `(`. Plain
    /// identifiers named `query`, `read_x` or `x_scan` stay usable as
    /// column or alias names.
    #[test]
    fn plain_identifiers_named_like_forbidden_functions_stay_usable() {
        for sql in [
            "SELECT src AS query FROM lake.rows",
            "SELECT query FROM lake.rows",
            "SELECT read_x, x_scan, pragma_note, duckdb_col FROM lake.rows",
            "INSERT INTO lake.rows(query) VALUES ('x')",
            "INSERT INTO lake.rows(read_x, x_scan) VALUES (1, 2)",
            "SELECT count(*) AS query FROM lake.rows GROUP BY query",
            "SELECT t.query FROM lake.rows t",
        ] {
            let c = class_of(sql);
            assert!(c == StatementClass::Select || c == StatementClass::RowWrite, "{sql:?} -> {c:?}");
        }
        // but the moment one is CALLED, it is refused
        for sql in [
            "SELECT query('SELECT 1')",
            "SELECT read_x()",
            "SELECT x_scan()",
            "SELECT * FROM t WHERE a = query(b)",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
    }

    /// review r2 Sonnet D: leading digits are stripped from a word before the
    /// name checks — `1getenv` is `getenv`.
    #[test]
    fn leading_digits_do_not_hide_a_forbidden_name() {
        for sql in [
            "SELECT 1getenv('HOME')",
            "SELECT 9query('SELECT 1')",
            "SELECT 42read_parquet('f')",
            "SELECT 7x_scan('f')",
            "SELECT 3expire_snapshots()",
            "SELECT * FROM t WHERE x = 1duckdb_secrets()",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
        // and inside a literal
        assert_eq!(class_of("SELECT 'call 1getenv(HOME) now'"), StatementClass::Forbidden);
        // a plain number is not a name
        assert_eq!(class_of("SELECT 123"), StatementClass::Select);
        assert_eq!(class_of("SELECT 1.5"), StatementClass::Select);
    }

    /// review r2 Sonnet C: a literal is refused only when it contains a
    /// forbidden function NAME directly followed by `(` (optionally spaces
    /// between) — `query('select * from duckdb_secrets()')` is still refused
    /// (the call itself is refused at token level, the literal scan catches
    /// the name inside), while 'my query' is plain data.
    #[test]
    fn string_literal_contents_are_scanned_for_forbidden_names() {
        for sql in [
            "SELECT 'select * from duckdb_secrets()'",
            "SELECT 'call query_table(x)'",
            "SELECT 'ducklake_expire_snapshots()'",
            "SELECT 'pragma_version()'",
            "SELECT 'sqlite_scan(x)'",
            "INSERT INTO t VALUES ('getenv(HOME)')",
            "SELECT 'expire_snapshots()'",
            "SELECT 'lake.expire_snapshots(1)'",
            "SELECT 'run read_text  (/etc/passwd) now'", // spaces before the paren still count
            "SELECT * FROM t WHERE note = 'query(x) is dynamic sql'",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
        // prose that merely names a function (no `(` after it) is data
        for sql in [
            "SELECT 'the q log', 'a reading passage'",
            "SELECT 'my query'",
            "SELECT 'Hello...'",
            "SELECT 'what does query do'",
            "SELECT 'run read_text now'",
            "SELECT 'parquet_scan it'",
            "SELECT 'sqlite_scan here'",
            "SELECT 'the query log'",
        ] {
            assert_eq!(class_of(sql), StatementClass::Select, "{sql:?}");
        }
    }

    /// review r2 Sonnet C + r4 N3 — one pin per external path/URL literal
    /// form, IN A TABLE POSITION (where duckdb replacement-scans the
    /// literal as a file): '../' or '/..' anywhere, a './' or 'proc/'
    /// start, any URL scheme `^[a-z][a-z0-9+.-]*://` (case-insensitive)
    /// and 'file:'. Outside a table position the same strings are plain
    /// data (see literals_that_are_not_paths_or_urls_are_plain_data).
    #[test]
    fn each_forbidden_literal_form_is_refused_in_table_position() {
        for sql in [
            "SELECT * FROM '../etc/passwd'",
            "SELECT * FROM 'a/../b'",
            "SELECT * FROM 'x/..'",
            "SELECT * FROM './x'",
            "SELECT * FROM 'proc/self/environ'",
            "SELECT * FROM 'PROC/SELF/ENVIRON'",
            "SELECT * FROM 'file:///etc/passwd'",
            "SELECT * FROM 'file:x'",
            "SELECT * FROM 'FILE:///x'",
            "SELECT * FROM 's3://bucket/key'",
            "SELECT * FROM 's3a://bucket/key'",
            "SELECT * FROM 'gs://bucket/key'",
            "SELECT * FROM 'http://evil/'",
            "SELECT * FROM 'https://evil/'",
            "SELECT * FROM 'az://container/key'",
            "SELECT * FROM 'hf://repo/file'",
            "SELECT * FROM 'S3A://BUCKET/KEY'", // case-insensitive
            "SELECT * FROM 'HF://REPO/F'",
            "SELECT * FROM 'xhttp://y'",  // the scheme regex starts at the first letter
            "SELECT * FROM 'a://x'",      // a one-letter scheme matches too
            "SELECT * FROM 'custom+v1://host/path'",
            "INSERT INTO lake.t FROM '../up'",
            "SELECT * FROM read_ndjson_objects('proc/self/environ')", // deny-list call
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
    }

    #[test]
    fn literals_that_are_not_paths_or_urls_are_plain_data() {
        // review r4 N3/DS8: outside a TABLE position every literal is plain
        // data — the path/glob/URL/extension shape rules apply only in
        // table position now (the engine lockdown is the net for files).
        // Quote/separator characters, ordinary words, emails, prices,
        // dates, MIME types, format strings and prose all stay accepted.
        for sql in [
            "SELECT ';' , '--' , \"a;b\"",
            "SELECT '-- not a comment'",
            "SELECT 'a;b'",
            "SELECT 'procurement list'",
            "SELECT 'mailto:a@b.c'",
            "SELECT 'v1.2'",
            "SELECT 'a.b'",
            "SELECT 'the q log', 'a reading passage'",
            // review r4 DS8 — the exact over-refused examples, accepted:
            "SELECT 'bob@example.com'",
            "SELECT 'example.com'",
            "SELECT '1.25'",
            "SELECT '12.99'",
            "SELECT 'app.js'",
            "SELECT '2026-01-01 10:00:00.123'",
            "SELECT '12/31/2026'",
            "SELECT 'text/plain'",
            "SELECT strftime(ts, '%d/%m/%Y') FROM t",
            "SELECT 'What? Ok.'",
            // and the r3-era path-shaped literals are data outside a table
            // position too:
            "SELECT '/etc/passwd'",
            "SELECT 'see /etc/passwd inside'",
            "SELECT 'a/b'",
            "SELECT 'data.csv'",
            "SELECT 'x.parquet'",
            "SELECT 'archive.tar.gz'",
            "SELECT '/etc/passw[.csv?d]'",
            "SELECT 'see .. inside'",
            "SELECT \"a/b\" FROM t",
            "SELECT * FROM t WHERE note = 'see /etc/passwd'",
        ] {
            assert_eq!(class_of(sql), StatementClass::Select, "{sql:?}");
        }
        // a path-shaped literal in VALUES is data, not a file
        assert_eq!(class_of("INSERT INTO t VALUES ('x.csv')"), StatementClass::RowWrite);
        assert_eq!(class_of("INSERT INTO t VALUES ('../up')"), StatementClass::RowWrite);
    }

    /// Review r3 red-team 1+2 + r4 N3: a string literal in a TABLE
    /// position is refused outright, and a QUOTED identifier in a table
    /// position carrying a path/glob/URL shape is refused — contains '/',
    /// '://', a standalone '..' (a maximal run of exactly two dots), a glob
    /// char together with a '.', an external path/URL shape, or an
    /// extension-shaped suffix ('.' + 2..=8 alphanumerics at the end).
    /// Table positions: after FROM/JOIN, a comma in a FROM list (also
    /// after ON/USING — review r4 N4), LATERAL/ONLY, INTO/... , inside
    /// subqueries too. Everywhere else the same literals are plain data
    /// (see literals_that_are_not_paths_or_urls_are_plain_data).
    #[test]
    fn pathish_literals_are_refused_in_table_position_only() {
        for sql in [
            "SELECT * FROM '/etc/passw[.csv?d]'",
            "SELECT * FROM 'data.csv'",
            "SELECT * FROM 'x.parquet'",
            "SELECT * FROM (SELECT * FROM '/etc/passwd')",
            "SELECT * FROM a, 'x'",
            "SELECT * FROM t WHERE x IN (SELECT * FROM 'x')",
            "INSERT INTO lake.t FROM 'x'",
            "CREATE VIEW v AS SELECT * FROM 'x'",
            // (DESCRIBE/SUMMARIZE refuse earlier, via the keyword rule —
            // pinned in redteam_inc3_r3_payloads_are_forbidden_with_named_details)
            // review r4 N4 — table position survives ON/USING:
            "SELECT * FROM t JOIN u ON a=b, 'x'",
            "SELECT * FROM a, LATERAL 'x'",
            "SELECT * FROM ONLY 'x'",
            // quoted identifiers in table position (r3 red-team 2):
            "SELECT * FROM \"https://evil.example/x.csv\"",
            "SELECT * FROM \"s3://otherbucket/data/x.parquet\"",
            "SELECT * FROM \"../etc/passwd\"",
            "SELECT * FROM \"/etc/passw[.csv?d]\"",
            "SELECT * FROM \"http://127.0.0.1:1/x.csv\"",
            "SELECT * FROM \"data.csv\"",
            "SELECT * FROM t JOIN u ON a=b, \"data.csv\"",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
            let d = refusal_detail(sql).expect("a detail");
            assert!(
                d.contains("path") || d.contains("table position"),
                "{sql:?} -> {d:?}"
            );
        }
        assert_eq!(class_of("SELECT * FROM \"My Table\""), StatementClass::Select);
        assert_eq!(class_of("SELECT * FROM lake.\"rows\""), StatementClass::Select);
    }

    #[test]
    fn secret_reading_statements_are_forbidden() {
        for sql in [
            "SELECT * FROM duckdb_secrets()",
            "SELECT * FROM duckdb_settings()",
            "SELECT which_secret('s3')",
            "SELECT getenv('HOME')",
            "SHOW SECRET s",
            "SHOW SECRETS",
            "SHOW ALL",
            "CREATE SECRET s (TYPE s3, KEY_ID 'k')",
            "CREATE OR REPLACE SECRET s (TYPE s3)",
            "DROP SECRET s",
            // current_setting is forbidden with ANY argument now
            "SELECT current_setting('s3_access_key_id')",
            "SELECT current_setting('S3_ENDPOINT')",
            "SELECT current_setting('threads')",
            "SELECT current_setting($1)",
            "SELECT current_setting(name) FROM t",
            "SELECT substr(current_setting('s3'||'_secret_access_key'),1,16) FROM range(4)",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
    }

    // ---------- ac245 bypass payloads ----------

    #[test]
    fn ac245_comments_do_not_hide_a_drop() {
        assert_eq!(class_of("/*x*/ DROP TABLE t"), StatementClass::Drop);
        // the newline ENDS the line comment: the statement after it survives
        assert_eq!(class_of("-- x\nDROP TABLE t"), StatementClass::Drop);
        assert_eq!(classify("-- x\nDROP TABLE t").unwrap().1, "DROP TABLE t");
        assert_eq!(class_of("/* /* nested */ */ DROP TABLE t"), StatementClass::Drop);
        // an UNTERMINATED comment swallows the rest of the input: zero
        // statements, refused outright (ac245: refused, nothing runs —
        // duckdb would run nothing on a fully commented input either)
        assert_eq!(classify("/* unterminated DROP TABLE t"), Err(ClassifyError::Empty));
        assert_eq!(classify("-- unterminated DROP TABLE t"), Err(ClassifyError::Empty));
        // comment markers inside literals are not comments (review r3: a
        // literal carrying '/' is refused as path-shaped — '/*' included —
        // so the pin uses quote-only data here)
        assert_eq!(class_of("SELECT '-- not a comment', \"a;b\""), StatementClass::Select);
        assert_eq!(class_of("SELECT \"--;\" FROM t"), StatementClass::Select);
    }

    #[test]
    fn ac245_case_and_whitespace_do_not_change_the_class() {
        assert_eq!(class_of("  drop table t"), StatementClass::Drop);
        // ac249: DROP SCHEMA is Forbidden outright (only DROP TABLE/VIEW are
        // Drop-class — see drop_class_covers_... below), so the unusual
        // case/whitespace pin here uses a Drop-class statement
        assert_eq!(class_of("\n\tDrOp TaBlE t"), StatementClass::Drop);
        assert_eq!(class_of("create or replace TABLE t (i int)"), StatementClass::Drop);
        assert_eq!(class_of("InSeRt INTO t VALUES (1)"), StatementClass::RowWrite);
        assert_eq!(class_of("with x as (select 1) select * from x"), StatementClass::Select);
    }

    #[test]
    fn ac245_multi_statement_payload_is_refused() {
        for sql in [
            "SELECT 1; DROP TABLE t",
            "SELECT 1;DROP TABLE t",
            "/*x*/ SELECT 1; DROP TABLE t",
            "-- x\nSELECT 1; DELETE FROM t",
            "SELECT ';'; DROP TABLE t",
        ] {
            assert_eq!(classify(sql), Err(ClassifyError::MultipleStatements), "{sql:?}");
        }
    }

    // ---------- the cleaned statement that actually runs (A.2) ----------

    #[test]
    fn the_cleaned_statement_has_comments_blanked_and_is_one_line() {
        let (_, cleaned) = classify("/*x*/ DROP TABLE t").unwrap();
        assert_eq!(cleaned, "DROP TABLE t");
        let (_, cleaned) = classify("-- x\n  SELECT 1").unwrap();
        assert_eq!(cleaned, "SELECT 1");
        let (_, cleaned) = classify("SELECT 'keep', a -- tail\nFROM t").unwrap();
        assert!(cleaned.starts_with("SELECT 'keep', a"), "{cleaned:?}");
        assert!(cleaned.ends_with("FROM t"), "{cleaned:?}");
        assert!(!cleaned.contains("--"), "the comment is blanked: {cleaned:?}");
        // literals survive byte-exact (a multibyte UTF-8 literal is not mangled)
        let (_, cleaned) = classify("SELECT '字;--' /* c */").unwrap();
        assert!(cleaned.starts_with("SELECT '字;--'"), "{cleaned:?}");
        assert_eq!(cleaned.trim_end(), "SELECT '字;--'");
        // A.2: newlines become spaces — the statement is ONE line, so no
        // user text can ever start a dot-command line in the duckdb stdin
        for sql in [
            "SELECT 1\nFROM t",
            "SELECT 1\r\nFROM t",
            "-- c\nSELECT 1\nFROM t\n-- tail",
            "SELECT 1\n.system id",
            "SELECT 1\n.output /tmp/x",
        ] {
            let (_, cleaned) = classify(sql).unwrap();
            assert!(!cleaned.contains('\n') && !cleaned.contains('\r'), "single line: {sql:?} -> {cleaned:?}");
        }
        let (_, cleaned) = classify("SELECT 1\n.system id").unwrap();
        assert_eq!(cleaned, "SELECT 1 .system id", "the dot-command text is mid-line, never a command: {cleaned:?}");
    }

    /// review r2 DeepSeek N1: CR/LF become spaces only OUTSIDE literals — a
    /// literal keeps its newlines byte-exact; a literal line that would
    /// start with `.` (after leading whitespace) refuses the statement.
    #[test]
    fn multiline_literals_stay_byte_exact_and_dot_lines_are_refused() {
        // a multi-line literal is stored byte-exact
        let (_, cleaned) = classify("SELECT 'line1\nline2'").unwrap();
        assert_eq!(cleaned, "SELECT 'line1\nline2'", "byte-exact: {cleaned:?}");
        assert_eq!(class_of("SELECT 'line1\nline2'"), StatementClass::Select);
        let (_, cleaned) = classify("INSERT INTO lake.rows VALUES (1,'line1\nline2','x')").unwrap();
        assert_eq!(cleaned, "INSERT INTO lake.rows VALUES (1,'line1\nline2','x')", "byte-exact: {cleaned:?}");
        assert_eq!(
            class_of("INSERT INTO lake.rows VALUES (1,'line1\nline2','x')"),
            StatementClass::RowWrite
        );
        // WHERE note = 'a\nb' keeps matching — no silent rewrite
        let (_, cleaned) = classify("SELECT * FROM t WHERE note = 'a\nb'").unwrap();
        assert_eq!(cleaned, "SELECT * FROM t WHERE note = 'a\nb'");
        // a quoted identifier keeps its newline too
        let (_, cleaned) = classify("SELECT \"a\nb\" FROM t").unwrap();
        assert_eq!(cleaned, "SELECT \"a\nb\" FROM t");
        // a literal containing CR keeps it byte-exact
        let (_, cleaned) = classify("SELECT 'a\r\nb'").unwrap();
        assert_eq!(cleaned, "SELECT 'a\r\nb'");
        // a literal line starting with '.' (after leading whitespace) is refused
        for sql in [
            "SELECT 'a\n.system id'",
            "SELECT 'a\n  .output /tmp/x'",
            "SELECT 'a\r\n.system id'",
            "SELECT \"a\n.system id\"",
            "INSERT INTO t VALUES ('x\n.help')",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        }
        // a literal newline on a non-dot line is sent as is (multi-line, but
        // the newline is inside a literal — it cannot start a dot-command)
        assert_eq!(class_of("SELECT 'a\nb'"), StatementClass::Select);
        assert_eq!(class_of("SELECT 'a\n  b'"), StatementClass::Select);
        // newlines OUTSIDE literals are still blanked (single line)
        let (_, cleaned) = classify("SELECT 1\nFROM t").unwrap();
        assert_eq!(cleaned, "SELECT 1 FROM t");
        let (_, cleaned) = classify("SELECT 1\r\nFROM t").unwrap();
        assert_eq!(cleaned, "SELECT 1  FROM t");
        // ... including the newline that ends a line comment
        let (_, cleaned) = classify("-- x\nDROP TABLE t").unwrap();
        assert_eq!(cleaned, "DROP TABLE t");
        // blank_newlines_outside_literals is the shared helper (also used by
        // the exec-script builder as defense in depth)
        assert_eq!(blank_newlines_outside_literals("SELECT 1\nFROM t"), "SELECT 1 FROM t");
        assert_eq!(blank_newlines_outside_literals("SELECT 'a\nb'\nFROM t"), "SELECT 'a\nb' FROM t");
        assert_eq!(blank_newlines_outside_literals("SELECT \"a\nb\""), "SELECT \"a\nb\"");
    }

    // ---------- ac249: the allow-list (owner decision 2026-12-15) ----------

    /// One test per allow-listed statement form.
    #[test]
    fn ac249_one_test_per_allowed_statement_form() {
        // Select forms (lake_query and lake_execute)
        assert_eq!(class_of("SELECT 1"), StatementClass::Select);
        assert_eq!(class_of("WITH x AS (SELECT 1) SELECT * FROM x"), StatementClass::Select);
        assert_eq!(class_of("VALUES (1, 'a'), (2, 'b')"), StatementClass::Select);
        // RowWrite forms (lake_execute)
        assert_eq!(class_of("INSERT INTO lake.rows VALUES (1, 'a', 'b')"), StatementClass::RowWrite);
        assert_eq!(class_of("UPDATE lake.rows SET src = 'x' WHERE id = 1"), StatementClass::RowWrite);
        assert_eq!(class_of("DELETE FROM lake.rows WHERE id = 1"), StatementClass::RowWrite);
        // Ddl forms (lake_execute)
        assert_eq!(class_of("CREATE TABLE lake.t (i INTEGER)"), StatementClass::Ddl);
        assert_eq!(class_of("CREATE VIEW lake.v AS SELECT 1"), StatementClass::Ddl);
        assert_eq!(class_of("ALTER TABLE lake.t ADD COLUMN c VARCHAR"), StatementClass::Ddl);
        assert_eq!(class_of("ALTER TABLE lake.t RENAME COLUMN a TO b"), StatementClass::Ddl);
        // Drop-class forms (lake_execute, behind the ac226 step-up)
        assert_eq!(class_of("DROP TABLE lake.rows"), StatementClass::Drop);
        assert_eq!(class_of("DROP VIEW IF EXISTS lake.v"), StatementClass::Drop);
        assert_eq!(class_of("ALTER TABLE lake.rows DROP COLUMN name"), StatementClass::Drop);
        assert_eq!(class_of("CREATE OR REPLACE TABLE lake.rows (i INTEGER)"), StatementClass::Drop);
        assert_eq!(class_of("CREATE OR REPLACE VIEW lake.v AS SELECT 1"), StatementClass::Drop);
    }

    /// Every function family of the pinned allow-list is accepted
    /// (case-insensitively), incl. cast/try_cast, CASE/COALESCE and window
    /// functions with OVER.
    #[test]
    fn ac249_allow_listed_functions_are_accepted() {
        for sql in [
            // aggregates
            "SELECT count(*), sum(i), avg(i), min(i), max(i), string_agg(name, ','), list(i) FROM lake.rows",
            // scalar string
            "SELECT lower(name), upper(name), length(name), trim(name), ltrim(name), rtrim(name) FROM lake.rows",
            "SELECT substr(name, 1, 2), substring(name, 2), replace(name, 'a', 'b'), concat(name, '!') FROM lake.rows",
            "SELECT starts_with(name, 'a'), ends_with(name, 'b'), contains(name, 'c'), strpos(name, 'd') FROM lake.rows",
            "SELECT left(name, 1), right(name, 1), lpad(name, 10, 'x'), rpad(name, 10, 'y') FROM lake.rows",
            // numeric
            "SELECT abs(i), round(i), floor(i), ceil(i), greatest(i, 1), least(i, 9) FROM lake.rows",
            // date/time
            "SELECT now(), current_date, current_timestamp, date_trunc('day', ts), date_part('year', ts) FROM lake.rows",
            "SELECT extract(year from ts), strftime(ts, '%Y'), strptime('2026-01-01', '%Y-%m-%d'), epoch(ts) FROM lake.rows",
            // conditional + cast
            "SELECT coalesce(note, '-'), nullif(note, ''), ifnull(note, '-'), cast(i as varchar), try_cast(note as int) FROM lake.rows",
            "SELECT CASE WHEN i > 1 THEN 'big' ELSE 'small' END FROM lake.rows",
            "SELECT i::varchar FROM lake.rows",
            // window functions with OVER
            "SELECT row_number() OVER (ORDER BY i) FROM lake.rows",
            "SELECT rank() OVER (PARTITION BY src ORDER BY i), dense_rank() OVER (ORDER BY i) FROM lake.rows",
            "SELECT lag(i, 1) OVER (ORDER BY i), lead(i) OVER (ORDER BY i) FROM lake.rows",
            "SELECT ntile(4) OVER (ORDER BY i), first_value(i) OVER (ORDER BY i), last_value(i) OVER (ORDER BY i) FROM lake.rows",
            "SELECT nth_value(i, 2) OVER (ORDER BY i), percent_rank() OVER (ORDER BY i) FROM lake.rows",
            // case-insensitive names
            "SELECT COUNT(*), Coalesce(note, '-'), LPAD('x', 3, 'y') FROM lake.rows",
        ] {
            assert_eq!(class_of(sql), StatementClass::Select, "{sql:?}");
        }
    }

    /// Normal agent queries against the lake — GROUP BY, JOIN, ORDER BY,
    /// window functions, CTE, subqueries, IN/EXISTS parens, LIMIT — are
    /// all accepted.
    #[test]
    fn ac249_normal_agent_queries_are_accepted() {
        for sql in [
            "SELECT src, count(*) AS n FROM lake.rows GROUP BY src ORDER BY n DESC",
            "SELECT r.id, r.name FROM lake.rows r JOIN lake.other o ON o.id = r.id WHERE r.src = 'x' ORDER BY r.id",
            "SELECT * FROM lake.rows WHERE id IN (SELECT id FROM lake.other) ORDER BY id LIMIT 10",
            "SELECT * FROM lake.rows r WHERE EXISTS (SELECT 1 FROM lake.other o WHERE o.id = r.id)",
            "WITH agg AS (SELECT src, count(*) AS n FROM lake.rows GROUP BY src) SELECT * FROM agg WHERE n > 1 ORDER BY src",
            "SELECT row_number() OVER (PARTITION BY src ORDER BY id) AS rn, id FROM lake.rows ORDER BY rn",
            "SELECT * FROM (SELECT id, name FROM lake.rows WHERE id > 10) sub ORDER BY id",
            "SELECT id FROM lake.rows WHERE name LIKE 'a%' ORDER BY id DESC LIMIT 100",
            "SELECT DISTINCT src FROM lake.rows ORDER BY src",
            "SELECT r.id FROM lake.rows r LEFT JOIN lake.other o ON (o.id = r.id) GROUP BY r.id HAVING count(*) > 0 ORDER BY r.id",
            "SELECT * FROM lake.rows WHERE id BETWEEN 1 AND 100 ORDER BY id",
        ] {
            assert_eq!(class_of(sql), StatementClass::Select, "{sql:?}");
        }
        // row writes reading an existing table stay within the allow-list
        // (this is how ac228 generates rows now — no range()/recursive CTE)
        assert_eq!(class_of("INSERT INTO lake.t SELECT id, name FROM lake.rows WHERE id > 5"), StatementClass::RowWrite);
        assert_eq!(class_of("INSERT INTO lake.big SELECT i + (SELECT max(i) FROM lake.big) FROM lake.big"), StatementClass::RowWrite);
    }

    /// Keyword parentheses and table/DDL argument lists are NOT calls:
    /// VALUES (...), IN (...), EXISTS (...), INSERT INTO t (cols),
    /// CREATE TABLE t (cols), JOIN ... ON (...).
    #[test]
    fn ac249_keyword_parens_and_table_arg_lists_are_not_calls() {
        for sql in [
            "VALUES (1), (2)",
            "SELECT * FROM t WHERE x IN (1, 2, 3)",
            "SELECT * FROM t WHERE EXISTS (SELECT 1 FROM u WHERE u.id = t.id)",
            "INSERT INTO t (a, b) VALUES (1, 2)",
            "INSERT INTO lake.rows (id, query) VALUES (1, 'x')",
            "CREATE TABLE t (i INTEGER)",
            "CREATE TABLE lake.t (i INTEGER, note VARCHAR)",
            "SELECT * FROM a JOIN b ON (a.id = b.id)",
            "SELECT * FROM lake.rows WHERE id IN (SELECT id FROM lake.other)",
        ] {
            let c = class_of(sql);
            assert!(c == StatementClass::Select || c == StatementClass::RowWrite || c == StatementClass::Ddl, "{sql:?} -> {c:?}");
        }
        // FROM still names qualified tables and views, plus subqueries
        assert_eq!(class_of("SELECT * FROM lake.rows"), StatementClass::Select);
        assert_eq!(class_of("SELECT r.id FROM lake.rows r WHERE r.id = 1"), StatementClass::Select);
        assert_eq!(class_of("SELECT * FROM (SELECT 1) sub"), StatementClass::Select);
        assert_eq!(class_of("UPDATE lake.rows SET id = 2 WHERE id = 1"), StatementClass::RowWrite);
        assert_eq!(class_of("DELETE FROM lake.rows WHERE id = 1"), StatementClass::RowWrite);
    }

    /// ac249: refused payloads — every bypass from the earlier review rounds
    /// still refused (they are all outside the allow-list now), plus the
    /// new refusals: table functions in FROM (range/generate_series/
    /// read_csv/...), unknown functions (hash/md5/...), window functions
    /// without OVER, qualified calls, set operations, WITH RECURSIVE and
    /// the non-allow-listed forms.
    #[test]
    fn ac249_refused_payloads_are_forbidden() {
        let refused = [
            // table functions in FROM — FROM names tables or views only
            "SELECT * FROM range(10)",
            "SELECT i FROM range(2500) t(i)",
            "SELECT * FROM generate_series(1, 100) g(n)",
            "SELECT * FROM read_csv('/etc/passwd')",
            "SELECT * FROM read_csv_auto('s3://evil/x.csv')",
            "SELECT * FROM read_parquet('x.parquet')",
            "SELECT * FROM duckdb_secrets()",
            "SELECT * FROM duckdb_settings()",
            "SELECT * FROM pragma_database_list()",
            "SELECT content FROM read_text('/run/secrets/S3_SECRET_KEY')",
            "SELECT * FROM sqlite_scan('x.db','t')",
            "SELECT * FROM parquet_scan('x.parquet')",
            "SELECT * FROM t, range(3) x(i)",
            "SELECT * FROM lake.rows r JOIN generate_series(1,5) g(n) ON true",
            "SELECT * FROM query('SELECT * FROM duckdb_secrets()')",
            // unknown / non-allow-listed scalar functions
            "SELECT hash(name) FROM lake.rows",
            "SELECT md5(name) FROM lake.rows",
            "SELECT sha256(src) FROM lake.rows",
            "SELECT random() FROM lake.rows",
            "SELECT repeat('x', 100) FROM lake.rows",
            "SELECT getenv('HOME')",
            "SELECT current_setting('threads')",
            "SELECT which_secret('s3')",
            "SELECT glob('/*')",
            "SELECT query_table('t')",
            "SELECT expire_snapshots()",
            "SELECT ducklake_cleanup_old_files()",
            "SELECT 1getenv('HOME')",
            // window functions without OVER
            "SELECT row_number() FROM lake.rows",
            "SELECT rank() FROM lake.rows",
            "SELECT lag(i) FROM lake.rows",
            // qualified calls
            "SELECT main.f()",
            "SELECT lake.expire_snapshots()",
            "SELECT lake.anything(1)",
            "SELECT a.b.c()",
            "SELECT * FROM t WHERE x = main.f()",
            // set operations and recursive CTEs are not allow-listed forms
            "SELECT 1 UNION ALL SELECT 2",
            "SELECT 1 UNION SELECT 2",
            "SELECT 1 EXCEPT SELECT 2",
            "SELECT 1 INTERSECT SELECT 2",
            "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t) SELECT count(*) FROM t",
            // forms outside the allow-list
            "MERGE INTO t USING s ON true WHEN MATCHED THEN UPDATE SET a = 1",
            "CREATE SCHEMA s",
            "DROP SCHEMA lake.main CASCADE",
            "DROP INDEX i",
            "CREATE UNIQUE INDEX i ON t (i)",
            "CREATE OR REPLACE SCHEMA s",
            "CREATE OR REPLACE MACRO m() AS 1",
            "ALTER VIEW v RENAME TO v2",
            "ALTER SCHEMA s RENAME TO s2",
            "ATTACH 'x.db' AS x (READ_ONLY)",
            "COPY lake.rows TO '/tmp/x.csv'",
            "EXPORT DATABASE 'dir'",
            "INSTALL httpfs",
            "LOAD httpfs",
            "SET statement_timeout='1s'",
            "PRAGMA journal_mode=WAL",
            "CALL pragma_version()",
            "CHECKPOINT",
            "CREATE SECRET s (TYPE s3, KEY_ID 'k')",
            "DROP SECRET s",
            "SHOW SECRETS",
            "BEGIN",
            "WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x",
            // earlier-review bypasses, still refused (desync + literals)
            "SELECT $$'$$; DROP TABLE t; --'",
            "SELECT 1 AS `x; DROP TABLE t`",
            "SELECT 1 $x",
            // review r4 N3: path-shaped literals are data OUTSIDE a table
            // position — in one they stay refused outright
            "SELECT * FROM 's3://evil/key'",
            "SELECT * FROM '../etc/passwd'",
            "SELECT * FROM 'proc/self/environ'",
            "SELECT 'select * from duckdb_secrets()' AS note",
            "SELECT 'a\n.system id'",
        ];
        assert!(refused.len() >= 20, "at least 20 refused payloads: {}", refused.len());
        for sql in refused {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
            assert!(refusal_detail(sql).is_some(), "{sql:?} has a named detail");
        }
    }

    /// The refusal detail names the function or form (ac249) and the
    /// caller's message tells the agent to ask the platform owner to add it.
    #[test]
    fn ac249_refusal_detail_names_the_function_or_form() {
        let cases: &[(&str, &str)] = &[
            ("SELECT * FROM range(10)", "range"),
            ("SELECT * FROM generate_series(1, 9) g(n)", "generate_series"),
            ("SELECT * FROM read_csv('/etc/passwd')", "read_csv"),
            ("SELECT hash(name) FROM lake.rows", "hash"),
            ("SELECT md5(name) FROM lake.rows", "md5"),
            ("SELECT row_number() FROM lake.rows", "OVER"),
            ("SELECT main.f()", "qualified call"),
            ("SELECT lake.expire_snapshots()", "qualified call"),
            ("MERGE INTO t USING s ON true WHEN MATCHED THEN UPDATE SET a = 1", "MERGE"),
            ("DROP SCHEMA s", "DROP SCHEMA"),
            ("CREATE SCHEMA s", "CREATE SCHEMA"),
            ("SELECT 1 UNION SELECT 2", "UNION"),
            ("WITH RECURSIVE t(n) AS (SELECT 1) SELECT * FROM t", "RECURSIVE"),
            ("PRAGMA journal_mode=WAL", "PRAGMA"),
        ];
        for (sql, needle) in cases {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
            let d = refusal_detail(sql).expect("a detail");
            assert!(d.contains(needle), "{sql:?} -> {d:?} (want {needle:?})");
        }
        // non-Forbidden statements carry no detail
        assert!(refusal_detail("SELECT 1").is_none());
        assert!(refusal_detail("DROP TABLE t").is_none());
        // multi-statement input is not a Forbidden verdict (its own error)
        assert!(refusal_detail("SELECT 1; SELECT 2").is_none());
    }

    /// Review r3 (red-team Sonnet + DeepSeek, increment 3 round 3): EVERY
    /// payload from both reports is a Forbidden unit case with the exact
    /// expected refusal substring.
    #[test]
    fn redteam_inc3_r3_payloads_are_forbidden_with_named_details() {
        let cases: &[(&str, &str)] = &[
            // RT1 — local file read via the replacement scan, in every table position
            ("SELECT * FROM '/etc/passw[.csv?d]'", "table position"),
            ("SELECT * FROM 'data.csv'", "table position"),
            ("SELECT * FROM 'x.parquet'", "table position"),
            ("SELECT * FROM (SELECT * FROM '/etc/passwd')", "table position"),
            ("SELECT * FROM a, 'x'", "table position"), // comma in a FROM list
            ("SELECT * FROM t WHERE x IN (SELECT * FROM 'x')", "table position"),
            ("INSERT INTO lake.t FROM 'x'", "table position"),
            ("CREATE VIEW v AS SELECT * FROM 'x'", "table position"),
            ("SELECT * FROM (DESCRIBE 'x.csv')", "DESCRIBE"),
            ("SELECT * FROM (SUMMARIZE 'x.csv')", "SUMMARIZE"),
            // RT2 — quoted identifiers skip nothing (path shape anywhere)
            ("SELECT * FROM \"https://evil.example/x.csv\"", "path"),
            ("SELECT * FROM \"s3://otherbucket/data/x.parquet\"", "path"),
            ("SELECT * FROM \"../etc/passwd\"", "path"),
            ("SELECT * FROM \"/etc/passw[.csv?d]\"", "path"),
            ("SELECT * FROM \"http://127.0.0.1:1/x.csv\"", "path"),
            // RT3 / DS1 — the keyword-paren previous-word bypass: ON/IN/...
            // never skip the NEXT identifier; the deny-list runs first
            ("SELECT * FROM (SELECT 1) a JOIN (SELECT 2) b ON getenv('HOME') IS NOT NULL", "getenv"),
            ("SELECT 'x' IN getenv('HOME')", "getenv"),
            ("SELECT 'x' IN main.getenv('HOME')", "qualified call"),
            ("SELECT * FROM (SELECT 1) a JOIN (SELECT 2) b ON CAST(getenv('V') AS INTEGER) = 1", "getenv"),
            ("SELECT * FROM a JOIN b ON current_setting('s3_secret_access_key') LIKE 'a%'", "current_setting"),
            ("SELECT * FROM lake.rows r JOIN lake.rows o ON current_setting('s3_secret_access_key') LIKE 'a%' AND r.id = o.id", "current_setting"),
            ("SELECT * FROM a JOIN b ON repeat('x', 2000000000) = ''", "repeat"),
            // RT4 / DS6 — ALTER TABLE is Ddl only for ADD/RENAME
            ("ALTER TABLE lake.t ALTER c TYPE VARCHAR USING NULL", "only ADD/RENAME"),
            ("ALTER TABLE t ALTER COLUMN c SET DATA TYPE INTEGER USING NULL", "only ADD/RENAME"),
            ("ALTER TABLE t SET DEFAULT 1", "only ADD/RENAME"),
            // RT5 — unbalanced parentheses
            ("SELECT 1 i) UNION SELECT * FROM (SELECT 2", "unbalanced parentheses"),
            ("SELECT (1", "unbalanced parentheses"),
            // RT6 — SHOW & co. anywhere, including subqueries
            ("SELECT * FROM (SHOW ALL TABLES)", "SHOW"),
            ("SELECT * FROM t WHERE EXISTS (SELECT 1 FROM (PRAGMA database_list))", "PRAGMA"),
            // DS10 — keyword parenthesized forms name the keyword
            ("SELECT * FROM lake.rows LIMIT (SELECT 1)", "keyword"),
            ("SELECT ROW(1, 2)", "keyword"),
            ("SELECT * FROM t WHERE x = ANY (SELECT 1)", "keyword"),
            ("SELECT * FROM t OFFSET (1)", "keyword"),
        ];
        for (sql, needle) in cases {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
            let d = refusal_detail(sql).expect("a named detail");
            assert!(d.contains(needle), "{sql:?} -> {d:?} (want {needle:?})");
        }
    }

    /// Review r3 regressions: normal agent queries stay accepted — JOIN
    /// ... ON a.x = b.y, ON (...), IN (1,2,3), IN (SELECT ...), EXISTS
    /// (SELECT ...), OVER (...), FILTER (WHERE ...), CTEs, VALUES lists,
    /// INSERT INTO t(a,b) VALUES ..., plain and quoted table names.
    #[test]
    fn redteam_inc3_r3_regressions_normal_agent_queries_stay_accepted() {
        for sql in [
            "SELECT * FROM a JOIN b ON a.x = b.y",
            "SELECT * FROM a JOIN b ON (a.x = b.y)",
            "SELECT * FROM lake.rows r JOIN lake.other o ON o.id = r.id WHERE r.src = 'x'",
            "SELECT * FROM t WHERE x IN (1, 2, 3)",
            "SELECT * FROM t WHERE x IN (SELECT y FROM u)",
            "SELECT * FROM t WHERE EXISTS (SELECT 1 FROM u WHERE u.id = t.id)",
            "SELECT count(*) FILTER (WHERE x > 1) FROM t",
            "SELECT row_number() OVER (ORDER BY x) FROM t",
            "SELECT rank() OVER (PARTITION BY g ORDER BY x) FROM t",
            "WITH c AS (SELECT 1 AS x) SELECT * FROM c",
            "WITH c (x) AS (SELECT 1) SELECT * FROM c",
            "VALUES (1, 'a'), (2, 'b')",
            "INSERT INTO t (a, b) VALUES (1, 2)",
            "INSERT INTO lake.rows (id, note) VALUES (1, 'x')",
            "CREATE TABLE lake.t (i INTEGER, note VARCHAR)",
            "CREATE VIEW lake.v (a) AS SELECT 1",
            "SELECT * FROM lake.t",
            "SELECT * FROM t",
            "SELECT * FROM \"My Table\"",
            "SELECT name FROM lake.rows WHERE note LIKE 'a%' ORDER BY id LIMIT 10",
            "SELECT * FROM (SELECT 1) sub",
            "UPDATE lake.rows SET src = 'x' WHERE id = 1",
            "DELETE FROM lake.rows WHERE id = 1",
            "ALTER TABLE lake.t ADD COLUMN c VARCHAR",
            "ALTER TABLE t RENAME COLUMN a TO b",
        ] {
            let c = class_of(sql);
            assert!(
                c == StatementClass::Select || c == StatementClass::RowWrite || c == StatementClass::Ddl,
                "{sql:?} -> {c:?}"
            );
        }
    }

    /// Review r4 N1 (HIGH, Sonnet red-team round 2, payloads verified on
    /// real duckdb 1.5.0): every zero-width/format character between a
    /// name and `(` desynced the two lexers and bypassed the whole function
    /// allow-list. Any non-ASCII character OUTSIDE a string literal or
    /// quoted identifier is now refused naming its code point; any ASCII
    /// control char other than tab/CR/LF outside literals too.
    #[test]
    fn redteam_inc3_r4_n1_non_ascii_outside_literals_is_refused_by_code_point() {
        // U+200B ZERO WIDTH SPACE, U+2060 WORD JOINER, U+FEFF BOM,
        // U+00A0 NO-BREAK SPACE — each between a name and `(`
        let cases: &[(&str, &str)] = &[
            ("SELECT repeat\u{200B}('A',20)", "U+200B"),
            ("SELECT * FROM range\u{2060}(3)", "U+2060"),
            ("SELECT * FROM duckdb_secrets\u{FEFF}()", "U+FEFF"),
            ("SELECT * FROM query\u{200B}('SELECT 1')", "U+200B"),
            (
                "SELECT * FROM ducklake_expire_snapshots\u{200B}('lake', older_than => now\u{2060}())",
                "U+200B",
            ),
            ("SELECT read_text\u{00A0}('/tmp/x')", "U+00A0"),
            ("SELECT glob\u{200B}('/*')", "U+200B"),
            ("SELECT count\u{200B}(*) FROM t", "U+200B"), // even an allow-listed name
            ("SELECT 1\u{0007}", "U+0007"),              // ASCII BEL control char
            ("SELECT \u{000B}1", "U+000B"),              // vertical tab
            ("SELECT \u{007F}1", "U+007F"),              // DEL
            ("SELECT caf\u{00E9} FROM t", "U+00E9"),    // non-ASCII unquoted identifier
        ];
        for (sql, needle) in cases {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
            let d = refusal_detail(sql).expect("a named detail");
            assert!(
                d.contains("outside a string literal") && d.contains(needle),
                "{sql:?} -> {d:?} (want {needle})"
            );
            // refused before anything is tokenized into a statement: the
            // cleaned text is empty, nothing runs
            assert_eq!(classify(sql).unwrap().1, "", "{sql:?}");
        }
        // ... but Unicode INSIDE literals and quoted identifiers stays
        // byte-exact data (accented letters, CJK, emoji), and a control char inside a
        // literal is data too
        for sql in [
            "SELECT '\u{e9}', '字', '🎉'",
            "SELECT 'a\u{0007}b'",
            "INSERT INTO lake.rows VALUES (1, 'na\u{ef}ve — 字 🎉')",
            "SELECT \"caf\u{e9}\" FROM t",
            "SELECT * FROM \"My Table\" WHERE \"column n\u{fa}mero\" = '\u{e9}'",
            // a non-ASCII char inside a COMMENT is blanked, not refused
            "SELECT 1 -- \u{e9}字🎉",
            "SELECT 1 /* \u{e9} */ FROM t",
        ] {
            let c = class_of(sql);
            assert!(c == StatementClass::Select || c == StatementClass::RowWrite, "{sql:?} -> {c:?}");
        }
        // a QUOTED identifier used as a CALL name is still checked as a
        // call: "repeat"( is refused (not allow-listed), "count"( is fine
        assert_eq!(class_of("SELECT \"repeat\"('A', 20)"), StatementClass::Forbidden);
        assert!(refusal_detail("SELECT \"repeat\"('A', 20)").unwrap().contains("repeat"));
        assert_eq!(class_of("SELECT \"count\"(*) FROM lake.rows"), StatementClass::Select);
        // a quoted identifier with Unicode used as a call name is checked
        // too (and refused — not allow-listed)
        assert_eq!(class_of("SELECT \"r\u{e9}peat\"('A', 20)"), StatementClass::Forbidden);
    }

    /// Review r4 N2 (HIGH) / DS11, scoped in review pass 4 (DeepSeek LOW):
    /// an identifier starting with `__ducklake` is refused in ANY position,
    /// reads and writes alike; one starting with `ducklake_` is refused in a
    /// TABLE position, as any part of a qualified name (`x.ducklake_*`,
    /// `ducklake_*.y`) and as a function name — but a BARE `ducklake_*` column
    /// in an expression is allowed (it can only name a column of a FROM
    /// table). The DuckLake metadata catalog is never exposed (writes to it
    /// brick the lake and bypass the Drop step-up).
    #[test]
    fn redteam_inc3_r4_n2_ducklake_metadata_identifiers_are_refused_anywhere() {
        let cases: &[(&str, &str)] = &[
            ("DELETE FROM __ducklake_metadata_lake.ducklake_table", "__ducklake_metadata_lake"),
            ("DELETE FROM \"__ducklake_metadata_lake\".main.ducklake_snapshot", "__ducklake_metadata_lake"),
            ("UPDATE __DUCKLAKE_METADATA_LAKE.ducklake_table SET end_snapshot = 0", "__ducklake_metadata_lake"),
            ("SELECT * FROM lake.ducklake_data_file", "ducklake_data_file"), // reads too
            ("INSERT INTO lake.ducklake_data_file (file_id) VALUES (1)", "ducklake_data_file"), // DS11
            ("SELECT t.ducklake_delete_segment FROM t", "ducklake_delete_segment"), // qualified part
            // review pass 4 (DeepSeek LOW) scoping — still refused:
            ("SELECT * FROM ducklake_data_file", "ducklake_data_file"), // table position
            ("SELECT ducklake_snapshot.main FROM t", "ducklake_snapshot"), // ducklake_*.y
            ("SELECT ducklake_cleanup_old_files()", "ducklake_cleanup_old_files"), // function name
        ];
        for (sql, needle) in cases {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
            let d = refusal_detail(sql).expect("a named detail");
            assert!(
                d.contains("metadata catalog") && d.to_lowercase().contains(needle),
                "{sql:?} -> {d:?} (want {needle})"
            );
        }
        // a qualified metadata name: the refusal names the FIRST offending
        // identifier — either part proves the whole qualified name is
        // refused (both identifiers are metadata-catalog names)
        let sql = "DELETE FROM __ducklake_metadata_lake.ducklake_snapshot";
        assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
        let d = refusal_detail(sql).expect("a named detail");
        assert!(
            d.contains("metadata catalog")
                && (d.contains("__ducklake_metadata_lake") || d.contains("ducklake_snapshot")),
            "{sql:?} -> {d:?}"
        );
        // ordinary lake names are untouched, and — review pass 4 — a BARE
        // `ducklake_*` column in an expression is allowed again
        for sql in [
            "SELECT * FROM lake.rows",
            "SELECT * FROM lake.main.rows",
            "SELECT ducklake FROM t", // bare `ducklake` is not a metadata name
            "SELECT ducklake_table FROM t", // bare column, not table position
            "SELECT ducklake_id, 'x' FROM lake.t WHERE ducklake_flag = 1",
            "SELECT \"ducklake_snapshot\" FROM t", // bare quoted column
            "INSERT INTO lake.rows (id, note) VALUES (1, 'x')",
        ] {
            let c = class_of(sql);
            assert!(c == StatementClass::Select || c == StatementClass::RowWrite, "{sql:?} -> {c:?}");
        }
    }

    /// Review r4 N3 / DS8 (MEDIUM over-refusal, with the engine lockdown in
    /// place): ordinary agent SQL is accepted again — type names and
    /// keyword parens are not calls, path-shaped literals are data
    /// outside table position, keyword column names work, ALTER TABLE IF
    /// EXISTS is Ddl, IS DISTINCT FROM / substring(... FROM ...) are not
    /// table positions. Every example carries its expected class.
    #[test]
    fn redteam_inc3_r4_n3_over_refusal_fixed_normal_sql_accepted_with_class() {
        let cases: &[(&str, StatementClass)] = &[
            // type names followed by `(` are not calls
            ("CREATE TABLE t (a DECIMAL(10,2), b VARCHAR(20))", StatementClass::Ddl),
            ("CREATE TABLE t (a NUMERIC(8,3), b CHAR(5), c BIT, d TIMESTAMP)", StatementClass::Ddl),
            ("CREATE TABLE t (s STRUCT(x INT, y VARCHAR(10)), m MAP(INT, VARCHAR))", StatementClass::Ddl),
            ("SELECT cast(x AS decimal(10,2)) FROM t", StatementClass::Select),
            ("SELECT try_cast(x AS varchar(10)) FROM t", StatementClass::Select),
            ("SELECT x::varchar(10), y::int FROM t", StatementClass::Select),
            ("SELECT cast(x AS timestamp(3)) FROM t", StatementClass::Select),
            // keyword parens are not calls
            ("SELECT CASE WHEN (b) THEN (1) ELSE (2) END FROM t", StatementClass::Select),
            ("SELECT * FROM t WHERE x LIKE ('x%')", StatementClass::Select),
            ("SELECT * FROM t WHERE x ILIKE ('%a%')", StatementClass::Select),
            ("SELECT * FROM t WHERE x BETWEEN (1) AND (2)", StatementClass::Select),
            ("SELECT * FROM t WHERE x IS (DISTINCT FROM 'b')", StatementClass::Select),
            ("SELECT * FROM a LEFT JOIN LATERAL (SELECT 1) l ON true", StatementClass::Select),
            ("SELECT * FROM a LEFT JOIN LATERAL (SELECT max(x) FROM b) l ON l.max > a.x", StatementClass::Select),
            // star modifiers
            ("SELECT * EXCLUDE (a) FROM t", StatementClass::Select),
            ("SELECT * REPLACE (a AS b) FROM t", StatementClass::Select),
            ("SELECT replace(name, 'a', 'b') FROM t", StatementClass::Select), // the function still works
            // `from` in these is not a table position
            ("SELECT * FROM t WHERE x IS DISTINCT FROM 'b'", StatementClass::Select),
            ("SELECT substring(name FROM 2) FROM t", StatementClass::Select),
            ("SELECT substring(name FROM 'a') FROM t", StatementClass::Select),
            ("SELECT extract(year FROM ts) FROM t", StatementClass::Select),
            ("SELECT date_part('month', ts) FROM t", StatementClass::Select),
            ("SELECT trim(BOTH ' ' FROM name) FROM t", StatementClass::Select),
            // ALTER TABLE IF EXISTS ... ADD/RENAME is Ddl
            ("ALTER TABLE IF EXISTS t ADD COLUMN c INT", StatementClass::Ddl),
            ("ALTER TABLE IF EXISTS lake.t RENAME COLUMN a TO b", StatementClass::Ddl),
            ("ALTER TABLE IF EXISTS t ADD COLUMN c VARCHAR(10)", StatementClass::Ddl),
            ("ALTER TABLE t ADD COLUMN IF NOT EXISTS c INTEGER", StatementClass::Ddl),
            // keyword-named columns in expression contexts (r4 DS8)
            ("SELECT secret, load, copy FROM t", StatementClass::Select),
            ("SELECT t.secret FROM t", StatementClass::Select),
            ("SELECT \"secret\" FROM t", StatementClass::Select),
            ("UPDATE t SET secret = 'x' WHERE id = 1", StatementClass::RowWrite),
            ("INSERT INTO t (secret, load, copy) VALUES (1, 2, 3)", StatementClass::RowWrite),
            ("SELECT id FROM t WHERE secret = 'x' ORDER BY load", StatementClass::Select),
            // ordinary literals are data (DS8 examples)
            ("SELECT 'bob@example.com'", StatementClass::Select),
            ("SELECT 'example.com'", StatementClass::Select),
            ("SELECT '1.25', '12.99'", StatementClass::Select),
            ("SELECT 'app.js'", StatementClass::Select),
            ("SELECT '2026-01-01 10:00:00.123'", StatementClass::Select),
            ("SELECT '12/31/2026'", StatementClass::Select),
            ("SELECT 'text/plain'", StatementClass::Select),
            ("SELECT strftime(ts, '%d/%m/%Y') FROM t", StatementClass::Select),
            ("SELECT 'What? Ok.'", StatementClass::Select),
            ("INSERT INTO lake.rows VALUES (1, 'bob@example.com', '12.99')", StatementClass::RowWrite),
        ];
        for (sql, want) in cases {
            assert_eq!(&class_of(sql), want, "{sql:?}");
        }
        // what stays refused: `* COLUMNS (...)` is NOT a star modifier,
        // and the keyword paren forms stay keyword-refusals
        for sql in [
            "SELECT * COLUMNS('x') FROM t",
            "SELECT * FROM t LIMIT (SELECT 1)",
            "SELECT ROW(1, 2)",
            "SELECT * FROM t WHERE x = ANY (SELECT 1)",
            "SELECT * FROM t WHERE x = ALL (SELECT 1)",
            "SELECT * FROM t WHERE x = SOME (SELECT 1)",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
            let d = refusal_detail(sql).expect("a detail");
            assert!(d.to_lowercase().contains("columns") || d.contains("keyword"), "{sql:?} -> {d:?}");
        }
        // a type name followed by `(` OUTSIDE a type position is still a
        // checked call (`char(65)` is not allow-listed)
        assert_eq!(class_of("SELECT char(65)"), StatementClass::Forbidden);
    }

    /// Review r4 N4 / DS9 (LOW): table position is not lost after
    /// ON/USING when a comma or LATERAL/ONLY follows.
    #[test]
    fn redteam_inc3_r4_n4_table_position_survives_on_using() {
        for sql in [
            "SELECT * FROM t JOIN u ON a=b, 'x'",
            "SELECT * FROM a, LATERAL 'x'",
            "SELECT * FROM ONLY 'x'",
            "SELECT * FROM t JOIN u ON a=b, \"data.csv\"",
            "SELECT * FROM t JOIN u USING (id), 'x'",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
            let d = refusal_detail(sql).expect("a detail");
            assert!(d.contains("table position") || d.contains("path"), "{sql:?} -> {d:?}");
        }
        // ... while ordinary ON/USING clauses stay accepted
        for sql in [
            "SELECT * FROM a JOIN b ON a.x = b.y",
            "SELECT * FROM a JOIN b ON (a.x = b.y) AND b.z = 's'",
            "SELECT * FROM a JOIN b USING (id)",
            "SELECT * FROM a LEFT JOIN LATERAL (SELECT 1) l ON true",
            "SELECT * FROM t WHERE c = 'x'",
        ] {
            assert_eq!(class_of(sql), StatementClass::Select, "{sql:?}");
        }
    }

    /// Review pass 4 (increment 3 round-3 reports — Sonnet red-team A/B +
    /// DeepSeek HIGH): the table-position rule is ONE forward pass with a
    /// per-paren-depth stack, so the state at token j is the state AT j —
    /// a trailing WHERE/ORDER no longer erases the FROM list (a literal in
    /// table position reached the replacement scan), a closed subquery no
    /// longer leaks its FROM state to the outer/sibling level (ordinary SQL
    /// was refused), a duckdb prefix alias (`a: '...'`) opens table
    /// position, and ON CASE WHEN ... END does not close the FROM list.
    #[test]
    fn redteam_inc3_pass4_table_position_one_pass_pins() {
        let forbidden: &[(&str, &str)] = &[
            // red-team A.1 — a literal in table position with a trailing
            // WHERE/ORDER (the two-pass END-state bug accepted these)
            ("SELECT * FROM lake.t, '/lake/x.csv' WHERE true", "table position"),
            ("SELECT * FROM lake.t, '/lake/x.csv' ORDER BY 1", "table position"),
            ("SELECT * FROM lake.t, \"/lake/x.csv\" WHERE true", "path"),
            ("SELECT * FROM lake.t, 's3://own-bucket/y.csv' ORDER BY 1", "table position"),
            ("DELETE FROM lake.t USING lake.t AS u, '/lake/x.csv' WHERE false", "table position"),
            // A.2 — the duckdb prefix alias `name:` opens table position
            ("SELECT * FROM a: '/lake/x.csv'", "table position"),
            ("SELECT * FROM \"a\": '/lake/x.csv'", "table position"),
            ("SELECT * FROM (SELECT s FROM a: '/lake/x.csv')", "table position"),
            ("INSERT INTO lake.t SELECT 2, s FROM a: '/lake/x.csv'", "table position"),
            ("CREATE TABLE lake.c AS SELECT s FROM a: '/lake/x.csv'", "table position"),
            // A.3 — ON CASE WHEN ... END does not close the FROM list
            ("SELECT * FROM lake.t JOIN lake.t u ON CASE WHEN true THEN true END, '/lake/x.csv'", "table position"),
            // DeepSeek HIGH variants
            ("SELECT * FROM lake.rows, '/lake/../etc/passwd' WHERE true", "table position"),
            ("SELECT * FROM lake.rows, \"data.csv\" WHERE true", "path"),
            // DS10 residue — the spill dir is not a table either
            ("SELECT * FROM '/lake/.tmp/x'", "table position"),
        ];
        for (sql, needle) in forbidden {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
            let d = refusal_detail(sql).expect("a named detail");
            assert!(d.contains(needle), "{sql:?} -> {d:?} (want {needle:?})");
        }
        let accepted: &[(&str, StatementClass)] = &[
            // red-team B — the over-refusals from the same root cause
            ("SELECT a, 'x' FROM lake.t", StatementClass::Select),
            ("SELECT 'x', 'y' FROM lake.t", StatementClass::Select),
            ("SELECT * FROM (SELECT 1 FROM t) x WHERE a IN ('x','y')", StatementClass::Select),
            ("SELECT concat(a,' ') FROM (SELECT 1 FROM t) s", StatementClass::Select),
            ("SELECT (SELECT 1 FROM t), 'x' FROM u", StatementClass::Select),
            // sibling subqueries: the first one's FROM state is popped on `)`
            ("SELECT * FROM (SELECT 1 FROM a) x JOIN (SELECT 2 FROM b) y ON x.i = y.i WHERE 'a' = 'a'", StatementClass::Select),
            ("UPDATE lake.t SET s = 'x' WHERE id = 1", StatementClass::RowWrite),
            ("INSERT INTO lake.t VALUES (1, 'a/b.csv')", StatementClass::RowWrite),
            ("INSERT INTO lake.t SELECT 1, 'x' FROM lake.u", StatementClass::RowWrite),
        ];
        for (sql, want) in accepted {
            assert_eq!(&class_of(sql), want, "{sql:?}");
        }
    }

    /// Review pass 4 red-team C (LOW/MEDIUM N3 over-refusals): type names
    /// after `schema.name(` in CREATE TABLE are types (`CREATE TABLE
    /// lake.d (a DECIMAL(10,2), b VARCHAR(20))` -> Ddl), and `ALTER TABLE
    /// IF EXISTS lake.t ADD COLUMN IF NOT EXISTS c varchar(10)` -> Ddl.
    #[test]
    fn redteam_inc3_pass4_r3c_qualified_ddl_names_and_alter_column_types() {
        let cases: &[(&str, StatementClass)] = &[
            ("CREATE TABLE lake.d (a DECIMAL(10,2), b VARCHAR(20))", StatementClass::Ddl),
            ("CREATE TABLE lake.d2 (b VARCHAR(20))", StatementClass::Ddl),
            ("ALTER TABLE IF EXISTS lake.t ADD COLUMN IF NOT EXISTS c varchar(10)", StatementClass::Ddl),
            ("ALTER TABLE lake.t ADD COLUMN IF NOT EXISTS c DECIMAL(8,2)", StatementClass::Ddl),
        ];
        for (sql, want) in cases {
            assert_eq!(&class_of(sql), want, "{sql:?}");
        }
    }

    /// Review pass 4 red-team D (info): table references to engine
    /// introspection views that expose the catalog path / metadata DDL are
    /// refused, naming the view. information_schema.tables and
    /// information_schema.columns stay allowed: they list only object NAMES
    /// of the agent's own catalog (names the agent can already query
    /// directly), while the sqlite_master family, the duckdb_* views,
    /// pragma_database_list and information_schema.schemata expose the
    /// /lake catalog path and metadata DDL.
    #[test]
    fn redteam_inc3_pass4_engine_introspection_views_are_refused_as_tables() {
        for sql in [
            "SELECT * FROM sqlite_master",
            "SELECT * FROM sqlite_schema",
            "SELECT * FROM sqlite_temp_master",
            "SELECT * FROM duckdb_tables",
            "SELECT * FROM duckdb_databases",
            "SELECT * FROM duckdb_views",
            "SELECT * FROM duckdb_columns",
            "SELECT * FROM duckdb_settings",
            "SELECT * FROM duckdb_secrets",
            "SELECT * FROM duckdb_extensions",
            "SELECT * FROM pragma_database_list",
            "SELECT * FROM main.duckdb_tables",
            "SELECT * FROM information_schema.schemata",
            "SELECT * FROM information_schema.views",
        ] {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
            let d = refusal_detail(sql).expect("a named detail");
            assert!(d.contains("introspection view"), "{sql:?} -> {d:?}");
        }
        // the refusal names the view
        let d = refusal_detail("SELECT * FROM duckdb_databases").expect("a named detail");
        assert!(d.contains("duckdb_databases"), "{d:?}");
        // information_schema.tables / .columns stay allowed (own-catalog
        // object names only)
        assert_eq!(class_of("SELECT * FROM information_schema.tables"), StatementClass::Select);
        assert_eq!(
            class_of("SELECT table_name FROM information_schema.columns WHERE table_name = 'rows'"),
            StatementClass::Select
        );
    }

    #[test]
    fn to_exec_statement_appends_semicolon_and_wraps_select_with_the_row_cap() {
        // non-Select: the cleaned statement + ';'
        assert_eq!(
            to_exec_statement(StatementClass::Drop, "DROP TABLE t"),
            "DROP TABLE t;"
        );
        assert_eq!(
            to_exec_statement(StatementClass::RowWrite, "INSERT INTO t VALUES (1)"),
            "INSERT INTO t VALUES (1);"
        );
        // Select: wrapped so duckdb itself enforces the row cap (C.6) —
        // the +1 row proves the truncation in row_count_total
        assert_eq!(
            to_exec_statement(StatementClass::Select, "SELECT 1"),
            format!("SELECT * FROM (SELECT 1) LIMIT {};", crate::lake::LAKE_ROW_CAP + 1)
        );
        assert_eq!(
            to_exec_statement(StatementClass::Select, "WITH x AS (SELECT 1) SELECT * FROM x"),
            format!("SELECT * FROM (WITH x AS (SELECT 1) SELECT * FROM x) LIMIT {};", crate::lake::LAKE_ROW_CAP + 1)
        );
        // every exec statement ends with exactly one ';' and is one line
        for (class, cleaned) in [
            (StatementClass::Select, "SELECT 1\nFROM t"),
            (StatementClass::Drop, "DROP TABLE t"),
        ] {
            let exec = to_exec_statement(class, &cleaned.replace('\n', " "));
            assert!(exec.ends_with(';') && !exec[..exec.len() - 1].ends_with(';'), "{exec:?}");
            assert!(!exec.contains('\n'), "{exec:?}");
        }
    }

    /// Review pass 5 (increment 3 round-4 reports — Sonnet red-team
    /// A1-A4/E/F + DeepSeek blocker/nits): EVERY reported bypass shape is a
    /// Forbidden unit pin with its expected refusal substring.
    #[test]
    fn redteam_inc3_pass5_reported_shapes_are_forbidden_with_named_details() {
        let cases: &[(&str, &str)] = &[
            // A1 — a parenthesized FROM group keeps the table expectation
            ("SELECT * FROM ('/lake/x.csv' CROSS JOIN lake.t)", "table position"),
            ("SELECT * FROM (a: '/lake/x.csv' CROSS JOIN lake.t)", "table position"),
            ("SELECT * FROM (('/lake/x.csv' CROSS JOIN lake.t) CROSS JOIN lake.t u)", "table position"),
            ("SELECT * FROM ('s3://own/y.csv' POSITIONAL JOIN lake.t)", "table position"),
            ("SELECT * FROM lake.t, ('/lake/x.csv' CROSS JOIN lake.t u)", "table position"),
            ("SELECT * FROM lake.t JOIN ('/lake/x.csv' CROSS JOIN lake.u) ON true", "table position"),
            ("INSERT INTO lake.t SELECT 2, s FROM ('/lake/x.csv' CROSS JOIN lake.t)", "table position"),
            // DeepSeek blocker — a constant directly inside a from-group paren
            ("SELECT * FROM ('/lake/x.csv')", "table position"),
            ("SELECT * FROM (\"/lake/x.csv\")", "path"),
            ("SELECT * FROM ('/lake/x.csv') AS f", "table position"),
            ("DELETE FROM lake.t USING ('/lake/x.csv')", "table position"),
            // A2 — `distinct` as an alias (quoted or not) does not suppress
            // the FROM opener
            ("SELECT s AS distinct FROM '/lake/x.csv'", "table position"),
            ("SELECT 1 AS \"distinct\" FROM '/lake/x.csv'", "table position"),
            ("SELECT s \"distinct\" FROM '/lake/x.csv'", "table position"),
            ("SELECT sql AS distinct FROM sqlite_master", "introspection view"),
            // A3 — set/values are legal aliases and no longer clear the FROM list
            ("SELECT * FROM lake.t set, '/lake/x.csv'", "table position"),
            ("SELECT * FROM lake.t AS set, '/lake/x.csv'", "table position"),
            ("SELECT * FROM lake.t values, '/lake/x.csv'", "table position"),
            ("SELECT * FROM lake.t AS values, '/lake/x.csv'", "table position"),
            ("SELECT * FROM lake.t set, duckdb_databases", "introspection view"),
            // A4 — no function exemption for a table name / `(FROM ...`
            ("INSERT INTO lake.trim (FROM '/lake/x.csv')", "table position"),
            ("INSERT INTO trim (FROM '/lake/x.csv')", "table position"),
            // E — IF/NOT/EXISTS pass through a pending table expectation;
            // every part of a qualified name gets the literal/path check
            ("ALTER TABLE IF EXISTS '/lake/x.csv' RENAME TO t9", "table position"),
            ("DROP TABLE IF EXISTS '/lake/x.csv'", "table position"),
            ("SELECT * FROM main.\"/lake/x.csv\"", "path"),
            // F — the introspection families are refused BY PREFIX
            ("SELECT * FROM duckdb_schemas", "introspection view"),
            ("SELECT * FROM duckdb_indexes", "introspection view"),
            ("SELECT * FROM duckdb_functions", "introspection view"),
            ("SELECT * FROM duckdb_memory", "introspection view"),
            ("SELECT * FROM duckdb_temporary_files", "introspection view"),
            ("SELECT * FROM duckdb_logs", "introspection view"),
            ("SELECT * FROM sqlite_stat1", "introspection view"),
            ("SELECT * FROM main.pragma_table_info", "introspection view"),
        ];
        for (sql, needle) in cases {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
            let d = refusal_detail(sql).expect("a named detail");
            assert!(d.contains(needle), "{sql:?} -> {d:?} (want {needle:?})");
        }
    }

    /// Review pass 5 regressions: ordinary agent SQL stays accepted — a
    /// SELECT/VALUES/FROM/WITH directly inside a parenthesized from-group
    /// behaves as today, IN (SELECT ...), ON a IN ('x','y'), IS [NOT]
    /// DISTINCT FROM, VALUES lists, UPDATE ... SET, ALTER ... ADD without
    /// COLUMN, information_schema.tables/.columns.
    #[test]
    fn redteam_inc3_pass5_regressions_normal_sql_stays_accepted() {
        let cases: &[(&str, StatementClass)] = &[
            ("SELECT * FROM (SELECT id FROM lake.rows WHERE id > 1) x", StatementClass::Select),
            ("SELECT * FROM lake.t JOIN (SELECT * FROM lake.u) y ON y.id = t.id", StatementClass::Select),
            ("SELECT * FROM t WHERE x IN (SELECT y FROM u)", StatementClass::Select),
            ("SELECT * FROM t JOIN u ON a IN ('x','y')", StatementClass::Select),
            ("SELECT * FROM (VALUES (1), (2)) v", StatementClass::Select),
            ("VALUES (1, 'a'), (2, 'b')", StatementClass::Select),
            ("SELECT * FROM (WITH q AS (SELECT 1 AS a) SELECT * FROM q) y", StatementClass::Select),
            ("SELECT * FROM t WHERE x IS DISTINCT FROM 'b'", StatementClass::Select),
            ("SELECT * FROM t WHERE x IS NOT DISTINCT FROM 'b'", StatementClass::Select),
            ("SELECT DISTINCT src FROM lake.rows ORDER BY src", StatementClass::Select),
            ("SELECT substring(name FROM 2) FROM t", StatementClass::Select),
            ("SELECT extract(year FROM ts) FROM t", StatementClass::Select),
            ("UPDATE lake.rows SET src = 'x' WHERE id = 1", StatementClass::RowWrite),
            ("INSERT INTO lake.t VALUES (1, 'x.csv')", StatementClass::RowWrite),
            ("ALTER TABLE lake.t ADD c varchar(10)", StatementClass::Ddl), // COLUMN omitted
            ("ALTER TABLE lake.t ADD COLUMN c varchar(10)", StatementClass::Ddl),
            ("SELECT * FROM information_schema.tables", StatementClass::Select),
            ("SELECT table_name FROM information_schema.columns WHERE table_name = 'rows'", StatementClass::Select),
            ("SELECT * FROM lake.\"rows\"", StatementClass::Select),
        ];
        for (sql, want) in cases {
            assert_eq!(&class_of(sql), want, "{sql:?}");
        }
    }

    /// Review pass 6 (increment 3 round-5 reports — Sonnet red-team r5
    /// HIGH-2): the from_in_fn_call exemption no longer applies when the
    /// function name is preceded by `as` (an ALIAS — `INSERT INTO lake.s
    /// AS trim (SELECT ...)` parses as alias `trim` plus a parenthesized
    /// source, so that `(` opens a subquery) or when the `(` is followed
    /// by select/with/values/from (again a subquery — the comma-join form
    /// `FROM a, trim (SELECT ...)`). The inner FROM is a table position
    /// again, so every HIGH-2 payload shape is refused with the
    /// table-position detail — independently of the URL robust net (the
    /// non-URL pins below prove the root-cause fix).
    #[test]
    fn redteam_inc3_pass6_high2_alias_and_subquery_shapes_are_forbidden() {
        let cases: &[(&str, &str)] = &[
            // the exact red-team r5 HIGH-2 payload (lake_execute; it ran on
            // duckdb 1.5.0 against a fake S3 and read outside data/)
            (
                "INSERT INTO lake.s AS trim (SELECT * FROM 's3://bkt/data/../../other/x.csv?s3_endpoint=127.0.0.1:18765')",
                "table position",
            ),
            // substring/extract/date_part as the alias, non-URL literals
            // (root-cause pins — the URL net is not what refuses these)
            ("INSERT INTO lake.s AS substring (SELECT * FROM 'x.csv')", "table position"),
            ("INSERT INTO lake.s AS extract (SELECT * FROM 'data.csv')", "table position"),
            ("INSERT INTO lake.s AS date_part (SELECT * FROM 'x')", "table position"),
            ("INSERT INTO lake.s AS trim (SELECT * FROM 'x.csv')", "table position"),
            // a quoted-identifier URL in the subquery's table position
            (
                "INSERT INTO lake.s AS trim (SELECT * FROM \"s3://bkt/data/../../other/x.csv?s3_endpoint=127.0.0.1:18765\")",
                "path",
            ),
            // the comma-join form
            (
                "SELECT * FROM lake.rows, trim (SELECT * FROM 's3://bkt/data/../../other/x.csv?s3_endpoint=127.0.0.1:18765')",
                "table position",
            ),
            ("SELECT * FROM lake.rows, trim (SELECT * FROM 'x.csv')", "table position"),
            // the subquery-paren form without `as`
            ("SELECT trim (SELECT * FROM 'x.csv') FROM lake.rows", "table position"),
        ];
        for (sql, needle) in cases {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
            let d = refusal_detail(sql).expect("a named detail");
            assert!(d.contains(needle), "{sql:?} -> {d:?} (want {needle:?})");
        }
        // the legit FROM-taking functions keep their exemption
        for sql in [
            "SELECT substring(name FROM 2) FROM lake.rows",
            "SELECT substring(name FROM 'a') FROM t",
            "SELECT extract(year FROM ts) FROM t",
            "SELECT date_part('month', ts) FROM t",
            "SELECT trim(BOTH ' ' FROM name) FROM t",
            "SELECT * FROM t WHERE x IS DISTINCT FROM 'b'",
        ] {
            assert_eq!(class_of(sql), StatementClass::Select, "{sql:?}");
        }
    }

    /// Review pass 6 (red-team r5 HIGH-1/HIGH-2 robust net): ANY string
    /// literal or quoted identifier, in ANY position, whose content contains
    /// a remote-storage/URL/lake marker (case-insensitive) is refused —
    /// duckdb's allowed_directories check on s3 URLs is only a textual
    /// prefix match ('..' and '?s3_endpoint=' bypass it) and duckdb only
    /// opens remote/lake storage through such a literal. This
    /// intentionally refuses URL-shaped DATA too (store such data in
    /// another representation or ask the owner).
    #[test]
    fn redteam_inc3_pass6_url_lake_literals_are_refused_in_any_position() {
        let cases: &[(&str, &str)] = &[
            ("SELECT 'https://example.com' AS url", "URL-shaped string literals are refused in lake statements"),
            (
                "SELECT 's3://bkt/data/../../other/x.csv?s3_endpoint=127.0.0.1:18765'",
                "URL-shaped string literals are refused in lake statements",
            ),
            // mixed case
            (
                "SELECT 'S3://BKT/DATA/../../OTHER/X.CSV?s3_endpoint=127.0.0.1:18765'",
                "URL-shaped string literals are refused in lake statements",
            ),
            // '..' and '?s3_endpoint=' forms as plain data
            ("SELECT '../..' , 'a?s3_endpoint=127.0.0.1:18765'", "URL-shaped string literals are refused in lake statements"),
            // URL-shaped DATA in a VALUES row
            ("INSERT INTO lake.rows VALUES (1, 'http://evil.example/x', 'r2://b/k')", "URL-shaped string literals are refused in lake statements"),
            // /lake/ as data
            ("SELECT * FROM t WHERE note = 'see /lake/catalog.ducklake inside'", "URL-shaped string literals are refused in lake statements"),
            ("SELECT 's3_endpoint=127.0.0.1:18765' AS e", "URL-shaped string literals are refused in lake statements"),
            // a quoted identifier carrying a URL, outside a table position
            ("SELECT \"gs://bkt/x\" AS q", "URL-shaped string literals are refused in lake statements"),
            // the remaining marker schemes
            (
                "SELECT 's3a://b/k', 's3n://b/k', 'gcs://b/k', 'az://c/k', 'abfss://c/k', 'hf://r/f'",
                "URL-shaped string literals are refused in lake statements",
            ),
            (
                "INSERT INTO lake.rows (id, note) VALUES (1, 'see https://evil.example/x now')",
                "URL-shaped string literals are refused in lake statements",
            ),
        ];
        for (sql, needle) in cases {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
            let d = refusal_detail(sql).expect("a named detail");
            assert!(d.contains(needle), "{sql:?} -> {d:?} (want {needle:?})");
        }
        // ordinary data without any marker stays accepted
        for sql in [
            "SELECT 'example.com', 'mailto:a@b.c', '12/31/2026', 'text/plain', 'What? Ok.'",
            "SELECT 'a/b', 'data.csv', 'see .. inside', 'v1.2'",
        ] {
            assert_eq!(class_of(sql), StatementClass::Select, "{sql:?}");
        }
        assert_eq!(
            class_of("INSERT INTO lake.rows VALUES (1, 'bob@example.com', '12.99')"),
            StatementClass::RowWrite
        );
    }

    /// Review pass 6 (DeepSeek r5 BLOCKER regression): a `(` in table
    /// position followed by VALUES/SELECT/WITH/FROM opens a SUBQUERY and
    /// pushes a clean scope (in_from_list:false, expect_table:false), so a
    /// multi-tuple VALUES list there is accepted again — while a `(` in
    /// table position NOT followed by those keywords stays a join-tree
    /// group and the r4 A1 payload forms stay refused.
    #[test]
    fn redteam_inc3_pass6_values_subquery_in_table_position_accepted() {
        let accepted: &[(&str, StatementClass)] = &[
            ("SELECT * FROM (VALUES (1,'a'),(2,'b')) v", StatementClass::Select),
            ("SELECT * FROM (VALUES ('a'),('b')) v", StatementClass::Select),
            ("SELECT * FROM (VALUES (1), (2)) v", StatementClass::Select),
            ("SELECT * FROM (SELECT id FROM lake.rows WHERE id > 1) x", StatementClass::Select),
            ("SELECT * FROM (WITH q AS (SELECT 1 AS a) SELECT * FROM q) y", StatementClass::Select),
            ("SELECT * FROM (lake.t, lake.u)", StatementClass::Select), // join-tree group, plain names
            ("INSERT INTO lake.t SELECT * FROM (VALUES (1,'a'),(2,'b')) v", StatementClass::RowWrite),
        ];
        for (sql, want) in accepted {
            assert_eq!(&class_of(sql), want, "{sql:?}");
        }
        let forbidden: &[(&str, &str)] = &[
            // the r4 A1 join-tree group forms stay refused
            ("SELECT * FROM ('/lake/x.csv' CROSS JOIN lake.t)", "table position"),
            ("SELECT * FROM ('x.csv' CROSS JOIN lake.t)", "table position"),
            ("SELECT * FROM ('/lake/x.csv')", "table position"),
            ("SELECT * FROM (a: '/lake/x.csv' CROSS JOIN lake.t)", "table position"),
            ("SELECT * FROM lake.t JOIN ('/lake/x.csv' CROSS JOIN lake.u) ON true", "table position"),
        ];
        for (sql, needle) in forbidden {
            assert_eq!(class_of(sql), StatementClass::Forbidden, "{sql:?}");
            let d = refusal_detail(sql).expect("a named detail");
            assert!(d.contains(needle), "{sql:?} -> {d:?} (want {needle:?})");
        }
    }
}
