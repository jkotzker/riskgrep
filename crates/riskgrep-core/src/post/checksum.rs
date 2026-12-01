use super::{Post, PostResult};
use std::ops::Range;

/// The check a [`Checksum`] post-processor applies to a match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Scheme {
    /// A payment card number: 14 to 19 digits, optionally in groups joined
    /// by one kind of separator (space or `-`), whose leading digits and
    /// length belong to a card network's issuer range and whose last digit is
    /// the Luhn check digit.
    Card,
    /// An International Bank Account Number (ISO 13616): a country code
    /// whose registered IBAN length the match has, two check digits, and an
    /// account part, optionally in groups of four joined by spaces, with the
    /// whole passing the ISO 7064 mod 97-10 check.
    Iban,
    /// A US ABA routing transit number: nine digits whose first two are a
    /// Federal Reserve routing symbol (00 to 12, 21 to 32, 61 to 72, 80) and
    /// whose weighted digit sum (3, 7, 1) is a multiple of 10.
    Aba,
}

impl Scheme {
    pub fn parse(name: &str) -> Option<Scheme> {
        match name {
            "card" => Some(Scheme::Card),
            "iban" => Some(Scheme::Iban),
            "aba" => Some(Scheme::Aba),
            _ => None,
        }
    }
}

/// Keeps a match that is a valid identifier under its [`Scheme`] and stands
/// on its own: a match that continues a number or a word (a digit, letter,
/// or `_` next to it, or a decimal point between it and a digit) is dropped,
/// so the digits of a printed float or a longer number are not read as one.
/// A match whose normalised value (separators removed) is on the allow list,
/// such as a payment network's published test card number, is dropped too.
///
/// With [`find`](Checksum::find) set (card numbers and IBANs), the processor
/// finds its candidates itself in one linear pass over the content, as
/// `float_run` does, and the rule's condition is only a cheap trigger: a YARA
/// pattern that fires on every run of digits costs more than the pass. With
/// [`expiry`](Checksum::expiry) (card numbers) it keeps only a number followed
/// on its line by an expiry date.
pub struct Checksum {
    scheme: Scheme,
    allow: Vec<Vec<u8>>,
    find: bool,
    expiry: bool,
}

impl Checksum {
    /// `allow` holds values in any of the forms the scheme accepts; they are
    /// normalised here.
    pub fn new(scheme: Scheme, allow: &[String]) -> Self {
        let allow = allow
            .iter()
            .filter_map(|w| normalise(scheme, w.trim().as_bytes()))
            .collect();
        Checksum {
            scheme,
            allow,
            find: false,
            expiry: false,
        }
    }

    /// Find candidates in the content (see [`Post::runs`]): card numbers or
    /// IBANs; ignored for routing numbers, which need a label.
    pub fn find(mut self, find: bool) -> Self {
        self.find = find && self.scheme != Scheme::Aba;
        self
    }

    /// Keep a card number only when an expiry date (`MM/YY` or `MM/YYYY`)
    /// follows it on its line, after at most 12 bytes that are neither
    /// digits nor line feeds.
    pub fn expiry(mut self, expiry: bool) -> Self {
        self.expiry = expiry && self.scheme == Scheme::Card;
        self
    }

    /// The normalised value of `bytes` when it is valid under the scheme.
    pub fn valid(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let v = normalise(self.scheme, bytes)?;
        let ok = match self.scheme {
            Scheme::Card => card_issuer(&v) && luhn(&v),
            Scheme::Iban => iban_valid(&v),
            Scheme::Aba => aba_valid(&v),
        };
        ok.then_some(v)
    }
}

impl Post for Checksum {
    fn runs(&self, content: &[u8]) -> Option<Vec<Range<usize>>> {
        self.find.then(|| {
            let found = match self.scheme {
                Scheme::Iban => iban_candidates(content),
                _ => card_candidates(content),
            };
            found
                .into_iter()
                .filter(|m| matches!(self.apply(content, m.clone()), PostResult::Keep(_)))
                .collect()
        })
    }

    fn apply(&self, content: &[u8], m: Range<usize>) -> PostResult {
        let Some(hay) = content.get(m.clone()) else {
            return PostResult::Drop;
        };
        if !stands_alone(content, &m) {
            return PostResult::Drop;
        }
        if self.scheme == Scheme::Card && (continues_a_group(content, &m) || in_iban(content, &m)) {
            return PostResult::Drop;
        }
        if self.expiry && !expiry_follows(content, m.end) {
            return PostResult::Drop;
        }
        match self.valid(hay) {
            Some(v) if !self.allow.contains(&v) => PostResult::Keep(m),
            _ => PostResult::Drop,
        }
    }
}

/// Card-shaped tokens in one pass: a run of digit groups joined by single
/// separators of one kind (space or `-`), starting where no letter, digit, or
/// `_` precedes it. For each token, the longest leading run of whole groups
/// holding 14 to 19 digits that is a valid card number is the candidate (so
/// `<number> 123`, a code after the number, still yields the number), unless
/// a group of four or more digits follows it (a longer grouped number); a
/// token with no such prefix yields nothing.
pub fn card_candidates(content: &[u8]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut i = 0;
    let n = content.len();
    while i < n {
        let b = content[i];
        if !b.is_ascii_digit() || (i > 0 && word_byte(content[i - 1])) {
            i += 1;
            continue;
        }
        // Group ends (exclusive) and the digit count up to each.
        let mut ends: Vec<(usize, usize)> = Vec::new();
        let mut sep: Option<u8> = None;
        let mut j = i;
        let mut digits = 0usize;
        loop {
            let start = j;
            while j < n && content[j].is_ascii_digit() {
                j += 1;
            }
            digits += j - start;
            ends.push((j, digits));
            if digits > 19 || j + 1 >= n {
                break;
            }
            let s = content[j];
            if !matches!(s, b' ' | b'-') || sep.is_some_and(|x| x != s) {
                break;
            }
            if !content[j + 1].is_ascii_digit() {
                break;
            }
            sep = Some(s);
            j += 1;
        }
        let token_end = ends.last().map_or(i + 1, |e| e.0);
        let card = Checksum::new(Scheme::Card, &[]);
        if let Some((k, &(end, _))) = ends
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, (_, d))| (14..=19).contains(d))
            .find(|(_, (end, _))| card.valid(&content[i..*end]).is_some())
        {
            // A group of four or more digits after it makes it the start of
            // a longer grouped number; a shorter one (a code) does not.
            let next_group = ends.get(k + 1).map(|&(_, d)| d - ends[k].1);
            if next_group.is_none_or(|g| g < 4) {
                out.push(i..end);
            }
        }
        i = token_end.max(i + 1);
    }
    out
}

/// Whether an expiry date (`MM/YY` or `MM/YYYY`, spaces allowed around the
/// `/`) follows `at` on its line after 1 to 12 bytes that are neither digits
/// nor line feeds, and is not followed by a digit.
fn expiry_follows(content: &[u8], at: usize) -> bool {
    let mut i = at;
    while i < content.len() && i - at < 12 && !content[i].is_ascii_digit() && content[i] != b'\n' {
        i += 1;
    }
    if i == at || i >= content.len() || !content[i].is_ascii_digit() {
        return false;
    }
    let rest = &content[i..];
    let digit = |k: usize| rest.get(k).is_some_and(u8::is_ascii_digit);
    if !(digit(0) && digit(1)) {
        return false;
    }
    let month = (rest[0] - b'0') * 10 + (rest[1] - b'0');
    if !(1..=12).contains(&month) {
        return false;
    }
    let mut k = 2;
    if rest.get(k) == Some(&b' ') {
        k += 1;
    }
    if rest.get(k) != Some(&b'/') {
        return false;
    }
    k += 1;
    if rest.get(k) == Some(&b' ') {
        k += 1;
    }
    let year = (k..).take_while(|&j| digit(j)).count();
    matches!(year, 2 | 4) && (year == 2 || rest[k..k + 2] == *b"20")
}

/// IBAN-shaped tokens in one pass: two upper-case letters and two digits,
/// where no letter, digit, or `_` precedes them, then upper-case letters and
/// digits in single-space-separated groups; the longest leading part (whole
/// characters, spaces skipped) that is a valid IBAN is the candidate.
pub fn iban_candidates(content: &[u8]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let n = content.len();
    let alnum = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit();
    let mut i = 0;
    while i + 4 <= n {
        let starts = content[i].is_ascii_uppercase()
            && content[i + 1].is_ascii_uppercase()
            && content[i + 2].is_ascii_digit()
            && content[i + 3].is_ascii_digit()
            && (i == 0 || !word_byte(content[i - 1]));
        if !starts {
            i += 1;
            continue;
        }
        // Ends (exclusive) after each character, and the count so far.
        let mut ends: Vec<(usize, usize)> = Vec::new();
        let mut j = i;
        let mut chars = 0usize;
        // Characters in the current group, and whether groups are spaced.
        let mut group = 0usize;
        let mut spaced = false;
        while j < n && chars < 34 {
            if alnum(content[j]) {
                chars += 1;
                group += 1;
                j += 1;
                // A spaced IBAN's groups hold at most four characters.
                if spaced && group > 4 {
                    break;
                }
                ends.push((j, chars));
            } else if content[j] == b' ' && group == 4 && j + 1 < n && alnum(content[j + 1]) {
                spaced = true;
                group = 0;
                j += 1;
            } else {
                break;
            }
        }
        let iban = Checksum::new(Scheme::Iban, &[]);
        if let Some(&(end, _)) = ends
            .iter()
            .rev()
            .filter(|(_, c)| *c >= 15)
            .find(|(end, _)| iban.valid(&content[i..*end]).is_some())
        {
            out.push(i..end);
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

fn word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Whether the match at `m` is not part of a longer number or word.
fn stands_alone(content: &[u8], m: &Range<usize>) -> bool {
    let at = |i: usize| content.get(i).copied();
    if let Some(b) = m.start.checked_sub(1).and_then(at) {
        if word_byte(b) {
            return false;
        }
        let digit_before = m
            .start
            .checked_sub(2)
            .and_then(at)
            .is_some_and(|c| c.is_ascii_digit());
        if b == b'.' && digit_before {
            return false;
        }
    }
    if let Some(b) = at(m.end) {
        if word_byte(b) {
            return false;
        }
        if b == b'.' && at(m.end + 1).is_some_and(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    true
}

/// Whether a card-shaped match continues a grouped number to its left: the
/// byte before it is a space or `-` with a digit before that (`1234 4000 ...`).
fn continues_a_group(content: &[u8], m: &Range<usize>) -> bool {
    m.start >= 2
        && matches!(content[m.start - 1], b' ' | b'-')
        && content[m.start - 2].is_ascii_digit()
}

/// Whether the match lies inside a valid IBAN printed around it: some start
/// at or before it, within the 34 characters an IBAN can have, begins a
/// string of upper-case letters, digits, and single spaces that holds one.
fn in_iban(content: &[u8], m: &Range<usize>) -> bool {
    let ok = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ';
    let mut start = m.start;
    while start > 0 && ok(content[start - 1]) && m.start - start < 42 {
        start -= 1;
    }
    let mut end = m.end;
    while end < content.len() && ok(content[end]) && end - m.end < 42 {
        end += 1;
    }
    (start..m.start).any(|s| {
        let begins = content[s..].len() >= 4
            && content[s..s + 2].iter().all(u8::is_ascii_uppercase)
            && content[s + 2..s + 4].iter().all(u8::is_ascii_digit)
            && (s == 0 || !content[s - 1].is_ascii_alphanumeric());
        if !begins {
            return false;
        }
        let v: Vec<u8> = content[s..end]
            .iter()
            .copied()
            .filter(|&b| b != b' ')
            .collect();
        (15..=v.len().min(34)).any(|n| iban_valid(&v[..n]))
    })
}

/// The value with its separators removed, when the match has the scheme's
/// shape: digits (cards, routing numbers) or upper-case letters and digits
/// (IBANs), separated at most by one kind of separator, never at either end
/// or twice in a row.
fn normalise(scheme: Scheme, bytes: &[u8]) -> Option<Vec<u8>> {
    let seps: &[u8] = match scheme {
        Scheme::Card => b" -",
        Scheme::Iban => b" ",
        Scheme::Aba => b"",
    };
    let mut out = Vec::with_capacity(bytes.len());
    let mut sep: Option<u8> = None;
    let mut last_was_sep = true;
    for &b in bytes {
        if seps.contains(&b) {
            if last_was_sep || sep.is_some_and(|s| s != b) {
                return None;
            }
            sep = Some(b);
            last_was_sep = true;
            continue;
        }
        let ok = match scheme {
            Scheme::Iban => b.is_ascii_digit() || b.is_ascii_uppercase(),
            _ => b.is_ascii_digit(),
        };
        if !ok {
            return None;
        }
        out.push(b);
        last_was_sep = false;
    }
    if last_was_sep {
        return None;
    }
    Some(out)
}

/// The Luhn (mod 10) check over ASCII digits; false for anything else,
/// including an empty slice.
pub fn luhn(digits: &[u8]) -> bool {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let mut sum = 0u32;
    for (i, &d) in digits.iter().rev().enumerate() {
        let mut n = u32::from(d - b'0');
        if i % 2 == 1 {
            n *= 2;
            if n > 9 {
                n -= 9;
            }
        }
        sum += n;
    }
    sum.is_multiple_of(10)
}

fn prefix_num(digits: &[u8], n: usize) -> u32 {
    digits
        .iter()
        .take(n)
        .fold(0u32, |acc, d| acc * 10 + u32::from(d - b'0'))
}

/// Whether the leading digits and the length belong to a card network's
/// issuer range: Visa, Mastercard, American Express, Discover, Diners Club,
/// JCB, UnionPay, and Mir.
pub fn card_issuer(d: &[u8]) -> bool {
    let len = d.len();
    if !(14..=19).contains(&len) || !d.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let p1 = prefix_num(d, 1);
    let p2 = prefix_num(d, 2);
    let p3 = prefix_num(d, 3);
    let p4 = prefix_num(d, 4);
    let p6 = prefix_num(d, 6);
    // Visa: 4, 16 or 19 digits (13-digit Visa numbers are no longer issued,
    // and 13 digits is the length of an EAN-13 barcode).
    (p1 == 4 && matches!(len, 16 | 19))
        // Mastercard: 51-55 and 2221-2720, 16 digits.
        || (((51..=55).contains(&p2) || (2221..=2720).contains(&p4)) && len == 16)
        // American Express: 34 and 37, 15 digits.
        || ((p2 == 34 || p2 == 37) && len == 15)
        // Discover: 6011, 644-649, 65, and 622126-622925, 16 to 19 digits.
        || ((p4 == 6011 || (644..=649).contains(&p3) || p2 == 65
            || (622_126..=622_925).contains(&p6))
            && len >= 16)
        // Diners Club International: 300-305, 3095, 36, 38-39, 14 to 19 digits.
        || (((300..=305).contains(&p3) || p4 == 3095 || p2 == 36 || p2 == 38 || p2 == 39)
            && len >= 14)
        // JCB: 3528-3589, 16 to 19 digits.
        || ((3528..=3589).contains(&p4) && len >= 16)
        // UnionPay: 62, 16 to 19 digits.
        || (p2 == 62 && len >= 16)
        // Mir: 2200-2204, 16 to 19 digits.
        || ((2200..=2204).contains(&p4) && len >= 16)
}

/// IBAN length by country code, for the countries of the SWIFT IBAN registry
/// as listed in the English Wikipedia article "International Bank Account
/// Number" (2026-12-01); national formats outside the registry are not
/// included.
const IBAN_LENGTHS: &[(&[u8; 2], usize)] = &[
    (b"AD", 24),
    (b"AE", 23),
    (b"AL", 28),
    (b"AT", 20),
    (b"AZ", 28),
    (b"BA", 20),
    (b"BE", 16),
    (b"BG", 22),
    (b"BH", 22),
    (b"BI", 27),
    (b"BR", 29),
    (b"BY", 28),
    (b"CH", 21),
    (b"CR", 22),
    (b"CY", 28),
    (b"CZ", 24),
    (b"DE", 22),
    (b"DJ", 27),
    (b"DK", 18),
    (b"DO", 28),
    (b"EE", 20),
    (b"EG", 29),
    (b"ES", 24),
    (b"FI", 18),
    (b"FK", 18),
    (b"FO", 18),
    (b"FR", 27),
    (b"GB", 22),
    (b"GE", 22),
    (b"GI", 23),
    (b"GL", 18),
    (b"GR", 27),
    (b"GT", 28),
    (b"HN", 28),
    (b"HR", 21),
    (b"HU", 28),
    (b"IE", 22),
    (b"IL", 23),
    (b"IQ", 23),
    (b"IS", 26),
    (b"IT", 27),
    (b"JO", 30),
    (b"KW", 30),
    (b"KZ", 20),
    (b"LB", 28),
    (b"LC", 32),
    (b"LI", 21),
    (b"LT", 20),
    (b"LU", 20),
    (b"LV", 21),
    (b"LY", 25),
    (b"MC", 27),
    (b"MD", 24),
    (b"ME", 22),
    (b"MK", 19),
    (b"MN", 20),
    (b"MR", 27),
    (b"MT", 31),
    (b"MU", 30),
    (b"NI", 28),
    (b"NL", 18),
    (b"NO", 15),
    (b"OM", 23),
    (b"PK", 24),
    (b"PL", 28),
    (b"PS", 29),
    (b"PT", 25),
    (b"QA", 29),
    (b"RO", 24),
    (b"RS", 22),
    (b"RU", 33),
    (b"SA", 24),
    (b"SC", 31),
    (b"SD", 18),
    (b"SE", 24),
    (b"SI", 19),
    (b"SK", 24),
    (b"SM", 27),
    (b"SO", 23),
    (b"ST", 25),
    (b"SV", 28),
    (b"TL", 23),
    (b"TN", 24),
    (b"TR", 26),
    (b"UA", 29),
    (b"VA", 22),
    (b"VG", 24),
    (b"XK", 20),
    (b"YE", 30),
];

/// Countries whose BBAN (the part after the check digits) is digits only, in
/// the SWIFT IBAN registry's structures.
const IBAN_DIGIT_BBAN: &[&[u8; 2]] = &[
    b"AE", b"AT", b"BA", b"BE", b"BI", b"CZ", b"DE", b"DJ", b"DK", b"EE", b"EG", b"ES", b"FI",
    b"FO", b"GL", b"HR", b"HU", b"IL", b"IS", b"LT", b"LY", b"ME", b"MN", b"NO", b"PL", b"PT",
    b"RS", b"SD", b"SE", b"SI", b"SK", b"SO", b"TL", b"TN", b"XK",
];

/// Countries whose BBAN is a four-letter bank code and then digits.
const IBAN_LETTER_BANK: &[&[u8; 2]] = &[b"GB", b"HN", b"IE", b"NI", b"NL"];

/// Whether the BBAN has the character classes its country's registry entry
/// gives, for the countries listed above; other countries are checked by
/// length and check digits alone.
fn bban_shape(v: &[u8]) -> bool {
    let (cc, bban) = (&v[..2], &v[4..]);
    if IBAN_DIGIT_BBAN.iter().any(|c| c[..] == *cc) {
        return bban.iter().all(u8::is_ascii_digit);
    }
    if IBAN_LETTER_BANK.iter().any(|c| c[..] == *cc) {
        return bban[..4].iter().all(u8::is_ascii_uppercase)
            && bban[4..].iter().all(u8::is_ascii_digit);
    }
    true
}

/// The ISO 13616 check: a registered country code and length, two check
/// digits, the country's BBAN structure where it is listed (`bban_shape`),
/// and the rearranged number (letters as 10 to 35) equal to 1 mod 97.
pub fn iban_valid(v: &[u8]) -> bool {
    if v.len() < 15
        || !v[..2].iter().all(u8::is_ascii_uppercase)
        || !v
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return false;
    }
    if !v[2..4].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let Some(&(_, len)) = IBAN_LENGTHS.iter().find(|(c, _)| c[..] == v[..2]) else {
        return false;
    };
    if v.len() != len || !bban_shape(v) {
        return false;
    }
    let mut rem = 0u32;
    for &b in v[4..].iter().chain(&v[..4]) {
        rem = if b.is_ascii_digit() {
            (rem * 10 + u32::from(b - b'0')) % 97
        } else {
            (rem * 100 + u32::from(b - b'A') + 10) % 97
        };
    }
    rem == 1
}

/// The ABA routing number check; false for anything but nine ASCII digits.
pub fn aba_valid(v: &[u8]) -> bool {
    if v.len() != 9 || !v.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let d: Vec<u32> = v.iter().map(|b| u32::from(b - b'0')).collect();
    let symbol = d[0] * 10 + d[1];
    if !matches!(symbol, 0..=12 | 21..=32 | 61..=72 | 80) {
        return false;
    }
    let sum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + d[2] + d[5] + d[8];
    sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A number with a valid Luhn check digit appended to `body`.
    fn with_check(body: &str) -> String {
        (0..10)
            .map(|c| format!("{body}{c}"))
            .find(|s| luhn(s.as_bytes()))
            .unwrap()
    }

    fn keep(c: &Checksum, text: &str, m: Range<usize>) -> bool {
        matches!(c.apply(text.as_bytes(), m), PostResult::Keep(_))
    }

    fn whole(c: &Checksum, text: &str) -> bool {
        keep(c, text, 0..text.len())
    }

    #[test]
    fn the_exported_checks_reject_other_bytes_without_panicking() {
        for bad in [&b"12345678 "[..], b"4000x00000000000", b"", b"\xff"] {
            assert!(!luhn(bad), "{bad:?}");
            assert!(!card_issuer(bad), "{bad:?}");
            assert!(!aba_valid(bad), "{bad:?}");
        }
        for bad in [
            &b"DE89 3704 0044 0532 0130 00"[..],
            b"de89370400440532013000",
            b"DE8937040044053201300!",
            b"\x00\x00",
        ] {
            assert!(!iban_valid(bad), "{bad:?}");
        }
    }

    #[test]
    fn luhn_and_issuer_ranges() {
        let c = Checksum::new(Scheme::Card, &[]);
        for body in [
            "400000000000000",    // Visa 16
            "510000000000000",    // Mastercard 51
            "222100000000000",    // Mastercard 2-series
            "34000000000000",     // Amex 15
            "601100000000000",    // Discover
            "3600000000000",      // Diners 14
            "352800000000000",    // JCB
            "620000000000000",    // UnionPay
            "220000000000000",    // Mir
            "400000000000000000", // Visa 19
        ] {
            let n = with_check(body);
            assert!(whole(&c, &n), "{n}");
            // The same digits with a wrong check digit.
            let last = n.as_bytes()[n.len() - 1];
            let wrong = format!("{}{}", &n[..n.len() - 1], (last - b'0' + 1) % 10);
            assert!(!whole(&c, &wrong), "{wrong}");
        }
        // Valid Luhn, but no network issues this prefix or length.
        for body in ["100000000000000", "900000000000000", "40000000000000"] {
            let n = with_check(body);
            assert!(!whole(&c, &n), "{n}");
        }
    }

    #[test]
    fn candidates_are_found_in_one_pass() {
        let n = with_check("400000000000000");
        let spaced = format!("{} {} {} {}", &n[..4], &n[4..8], &n[8..12], &n[12..]);
        let text = format!(
            "a {n} b\nx{n}\n0.{n}\n{spaced} 123\n{}\n{n}5\n",
            spaced.replace(' ', "-")
        );
        let c = Checksum::new(Scheme::Card, &[]).find(true);
        let found: Vec<&str> = c
            .runs(text.as_bytes())
            .unwrap()
            .into_iter()
            .map(|r| &text[r])
            .collect();
        let dashed = spaced.replace(' ', "-");
        assert_eq!(found, [n.as_str(), spaced.as_str(), dashed.as_str()]);
        // The leading groups of a longer grouped number are not a card.
        let longer = format!("{spaced} 1234\n{n} 1234\n");
        assert!(c.runs(longer.as_bytes()).unwrap().is_empty());
        // Without `find` the rule's own matches are used.
        assert!(Checksum::new(Scheme::Card, &[])
            .runs(text.as_bytes())
            .is_none());
    }

    #[test]
    fn ibans_are_found_in_one_pass() {
        let de = make_iban("DE", "370400440532013000");
        let grouped: Vec<String> = de
            .as_bytes()
            .chunks(4)
            .map(|g| String::from_utf8(g.to_vec()).unwrap())
            .collect();
        let grouped = grouped.join(" ");
        // Upper-case hex words joined by spaces are not one IBAN.
        let text = format!(
            "IBAN: {grouped} BIC X\nx{de}\n{de};1.00\n{} 0123456789ABCDEF\n{} {}\n",
            &de[..16],
            &de[..4],
            &de[4..]
        );
        let c = Checksum::new(Scheme::Iban, &[]).find(true);
        let found: Vec<&str> = c
            .runs(text.as_bytes())
            .unwrap()
            .into_iter()
            .map(|r| &text[r])
            .collect();
        assert_eq!(found, [grouped.as_str(), de.as_str()]);
    }

    #[test]
    fn expiry_after_the_number() {
        let n = with_check("400000000000000");
        let c = Checksum::new(Scheme::Card, &[]).find(true).expiry(true);
        let count = |text: &str| c.runs(text.as_bytes()).unwrap().len();
        for ok in [",08/29,123", " 08/2029", " exp 12 / 27", "|01/30"] {
            assert_eq!(count(&format!("{n}{ok}\n")), 1, "{ok}");
        }
        for no in [
            "",
            ",13/29",
            ",08/2",
            "\n08/29",
            ",08-29",
            " 123 08/29",
            ",08/291",
        ] {
            assert_eq!(count(&format!("{n}{no}\n")), 0, "{no}");
        }
    }

    #[test]
    fn separators_are_one_kind_between_digits() {
        let c = Checksum::new(Scheme::Card, &[]);
        let n = with_check("400000000000000");
        let spaced = format!("{} {} {} {}", &n[..4], &n[4..8], &n[8..12], &n[12..]);
        let dashed = spaced.replace(' ', "-");
        assert!(whole(&c, &spaced));
        assert!(whole(&c, &dashed));
        let mixed = format!("{}-{} {} {}", &n[..4], &n[4..8], &n[8..12], &n[12..]);
        assert!(!whole(&c, &mixed));
        assert!(!whole(&c, &format!("{}  {}", &n[..4], &n[4..])));
    }

    #[test]
    fn a_match_inside_a_longer_number_or_word_is_dropped() {
        let c = Checksum::new(Scheme::Card, &[]);
        let n = with_check("400000000000000");
        let at = |text: &str| {
            let s = text.find(&n).unwrap();
            keep(&c, text, s..s + n.len())
        };
        assert!(at(&format!("card: {n}\n")));
        assert!(at(&format!("\"{n}\",")));
        assert!(at(&format!("{n}, 12/27")));
        assert!(at(&format!("ends with {n}.")));
        assert!(!at(&format!("0.{n}")));
        assert!(!at(&format!("{n}.5")));
        assert!(!at(&format!("x{n}")));
        assert!(!at(&format!("{n}7")));
        assert!(!at(&format!("_{n}")));
        // A group of a longer grouped number.
        assert!(!at(&format!("1234 {n}")));
    }

    #[test]
    fn digits_inside_an_iban_are_not_a_card() {
        let c = Checksum::new(Scheme::Card, &[]);
        // A GB IBAN whose 14 grouped digits, after the four-letter bank
        // code, pass as a Diners Club number.
        let found = (0..5000u64).find_map(|k| {
            let v = make_iban(
                "GB",
                &format!("WEST{:014}", 36_000_000_000_000u64 + k * 7919),
            );
            let grouped: Vec<String> = v
                .as_bytes()
                .chunks(4)
                .map(|g| String::from_utf8(g.to_vec()).unwrap())
                .collect();
            let text = format!("IBAN {}\n", grouped.join(" "));
            let m = 15..text.len() - 1;
            let n: String = text[m.clone()].chars().filter(|c| *c != ' ').collect();
            (card_issuer(n.as_bytes()) && luhn(n.as_bytes())).then_some((text, m))
        });
        let (text, m) = found.expect("some IBAN's digits pass as a card");
        assert!(!continues_a_group(text.as_bytes(), &m));
        assert!(!keep(&c, &text, m.clone()));
        // The same digits on their own are a card.
        let alone = format!("card {}\n", &text[m]);
        assert!(keep(&c, &alone, 5..alone.len() - 1));
    }

    #[test]
    fn allow_list_drops_listed_values_in_any_form() {
        let n = with_check("400000000000000");
        let spaced = format!("{} {} {} {}", &n[..4], &n[4..8], &n[8..12], &n[12..]);
        let c = Checksum::new(Scheme::Card, std::slice::from_ref(&spaced));
        assert!(!whole(&c, &n));
        assert!(!whole(&c, &spaced));
        let other = with_check("400000000000001");
        assert!(whole(&c, &other));
    }

    /// An IBAN for `country` and `bban` with correct check digits.
    fn make_iban(country: &str, bban: &str) -> String {
        (0..100)
            .map(|k| format!("{country}{k:02}{bban}"))
            .find(|s| iban_valid(s.as_bytes()))
            .unwrap()
    }

    #[test]
    fn iban_country_length_and_mod_97() {
        let c = Checksum::new(Scheme::Iban, &[]);
        let de = make_iban("DE", "370400440532013000");
        assert_eq!(de.len(), 22);
        assert!(whole(&c, &de));
        let grouped: Vec<String> = de
            .as_bytes()
            .chunks(4)
            .map(|g| String::from_utf8(g.to_vec()).unwrap())
            .collect();
        assert!(whole(&c, &grouped.join(" ")));
        let gb = make_iban("GB", "WEST12345698765432");
        assert!(whole(&c, &gb));
        // Countries added to the registry more recently.
        assert!(whole(&c, &make_iban("MN", "1234123456789123")));
        assert!(whole(&c, &make_iban("NI", "BAPR00000013000003558124")));
        // Wrong check digits, wrong length for the country, unknown country,
        // and lower case.
        let wrong = format!(
            "{}{}",
            &de[..2],
            if &de[2..4] == "00" { "01" } else { "00" }
        ) + &de[4..];
        assert!(!whole(&c, &wrong));
        assert!(!whole(&c, &format!("{de}0")));
        assert!(!whole(&c, &format!("ZZ00{}", &de[4..])));
        // A letter where the country's account number has digits.
        let be_hex = (0..100)
            .map(|k| format!("BE{k:02}0123456789AB"))
            .find(|v| {
                let mut rem = 0u32;
                for &b in v.as_bytes()[4..].iter().chain(&v.as_bytes()[..4]) {
                    rem = if b.is_ascii_digit() {
                        (rem * 10 + u32::from(b - b'0')) % 97
                    } else {
                        (rem * 100 + u32::from(b - b'A') + 10) % 97
                    };
                }
                rem == 1
            })
            .unwrap();
        assert!(!whole(&c, &be_hex));
        assert!(!whole(&c, &de.to_ascii_lowercase()));
    }

    #[test]
    fn aba_routing_numbers() {
        let c = Checksum::new(Scheme::Aba, &[]);
        // Make the last digit satisfy the weighted check.
        let make = |body: &str| {
            (0..10)
                .map(|k| format!("{body}{k}"))
                .find(|s| aba_valid(s.as_bytes()))
                .unwrap()
        };
        let ok = make("02100002");
        assert!(whole(&c, &ok));
        let last = ok.as_bytes()[8];
        let wrong = format!("{}{}", &ok[..8], (last - b'0' + 1) % 10);
        assert!(!whole(&c, &wrong));
        // A routing symbol outside the assigned ranges.
        let bad_symbol = (0..10)
            .map(|k| format!("1500000{k}0"))
            .find(|s| {
                let d: Vec<u32> = s.bytes().map(|b| u32::from(b - b'0')).collect();
                (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + d[2] + d[5] + d[8])
                    .is_multiple_of(10)
            })
            .unwrap();
        assert!(!whole(&c, &bad_symbol));
        assert!(!whole(&c, &format!("{ok}0")));
    }
}
