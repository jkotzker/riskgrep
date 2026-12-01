// Payment card numbers. Hand-written.
//
// A card number is 14 to 19 digits, alone or in groups of four (American
// Express 4-6-5, Diners Club 4-6-4) joined by one kind of separator, a space
// or `-`. The `checksum` post-processor keeps a match only when its leading
// digits and length are in a card network's issuer range and its last digit
// is the Luhn check digit, and drops one that continues a longer number or
// word (the digits of a printed float) and the payment processors' published test card
// numbers (`stopwords/financial_core_published_examples.txt`, every number
// with a valid issuer range and check digit on https://docs.stripe.com/testing
// and https://developer.paypal.com/braintree/docs/reference/general/testing
// as of 2026-12-01). About one random number in ten passes the Luhn check, so
// a bare number is a weak signal; a label before it or an expiry date after it
// on the same line makes it a strong one.
//
// The rules share the `payment_card` family: one number found by more than
// one of them counts once towards the family's cap. Matches can have few
// possible values, so they are never written to a baseline (`low_entropy`).

// A bare card number. Weak by count: one, 2 to 99, and 100 or more. No
// YARA pattern is used: one that fires on every run of digits costs more than
// the post-processor's own pass (`checksum_find`), as for `printed_float_run`
// in the biometric ruleset. The condition only skips files too small to hold
// a number.
rule payment_card_number {
  meta:
    category = "financial"
    weight = 25
    tiers = "1:25,2:40,100:55"
    family = "payment_card"
    family_cap = 95
    post = "checksum"
    checksum = "card"
    checksum_allow = "financial_core_published_examples"
    checksum_find = true
    line_complete = true
    low_entropy = true
  condition:
    filesize >= 14
}

// A card number after a card label on its line (`Card number:`,
// `"card_number": "`, `cc_num=`). The pattern ends in two digits and an
// open run: with a longer required run of digits, YARA takes its atoms from
// the digits and the rule costs as much as a pattern on every number (and so
// do two-letter labels such as `cc` alone); the `span` regex then takes the
// number itself.
rule payment_card_labelled {
  meta:
    category = "financial"
    weight = 85
    family = "payment_card"
    family_cap = 95
    post = "span,checksum"
    span_regex = "(?i)(?:card|credit|debit|visa|mastercard|amex|cvv|cvc|cc[ _-]?num)[^\\n0-9]{0,24}((?:[2-6][0-9]{3}(?:[ -]?[0-9]{4}){2}[ -]?[0-9]{2,7}|3[0-9]{3}[ -]?[0-9]{6}[ -]?[0-9]{4,5}))"
    secret_group = 1
    checksum = "card"
    checksum_allow = "financial_core_published_examples"
    line_complete = true
    low_entropy = true
  strings:
    $re = /(card|credit|debit|visa|mastercard|amex|cvv|cvc|cc[ _-]?num)[^\n0-9]{0,24}[2-6][0-9][0-9 -]*/ nocase
  condition:
    $re
}

// A card number followed on its line by an expiry date (`MM/YY` or
// `MM/YYYY`), as in a row of `number,expiry,code`. Found by the same pass as
// the bare number (`checksum_expiry` keeps those with a date after them),
// since a pattern starting with digits costs more than the pass.
rule payment_card_with_expiry {
  meta:
    category = "financial"
    weight = 85
    family = "payment_card"
    family_cap = 95
    post = "checksum"
    checksum = "card"
    checksum_allow = "financial_core_published_examples"
    checksum_find = true
    checksum_expiry = true
    line_complete = true
    low_entropy = true
  strings:
    $date = /(0[1-9]|1[0-2]) ?\/ ?(20)?[0-9]{2}/
  condition:
    $date
}
