// Bank account identifiers. Hand-written. Matches can have few possible
// values, so they are never written to a baseline (`low_entropy`).

// An International Bank Account Number (ISO 13616), alone or in groups of
// four, found by the post-processor's own pass (`checksum_find`): a pattern
// starting with a letter pair and digits gives YARA no useful atom and costs
// more than the pass. The `checksum` post-processor keeps it when the country's registered
// length and the mod 97 check hold (one random string in 97 passes the check
// alone), and drops the published example IBANs in
// `stopwords/financial_core_published_examples.txt` (those on
// https://docs.stripe.com/testing and the English Wikipedia article
// "International Bank Account Number" as of 2026-12-01). An IBAN names one
// account, so one is a strong signal.
rule iban {
  meta:
    category = "financial"
    weight = 75
    tiers = "1:75,2:80,100:85"
    post = "checksum"
    checksum = "iban"
    checksum_allow = "financial_core_published_examples"
    checksum_find = true
    line_complete = true
    low_entropy = true
  condition:
    filesize >= 15
}

// A US ABA routing number after a routing label on its line. As for the card
// label rule, the pattern ends in two digits and an open run, and the `span`
// regex takes the whole run, which must be nine digits. Routing numbers
// name a bank, not an account, and are published, so this is weak alone; it
// shares the `bank_account` family with the account number rule.
rule us_routing_number {
  meta:
    category = "financial"
    weight = 40
    family = "bank_account"
    family_cap = 90
    post = "span,checksum"
    span_regex = "(?i)(?:routing|\\baba\\b|\\brtn\\b|transit)[^\\n0-9]{0,24}([0-9]{9})$"
    secret_group = 1
    checksum = "aba"
    line_complete = true
    low_entropy = true
  strings:
    $re = /(routing|aba|rtn|transit)[^\n0-9]{0,24}[0-9]{2}[0-9]*/ nocase
  condition:
    $re
}

// A bank account number after an account-number label on its line: the run
// of digits after the label, 6 to 17 of them. Account numbers have no check
// digit to test, so the label is the only evidence.
rule bank_account_number {
  meta:
    category = "financial"
    weight = 45
    family = "bank_account"
    family_cap = 90
    post = "span"
    span_regex = "(?i)\\b(?:account|acct|a/c)[ _.-]?(?:number|num|no\\.?|#)[^\\n0-9]{0,12}([0-9]{6,17})$"
    secret_group = 1
    line_complete = true
    low_entropy = true
  strings:
    $re = /(account|acct|a\/c)[ _.-]?(number|num|no\.?|#)[^\n0-9]{0,12}[0-9]{2}[0-9]*/ nocase
  condition:
    $re
}
