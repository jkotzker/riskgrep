// Financial export files recognised by structure. Hand-written. Each holds an
// account's transactions, so one is a strong signal.

// OFX (Open Financial Exchange) and QFX (Quicken's OFX) statements: the OFX
// 1.x SGML header (`OFXHEADER:100`) at the start of the file, or the OFX 2.x
// processing instruction (`<?OFX OFXHEADER="200" ...?>`) after the XML
// declaration, and a statement element (a transaction or an account).
rule ofx_statement {
  meta:
    category = "financial"
    weight = 85
    unmaskable = true
  strings:
    $hdr_sgml = "OFXHEADER:100"
    $hdr_xml = /<\?OFX[ \t]+OFXHEADER="?200/
    $stmt = /<(STMTTRN|BANKACCTFROM|CCACCTFROM|INVACCTFROM)>/ nocase
  condition:
    ($hdr_sgml in (0..16) or $hdr_xml in (0..256)) and $stmt
}

// QIF (Quicken Interchange Format): a `!Type:` header for an account type on
// the first line, and at least one record ended by a `^` line.
rule qif_file {
  meta:
    category = "financial"
    weight = 85
    unmaskable = true
  strings:
    $hdr = /!Type:(Bank|Cash|CCard|Invst|Oth A|Oth L)[ \t]*\r?\n/
    $end = /\n\^[ \t]*\r?\n/
  condition:
    $hdr in (0..3) and $end
}

// A bank or card statement exported as CSV: the first line is a header row
// (with a data line after it) naming a date column, a description column, an
// amount column, and a balance or a second date (posting or value date)
// column, in any order, in English, German, Dutch, French, or Spanish. Column
// names follow published export formats (bank and budgeting-app import
// documentation); an ordinary expense or sales table lacks the balance or
// second date. A header after preamble lines (some German banks put the
// account's details first) is not read.
rule statement_csv_header {
  meta:
    category = "financial"
    weight = 70
    unmaskable = true
  strings:
    $hdr = /(\xEF\xBB\xBF)?[^\r\n]{10,600}\r?\n[^\r\n]/
    $sep = /[,;\t]/
    $date = /\b(date|datum|buchungstag|buchungsdatum|valutadatum|fecha)\b/ nocase
    $desc = /\b(description|memo|payee|details|narrative|merchant|omschrijving|verwendungszweck|buchungstext|libell(e|\xC3\xA9)|concepto|beschreibung)\b/ nocase
    $amt = /\b(amount|debit|credit|withdrawals?|deposits?|money in|money out|betrag|bedrag|montant|importe|af bij)\b/ nocase
    $more = /\b(balance|running bal\.?|saldo|solde|post(ed|ing)? date|value date|completed date|valuta|wertstellung)\b/ nocase
  condition:
    $hdr at 0 and $sep in (0..!hdr[1]) and $date in (0..!hdr[1])
      and $desc in (0..!hdr[1]) and $amt in (0..!hdr[1]) and $more in (0..!hdr[1])
}

// Labels of US tax forms (W-2, 1099) and payslips. Weak by count: one, 2 to
// 99, and 100 or more; a tax article names a few, a form most of them.
rule tax_payroll_labels {
  meta:
    category = "financial"
    weight = 10
    tiers = "1:10,2:35,100:55"
  strings:
    $hit1 = "Wages, tips, other compensation" nocase
    $hit2 = "Federal income tax withheld" nocase
    $hit3 = "Social security wages" nocase
    $hit4 = "Social security tax withheld" nocase
    $hit5 = "Medicare wages and tips" nocase
    $hit6 = "Medicare tax withheld" nocase
    $hit7 = "Employer identification number" nocase
    $hit8 = "Nonemployee compensation" nocase
    $hit9 = "Payer's TIN" nocase
    $hit10 = "Recipient's TIN" nocase
    $hit11 = "Gross pay" nocase
    $hit12 = "Net pay" nocase
    $hit13 = "Earnings statement" nocase
    $hit14 = "Pay period" nocase
  condition:
    any of them
}
