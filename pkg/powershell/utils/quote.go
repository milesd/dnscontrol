// Copyright (c) 2017 Gorillalabs. All rights reserved.

package utils

import "strings"

// singleQuoteEscaper doubles every character PowerShell treats as a single
// quote: the apostrophe and the curly quotes U+2018 to U+201B.
var singleQuoteEscaper = strings.NewReplacer(
	"'", "''",
	"‘", "‘‘",
	"’", "’’",
	"‚", "‚‚",
	"‛", "‛‛",
)

// QuoteArg returns s as a PowerShell single-quoted string. PowerShell
// expands nothing inside single quotes, so $, ` and " stay literal.
func QuoteArg(s string) string {
	return "'" + singleQuoteEscaper.Replace(s) + "'"
}
