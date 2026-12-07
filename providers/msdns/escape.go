package msdns

import "github.com/DNSControl/dnscontrol/v5/pkg/powershell/utils"

// escapePS returns s as a PowerShell single-quoted string, so record data
// such as $(...) stays literal text.
func escapePS(s string) string {
	return utils.QuoteArg(s)
}
