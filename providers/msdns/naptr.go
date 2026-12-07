package msdns

// NAPTR records are not supported by the PowerShell module.
// Until this bug is fixed we use old-school commands instead.

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strconv"

	dnsrdatav2 "codeberg.org/miekg/dns/rdata"
	"github.com/DNSControl/dnscontrol/v5/models"
	"github.com/DNSControl/dnscontrol/v5/pkg/printer"
)

// dnscmdCheck turns a failed dnscmd, which PowerShell does not treat as an
// error, into an error on stderr.
const dnscmdCheck = ` ; if ($LASTEXITCODE) { Write-Error "dnscmd failed with exit code $LASTEXITCODE" }`

func generatePSCreateNaptr(dnsServerName, domain string, rec *models.RecordConfig) string {
	var computername string
	if dnsServerName != "" {
		computername = escapePS(dnsServerName) + " "
	}

	n := rec.AsNAPTR()
	var b bytes.Buffer
	fmt.Fprintf(&b, `$zoneName    = %s ; `, escapePS(domain))
	fmt.Fprintf(&b, `$rrName      = %s ; `, escapePS(rec.Name))
	fmt.Fprintf(&b, `$Order       = %d ; `, n.Order)
	fmt.Fprintf(&b, `$Preference  = %d ; `, n.Preference)
	fmt.Fprintf(&b, `$Flags       = %s ; `, escapePS(n.Flags))
	fmt.Fprintf(&b, `$Service     = %s ; `, escapePS(n.Service))
	fmt.Fprintf(&b, `$Regex       = %s ; `, escapePS(n.Regexp))
	fmt.Fprintf(&b, `$Replacement = %s ; `, escapePS(n.Replacement))
	fmt.Fprintf(&b, `dnscmd %s/recordadd $zoneName $rrName %d naptr $Order $Preference $Flags $Service $Regex $Replacement`, computername, rec.TTL)
	b.WriteString(dnscmdCheck)
	return b.String()
}

func generatePSDeleteNaptr(dnsServerName, domain string, rec *models.RecordConfig) string {
	n := rec.AsNAPTR()
	target := n.Replacement
	if target == "" {
		target = "."
	}

	var computername string
	if dnsServerName != "" {
		computername = escapePS(dnsServerName) + " "
	}

	var b bytes.Buffer
	fmt.Fprintf(&b, `$zoneName    = %s ; `, escapePS(domain))
	fmt.Fprintf(&b, `$rrName      = %s ; `, escapePS(rec.Name))
	fmt.Fprintf(&b, `$Order       = %d ; `, n.Order)
	fmt.Fprintf(&b, `$Preference  = %d ; `, n.Preference)
	fmt.Fprintf(&b, `$Flags       = %s ; `, escapePS(n.Flags))
	fmt.Fprintf(&b, `$Service     = %s ; `, escapePS(n.Service))
	fmt.Fprintf(&b, `$Regex       = %s ; `, escapePS(n.Regexp))
	fmt.Fprintf(&b, `$Replacement = %s ; `, escapePS(target))
	fmt.Fprintf(&b, `dnscmd %s/recorddelete $zoneName $rrName naptr $Order $Preference $Flags $Service $Regex $Replacement /f`, computername)
	b.WriteString(dnscmdCheck)
	return b.String()
}

// decoding

func decodeRecordDataNaptr(s string) (dnsrdatav2.NAPTR, error) {
	// These strings look like this:
	// C8AFB0B30153075349502B4432540474657374165F7369702E5F7463702E6578616D706C652E6F72672E
	// The first 2 groups of 16 bits (4 hex digits) are uint16.
	// The rest are 4 length-prefixed strings.
	// The string should be entirely consumed.
	var n dnsrdatav2.NAPTR
	var err error

	if s, n.Order, err = eatUint16(s); err != nil {
		return n, err
	}
	if s, n.Preference, err = eatUint16(s); err != nil {
		return n, err
	}
	if s, n.Flags, err = eatString(s); err != nil {
		return n, err
	}
	if s, n.Service, err = eatString(s); err != nil {
		return n, err
	}
	if s, n.Regexp, err = eatString(s); err != nil {
		return n, err
	}
	if s, n.Replacement, err = eatString(s); err != nil {
		return n, err
	}

	// At this point we should have consumed the entire string.
	if s != "" {
		printer.Printf("WARNING: REMAINDER:=%q\n", s)
	}

	return n, nil
}

// eatUint16 consumes the first 16 bits of the string, returns it as a
// uint16, and returns the remaining bytes of the string.
func eatUint16(s string) (string, uint16, error) {
	if len(s) < 4 {
		return s, 0, fmt.Errorf("NAPTR data truncated: want uint16, have %q", s)
	}
	value, err := strconv.ParseUint(s[2:4]+s[0:2], 16, 16)
	if err != nil {
		return s, 0, fmt.Errorf("NAPTR data: bad uint16 %q: %w", s[0:4], err)
	}
	return s[4:], uint16(value), nil
}

// eatString consumes an encoded string (8-bit length byte, then the string).
func eatString(s string) (string, string, error) {
	if len(s) < 2 {
		return s, "", fmt.Errorf("NAPTR data truncated: want length byte, have %q", s)
	}
	sl, err := strconv.ParseUint(s[:2], 16, 8)
	if err != nil {
		return s, "", fmt.Errorf("NAPTR data: bad length byte %q: %w", s[:2], err)
	}
	last := 2 + int(sl)*2
	if len(s) < last {
		return s, "", fmt.Errorf("NAPTR data truncated: want %d bytes, have %q", sl, s[2:])
	}
	ret, err := hex.DecodeString(s[2:last])
	if err != nil {
		return s, "", fmt.Errorf("NAPTR data: bad hex %q: %w", s[2:last], err)
	}
	return s[last:], string(ret), nil
}
