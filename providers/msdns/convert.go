package msdns

// Convert the provider's native record description to models.RecordConfig.

import (
	"encoding/json"
	"fmt"
	"net/netip"

	dnsv2 "codeberg.org/miekg/dns"
	"github.com/DNSControl/dnscontrol/v5/models"
)

// extractProps and collects Name/Value pairs into maps for easier access.
func extractProps(cip []ciProperty) (map[string]string, map[string]uint32, error) {
	// Sadly this structure is dynamic JSON i.e. .Value could be an int, string,
	// or a map. We peek at the first byte to guess at the contents.

	// We store strings in sprops, numbers in uprops. Maps are special: Currently
	// the only map we decode is a map with the same duration in many units. We
	// simply pick the Seconds unit and store it as a number.

	sprops := map[string]string{}
	uprops := map[string]uint32{}
	for _, p := range cip {
		name := p.Name
		if len(p.Value) == 0 {
			// Empty string? Skip it.
		} else if p.Value[0] == '"' {
			// First byte is a quote. Must be a string.
			var svalue string
			err := json.Unmarshal(p.Value, &svalue)
			if err != nil {
				return nil, nil, fmt.Errorf("could not unmarshal string value=%q: %w", p.Value, err)
			}
			sprops[name] = svalue
		} else if p.Value[0] == '{' {
			// First byte is {.  Must be a map.
			var dvalue ciValueDuration
			err := json.Unmarshal(p.Value, &dvalue)
			if err != nil {
				return nil, nil, fmt.Errorf("could not unmarshal duration value=%q: %w", p.Value, err)
			}
			uprops[name] = uint32(dvalue.TotalSeconds)
		} else {
			// Assume it is a number.
			var uvalue uint32
			err := json.Unmarshal(p.Value, &uvalue)
			if err != nil {
				return nil, nil, fmt.Errorf("could not unmarshal uint value=%q: %w", p.Value, err)
			}
			uprops[name] = uvalue
		}
	}
	return sprops, uprops, nil
}

// nativeToRecords takes a DNS record from DNS and returns a native RecordConfig struct.
// It returns (nil, nil) for records that should be ignored.
func nativeToRecords(dc *models.DomainConfig, nr nativeRecord) (*models.RecordConfig, error) {
	label := dc.LabelFromShort(nr.HostName)
	ttl := uint32(nr.TimeToLive.TotalSeconds)

	sprops, uprops, err := extractProps(nr.RecordData.CimInstanceProperties)
	if err != nil {
		return nil, err
	}

	var rc *models.RecordConfig
	switch rtype := nr.RecordType; rtype {
	case "A":
		contents := sprops["IPv4Address"]
		ip, e := netip.ParseAddr(contents)
		if e != nil || !ip.Is4() {
			return nil, fmt.Errorf("invalid IP in A record: %q", contents)
		}
		rc, err = dc.NewRecordConfig(label, ttl, dnsv2.TypeA, ip)
	case "AAAA":
		contents := sprops["IPv6Address"]
		ip, e := netip.ParseAddr(contents)
		if e != nil || !ip.Is6() {
			return nil, fmt.Errorf("invalid IPv6 in AAAA record: %q", contents)
		}
		rc, err = dc.NewRecordConfig(label, ttl, dnsv2.TypeAAAA, ip)
	case "CNAME":
		rc, err = dc.NewRecordConfig(label, ttl, dnsv2.TypeCNAME, sprops["HostNameAlias"])
	case "MX":
		rc, err = dc.NewRecordConfig(label, ttl, dnsv2.TypeMX, uprops["Preference"], sprops["MailExchange"])
	case "NS":
		rc, err = dc.NewRecordConfig(label, ttl, dnsv2.TypeNS, sprops["NameServer"])
	case "NAPTR":
		n, e := decodeRecordDataNaptr(sprops["Data"])
		if e != nil {
			return nil, e
		}
		rc, err = dc.NewRecordConfig(label, ttl, dnsv2.TypeNAPTR,
			n.Order, n.Preference, n.Flags, n.Service, n.Regexp, n.Replacement)
	case "PTR":
		rc, err = dc.NewRecordConfig(label, ttl, dnsv2.TypePTR, sprops["PtrDomainName"])
	case "SRV":
		rc, err = dc.NewRecordConfig(label, ttl, dnsv2.TypeSRV,
			uprops["Priority"], uprops["Weight"], uprops["Port"], sprops["DomainName"])
	case "SOA":
		// We discard SOA records for now. Windows DNS doesn't let us delete
		// them and they get in the way of integration tests. In the future,
		// we should support SOA records by (1) ignoring them in the
		// integration tests. (2) generatePSModify will have to special-case
		// updates.
		return nil, nil
	case "TXT":
		rc, err = dc.NewRecordConfig(label, ttl, dnsv2.TypeTXT, sprops["DescriptiveText"])
	default:
		return nil, fmt.Errorf(
			"msdns/convert.go:nativeToRecords rtype=%q unknown: props=%+v and %+v",
			rtype, sprops, uprops)
	}
	if err != nil {
		return nil, err
	}

	rc.Original = nr
	return rc, nil
}
