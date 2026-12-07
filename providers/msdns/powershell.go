package msdns

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/DNSControl/dnscontrol/v5/models"
	ps "github.com/DNSControl/dnscontrol/v5/pkg/powershell"
	"github.com/DNSControl/dnscontrol/v5/pkg/powershell/backend"
	"github.com/DNSControl/dnscontrol/v5/pkg/powershell/middleware"
	"github.com/DNSControl/dnscontrol/v5/pkg/printer"
)

type psHandle struct {
	shell ps.Shell
}

// eLog shows a PowerShell command before it runs. It prints only with
// --verbose.
func eLog(s string) {
	printer.Debugf("MSDNS: %s\n", s)
}

func newPowerShell(config map[string]string) (*psHandle, error) {
	back := &backend.Local{}
	sh, err := ps.New(back)
	if err != nil {
		return nil, err
	}
	shell := sh

	pssession := config["pssession"]
	if pssession != "" {
		printer.Printf("INFO: PowerShell commands will run on %q\n", pssession)
		// create a remote shell by wrapping the existing one in the session middleware
		mconfig := middleware.NewSessionConfig()
		mconfig.ComputerName = pssession

		cred := &middleware.UserPasswordCredential{
			Username: config["psusername"],
			Password: config["pspassword"],
		}
		if cred.Password != "" && cred.Username != "" {
			mconfig.Credential = cred
		}

		session, err := middleware.NewSession(sh, mconfig)
		if err != nil {
			sh.Exit()
			return nil, fmt.Errorf("MSDNS: PSSession to %q failed: %w", pssession, err)
		}
		shell = session
	}

	psh := &psHandle{
		shell: shell,
	}
	return psh, nil
}

func (psh *psHandle) Exit() {
	psh.shell.Exit()
}

// computerName returns the -ComputerName parameter for dnsserver, or nothing
// to use the local server.
func computerName(dnsserver string) string {
	if dnsserver == "" {
		return ""
	}
	return " -ComputerName " + escapePS(dnsserver)
}

// run executes command c, which describes itself as what in errors.
func (psh *psHandle) run(what, c string) (string, error) {
	eLog(c)
	stdout, stderr, err := psh.shell.Execute(c)
	if err == nil && stderr != "" {
		err = fmt.Errorf("unexpected stderr from %s: %q", what, stderr)
	}
	if err != nil {
		printer.Printf("PowerShell code was:\nSTART\n%s\nEND\n", c)
		return stdout, err
	}
	return stdout, nil
}

func (psh *psHandle) GetDNSServerZoneAll(dnsserver string) ([]string, error) {
	stdout, err := psh.run("Get-DnsServerZone", generatePSZoneAll(dnsserver))
	if err != nil {
		return nil, err
	}
	return strings.Fields(stdout), nil
}

// generatePSZoneAll returns a command that prints the name of each zone on
// dnsserver, one per line.
func generatePSZoneAll(dnsserver string) string {
	return `Get-DnsServerZone` + computerName(dnsserver) + ` | ForEach-Object { $_.ZoneName }`
}

func (psh *psHandle) GetDNSZoneRecords(dnsserver, domain string) ([]nativeRecord, error) {
	stdout, err := psh.run("PSZoneDump", generatePSZoneDump(dnsserver, domain))
	if err != nil {
		return nil, err
	}

	contents, err := decodeZoneDump(stdout)
	if err != nil {
		return nil, err
	}

	var records []nativeRecord
	err = json.Unmarshal(contents, &records)
	if err != nil {
		// PowerShell generates bad JSON if there is only one record.  Therefore, if there
		// is an error we try decoding the bad format before completing erroring out.
		// The "bad JSON" is that they generate a single record instead of a list of length 1.
		records = append(records, nativeRecord{})
		err2 := json.Unmarshal(contents, &(records[0]))
		if err2 != nil {
			return nil, fmt.Errorf("PSZoneDump json error: %w", err)
		}
	}

	return records, nil
}

// generatePSZoneDump returns a command that prints every record in a zone
// as JSON, encoded as UTF-8 and then base64.
//
// The JSON comes back on stdout because with a PSSession the command runs on
// the remote machine, where a file would be out of reach. Base64 protects it
// from the console's code page.
func generatePSZoneDump(dnsserver, domainname string) string {
	var b strings.Builder

	b.WriteString(`$json = Get-DnsServerResourceRecord` + computerName(dnsserver) + ` -ZoneName ` + escapePS(domainname))

	// Strip out the `Cim*` properties at the root. This shrinks one
	// zone from 99M to 11M.  We don't need the Cim* properties (at
	// least the ones at the root) and decocding 99M of JSON was slow
	// (30+ minutes).
	// NB(tlim): Windows PowerShell requires the `-Property *` but
	// Windows PowerShell Core makes that optional.
	b.WriteString(` | Select-Object -Property * -ExcludeProperty Cim*`)
	b.WriteString(` | ConvertTo-Json -Depth 4 -Compress`) // Tested with 3 (causes errors).  4 and larger work.
	b.WriteString(` ; [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$json))`)
	return b.String()
}

// decodeZoneDump decodes the output of generatePSZoneDump. It ignores
// whitespace, such as line breaks the console adds.
func decodeZoneDump(stdout string) ([]byte, error) {
	encoded := strings.Join(strings.Fields(stdout), "")
	if encoded == "" {
		return nil, fmt.Errorf("PSZoneDump returned nothing")
	}
	contents, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("PSZoneDump returned invalid base64: %w", err)
	}
	return contents, nil
}

// Functions for record manipulation

func (psh *psHandle) RecordDelete(dnsserver, domain string, rec *models.RecordConfig) error {
	_, err := psh.run("PSDelete", generatePSDelete(dnsserver, domain, rec))
	return err
}

// psEcho returns a command that prints verb and rec.
func psEcho(verb string, rec *models.RecordConfig) string {
	return fmt.Sprintf(`echo %s %s %s %s`, verb, escapePS(rec.Type), escapePS(rec.Name), escapePS(rec.GetRDATA().String()))
}

func generatePSDelete(dnsserver, domain string, rec *models.RecordConfig) string {
	return psEcho("DELETE", rec) + " ; " + psDelete(dnsserver, domain, rec)
}

// psDelete returns the command that deletes rec.
func psDelete(dnsserver, domain string, rec *models.RecordConfig) string {
	if rec.Type == "NAPTR" {
		return generatePSDeleteNaptr(dnsserver, domain, rec)
	}

	var b strings.Builder
	b.WriteString(`Remove-DnsServerResourceRecord` + computerName(dnsserver))
	fmt.Fprintf(&b, ` -Force -ZoneName %s -Name %s -RRType %s`, escapePS(domain), escapePS(rec.Name), escapePS(rec.Type))
	switch rec.Type {
	case "MX":
		fmt.Fprintf(&b, ` -RecordData %d,%s`, rec.AsMX().Preference, escapePS(rec.AsMX().Mx))
	case "TXT":
		fmt.Fprintf(&b, ` -RecordData %s`, escapePS(rec.GetTargetTXTJoined()))
	case "SRV":
		// https://www.gitmemory.com/issue/MicrosoftDocs/windows-powershell-docs/1149/511916884
		srv := rec.AsSRV()
		fmt.Fprintf(&b, ` -RecordData %d,%d,%d,%s`, srv.Priority, srv.Weight, srv.Port, escapePS(srv.Target))
	default:
		fmt.Fprintf(&b, ` -RecordData %s`, escapePS(rec.GetTargetField()))
	}
	return b.String()
}

func (psh *psHandle) RecordCreate(dnsserver, domain string, rec *models.RecordConfig) error {
	_, err := psh.run("PSCreate", generatePSCreate(dnsserver, domain, rec))
	return err
}

func generatePSCreate(dnsserver, domain string, rec *models.RecordConfig) string {
	return psEcho("CREATE", rec) + " ; " + psCreate(dnsserver, domain, rec)
}

// psCreate returns the command that creates rec.
func psCreate(dnsserver, domain string, rec *models.RecordConfig) string {
	if rec.Type == "NAPTR" {
		return generatePSCreateNaptr(dnsserver, domain, rec)
	}

	var b strings.Builder
	b.WriteString(`Add-DnsServerResourceRecord` + computerName(dnsserver))
	fmt.Fprintf(&b, ` -ZoneName %s -Name %s`, escapePS(domain), escapePS(rec.GetLabel()))
	fmt.Fprintf(&b, ` -TimeToLive $(New-TimeSpan -Seconds %d)`, rec.TTL)
	switch rec.Type {
	case "A":
		fmt.Fprintf(&b, ` -A -IPv4Address %s`, escapePS(rec.GetTargetIP().String()))
	case "AAAA":
		fmt.Fprintf(&b, ` -AAAA -IPv6Address %s`, escapePS(rec.GetTargetIP().String()))
	// case "ATMA":
	//	fmt.Fprintf(&b, ` -Atma -Address <String> -AddressType {E164 | AESA}`, rec.GetTargetField())
	// case "AFSDB":
	//	fmt.Fprintf(&b, ` -Afsdb -ServerName <String> -SubType <UInt16>`, rec.GetTargetField())
	case "SRV":
		srv := rec.AsSRV()
		fmt.Fprintf(&b, ` -Srv -DomainName %s -Port %d -Priority %d -Weight %d`, escapePS(srv.Target), srv.Port, srv.Priority, srv.Weight)
	case "CNAME":
		fmt.Fprintf(&b, ` -CName -HostNameAlias %s`, escapePS(rec.GetTargetField()))
	// case "X25":
	//	fmt.Fprintf(&b, ` -X25 -PsdnAddress <String>`, rec.GetTargetField())
	// case "WKS":
	//	fmt.Fprintf(&b, ` -Wks -InternetAddress <IPAddress> -InternetProtocol {UDP | TCP} -Service <String[]>`, rec.GetTargetField())
	case "TXT":
		fmt.Fprintf(&b, ` -Txt -DescriptiveText %s`, escapePS(rec.GetTargetTXTJoined()))
	// case "RT":
	//	fmt.Fprintf(&b, ` -RT -IntermediateHost <String> -Preference <UInt16>`, rec.GetTargetField())
	// case "RP":
	//	fmt.Fprintf(&b, ` -RP -Description <String> -ResponsiblePerson <String>`, rec.GetTargetField())
	case "PTR":
		fmt.Fprintf(&b, ` -Ptr -PtrDomainName %s`, escapePS(rec.GetTargetField()))
	case "NS":
		fmt.Fprintf(&b, ` -NS -NameServer %s`, escapePS(rec.GetTargetField()))
	case "MX":
		fmt.Fprintf(&b, ` -MX -MailExchange %s -Preference %d`, escapePS(rec.AsMX().Mx), rec.AsMX().Preference)
	// case "ISDN":
	//	fmt.Fprintf(&b, ` -Isdn -IsdnNumber <String> -IsdnSubAddress <String>`, rec.GetTargetField())
	// case "HINFO":
	//	fmt.Fprintf(&b, ` -HInfo -Cpu <String> -OperatingSystem <String>`, rec.GetTargetField())
	// case "DNAME":
	//	fmt.Fprintf(&b, ` -DName -DomainNameAlias <String>`, rec.GetTargetField())
	// case "DHCID":
	//	fmt.Fprintf(&b, ` -DhcId -DhcpIdentifier <String>`, rec.GetTargetField())
	// case "TLSA":
	//	fmt.Fprintf(&b, ` -TLSA -CertificateAssociationData <System.String> -CertificateUsage {CAConstraint | ServiceCertificateConstraint | TrustAnchorAssertion | DomainIssuedCertificate} -MatchingType {ExactMatch | Sha256Hash | Sha512Hash} -Selector {FullCertificate | SubjectPublicKeyInfo}`, rec.GetTargetField())
	default:
		panic(fmt.Errorf("generatePSCreate() has not implemented recType=%s recName=%#v content=%#v)",
			rec.Type, rec.GetLabel(), rec.GetTargetField()))
		// We panic so that we quickly find any switch statements
		// that have not been updated for a new RR type.
	}
	return b.String()
}

func (psh *psHandle) RecordModify(dnsserver, domain string, old, rec *models.RecordConfig) error {
	_, err := psh.run("PSModify", generatePSModify(dnsserver, domain, old, rec))
	return err
}

// generatePSModify returns a command that replaces old with rec: it deletes
// old, then creates rec. If the delete fails, it stops. If the create fails,
// it creates old again. Either way it writes an error to stderr.
//
// The script block makes every error stop its step, so the try/catch sees
// it, without changing $ErrorActionPreference for later commands. Write-Error
// needs -ErrorAction Continue to report the error without stopping.
func generatePSModify(dnsserver, domain string, old, rec *models.RecordConfig) string {
	// NB: SOA records can't be deleted. When we implement them, we'll
	// need to special case them and generate an in-place modification
	// command.
	var b strings.Builder
	b.WriteString(`& { $ErrorActionPreference = 'Stop' ; `)

	b.WriteString(psEcho("DELETE", old) + ` ; `)
	fmt.Fprintf(&b, `try { %s } catch { Write-Error -ErrorAction Continue "MSDNS: delete failed, zone unchanged: $_" ; return } ; `,
		psDelete(dnsserver, domain, old))

	b.WriteString(psEcho("CREATE", rec) + ` ; `)
	fmt.Fprintf(&b, `try { %s } catch { $createErr = $_ ; %s ; `,
		psCreate(dnsserver, domain, rec), psEcho("RESTORE", old))
	fmt.Fprintf(&b, `try { %s ; Write-Error -ErrorAction Continue "MSDNS: create failed, old record restored: $createErr" } `,
		psCreate(dnsserver, domain, old))
	b.WriteString(`catch { Write-Error -ErrorAction Continue "MSDNS: create failed: $createErr; restore failed, record is missing: $_" } } }`)
	return b.String()
}

func (psh *psHandle) RecordModifyTTL(dnsserver, domain string, old *models.RecordConfig, newTTL uint32) error {
	_, err := psh.run("PSModifyTTL", generatePSModifyTTL(dnsserver, domain, old, newTTL))
	return err
}

func generatePSModifyTTL(dnsserver, domain string, rec *models.RecordConfig, newTTL uint32) string {
	var b strings.Builder
	fmt.Fprintf(&b, `echo MODIFY-TTL %s %s %s %s ; `, escapePS(rec.Name), escapePS(rec.Type),
		escapePS(rec.GetRDATA().String()), escapePS(fmt.Sprintf("ttl=%d->%d", rec.TTL, newTTL)))
	b.WriteString(`Get-DnsServerResourceRecord` + computerName(dnsserver))
	fmt.Fprintf(&b, ` -ZoneName %s -Name %s -RRType %s`, escapePS(domain), escapePS(rec.GetLabel()), escapePS(rec.Type))
	b.WriteString(` | ForEach-Object { $NewRecord = $_.Clone() ; `)
	fmt.Fprintf(&b, `$NewRecord.TimeToLive = New-TimeSpan -Seconds %d ; `, newTTL)
	b.WriteString(`Set-DnsServerResourceRecord` + computerName(dnsserver))
	fmt.Fprintf(&b, ` -NewInputObject $NewRecord -OldInputObject $_ -ZoneName %s }`, escapePS(domain))
	return b.String()
}

// Note about the old generatePSModify:
//
// The old method is to generate PowerShell code that extracts the resource
// record, clones it, makes modifications to the clone, and replaces the old
// object with the modified clone. In theory this is cleaner.
//
// Sadly that technique is considerably slower (PowerShell seems to take a
// long time doing it) and it is more brittle (each new rType seems to be a
// new adventure).
//
// The other benefit of the Delete/Create method is that it more heavily
// exercises existing code that is known to work.
//
// Sadly I can't bring myself to erase the code yet. I still hope this can
// be fixed.  Deep down I know we should just accept that Del/Create is better.

// 	if old.GetLabel() != rec.GetLabel() {
// 		panic(fmt.Sprintf("generatePSModify assertion failed: %q != %q", old.GetLabel(), rec.GetLabel()))
// 	}
//
// 	var b bytes.Buffer
// 	fmt.Fprintf(&b, `echo "MODIFY %s %s %s old=(%s) new=(%s):"`, rec.GetLabel(), domain, rec.Type, old.GetTargetCombined(), rec.GetRDATA().String())
// 	fmt.Fprintf(&b, " ; ")
// 	fmt.Fprintf(&b, "$OldObj = Get-DnsServerResourceRecord")
// 	fmt.Fprintf(&b, ` -ZoneName "%s"`, domain)
// 	fmt.Fprintf(&b, ` -Name "%s"`, old.GetLabel())
// 	fmt.Fprintf(&b, ` -RRType "%s"`, old.Type)
// 	fmt.Fprintf(&b, ` | Where-Object {$_.HostName eq "%s" -and -RRType -eq "%s" -and `, old.GetLabel(), rec.Type)
// 	switch old.Type {
// 	case "A":
// 		fmt.Fprintf(&b, `$_.RecordData.IPv4Address -eq "%s"`, old.GetTargetIP())
// 	case "AAAA":
// 		fmt.Fprintf(&b, `$_.RecordData.IPv6Address -eq "%s"`, old.GetTargetIP())
// 	//case "ATMA":
// 	//	fmt.Fprintf(&b, ` -Atma -Address <String> -AddressType {E164 | AESA}`, old.GetTargetField())
// 	//case "AFSDB":
// 	//	fmt.Fprintf(&b, ` -Afsdb -ServerName <String> -SubType <UInt16>`, old.GetTargetField())
// 	case "SRV":
// 		fmt.Fprintf(&b, `$_.RecordData.DomainName -eq "%s" -and $_.RecordData.Port -eq %d -and $_.RecordData.Priority -eq %d -and $_.RecordData.Weight -eq %d`, old.GetTargetField(), old.SrvPort, old.SrvPriority, old.SrvWeight)
// 	case "CNAME":
// 		fmt.Fprintf(&b, `$_.RecordData.HostNameAlias -eq "%s"`, old.GetTargetField())
// 	//case "X25":
// 	//	fmt.Fprintf(&b, ` -X25 -PsdnAddress <String>`, old.GetTargetField())
// 	//case "WKS":
// 	//	fmt.Fprintf(&b, ` -Wks -InternetAddress <IPAddress> -InternetProtocol {UDP | TCP} -Service <String[]>`, old.GetTargetField())
// 	case "TXT":
// 		fmt.Fprintf(&b, `$_.RecordData.DescriptiveText -eq "%s"`, old.GetTargetField())
// 	//case "RT":
// 	//	fmt.Fprintf(&b, ` -RT -IntermediateHost <String> -Preference <UInt16>`, old.GetTargetField())
// 	//case "RP":
// 	//	fmt.Fprintf(&b, ` -RP -Description <String> -ResponsiblePerson <String>`, old.GetTargetField())
// 	case "PTR":
// 		fmt.Fprintf(&b, `$_.RecordData.PtrDomainName -eq "%s"`, old.GetTargetField())
// 	case "NS":
// 		fmt.Fprintf(&b, `$_.RecordData.NameServer -eq "%s"`, old.GetTargetField())
// 	case "MX":
// 		fmt.Fprintf(&b, `$_.RecordData.MailExchange -eq "%s" -and $_.RecordData.Preference -eq %d`, old.GetTargetField(), old.MxPreference)
// 	//case "ISDN":
// 	//	fmt.Fprintf(&b, ` -Isdn -IsdnNumber <String> -IsdnSubAddress <String>`, old.GetTargetField())
// 	//case "HINFO":
// 	//	fmt.Fprintf(&b, ` -HInfo -Cpu <String> -OperatingSystem <String>`, old.GetTargetField())
// 	//case "DNAME":
// 	//	fmt.Fprintf(&b, ` -DName -DomainNameAlias <String>`, old.GetTargetField())
// 	//case "DHCID":
// 	//	fmt.Fprintf(&b, ` -DhcId -DhcpIdentifier <String>`, old.GetTargetField())
// 	//case "TLSA":
// 	//	fmt.Fprintf(&b, ` -TLSA -CertificateAssociationData <System.String> -CertificateUsage {CAConstraint | ServiceCertificateConstraint | TrustAnchorAssertion | DomainIssuedCertificate} -MatchingType {ExactMatch | Sha256Hash | Sha512Hash} -Selector {FullCertificate | SubjectPublicKeyInfo}`, rec.GetTargetField())
// 	default:
// 		panic(fmt.Errorf("generatePSModify() has not implemented recType=%q recName=%q content=(%s))",
// 			rec.Type, rec.GetLabel(), rec.GetRDATA().String()))
// 		// We panic so that we quickly find any switch statements
// 		// that have not been updated for a new RR type.
// 	}
// 	fmt.Fprintf(&b, "}")
// 	fmt.Fprintf(&b, " ; ")
// 	fmt.Fprintf(&b, `if($OldObj.Length -ne 1){ throw "Error, multiple results for Get-DnsServerResourceRecord" }`)
// 	fmt.Fprintf(&b, " ; ")
// 	fmt.Fprintf(&b, "$NewObj = $OldObj.Clone()")
// 	fmt.Fprintf(&b, " ; ")
//
// 	if old.TTL != rec.TTL {
// 		fmt.Fprintf(&b, `$NewObj.TimeToLive = New-TimeSpan -Seconds %d`, rec.TTL)
// 		fmt.Fprintf(&b, " ; ")
// 	}
// 	switch rec.Type {
// 	case "A":
// 		fmt.Fprintf(&b, `$NewObj.RecordData.IPv4Address = "%s"`, rec.GetTargetIP())
// 	case "AAAA":
// 		fmt.Fprintf(&b, `$NewObj.RecordData.IPv6Address = "%s"`, rec.GetTargetIP())
// 	//case "ATMA":
// 	//	fmt.Fprintf(&b, ` -Atma -Address <String> -AddressType {E164 | AESA}`, rec.GetTargetField())
// 	//case "AFSDB":
// 	//	fmt.Fprintf(&b, ` -Afsdb -ServerName <String> -SubType <UInt16>`, rec.GetTargetField())
// 	case "SRV":
// 		fmt.Fprintf(&b, ` -Srv -DomainName "%s" -Port %d -Priority %d -Weight %d`, rec.AsSRV().Target, rec.AsSRV().Port, rec.AsSRV().Priority, rec.AsSRV().Weight)
// 		fmt.Fprintf(&b, `$NewObj.RecordData.DomainName = "%s"`, rec.GetTargetField())
// 		fmt.Fprintf(&b, " ; ")
// 		fmt.Fprintf(&b, `$NewObj.RecordData.Port = %d`, rec.SrvPort)
// 		fmt.Fprintf(&b, " ; ")
// 		fmt.Fprintf(&b, `$NewObj.RecordData.Priority = %d`, rec.SrvPriority)
// 		fmt.Fprintf(&b, " ; ")
// 		fmt.Fprintf(&b, `$NewObj.RecordData.Weight = "%d"`, rec.SrvWeight)
// 	case "CNAME":
// 		fmt.Fprintf(&b, `$NewObj.RecordData.HostNameAlias = "%s"`, rec.GetTargetField())
// 	//case "X25":
// 	//	fmt.Fprintf(&b, ` -X25 -PsdnAddress <String>`, rec.GetTargetField())
// 	//case "WKS":
// 	//	fmt.Fprintf(&b, ` -Wks -InternetAddress <IPAddress> -InternetProtocol {UDP | TCP} -Service <String[]>`, rec.GetTargetField())
// 	case "TXT":
// 		fmt.Fprintf(&b, `$NewObj.RecordData.DescriptiveText = "%s"`, rec.GetTargetField())
// 	//case "RT":
// 	//	fmt.Fprintf(&b, ` -RT -IntermediateHost <String> -Preference <UInt16>`, rec.GetTargetField())
// 	//case "RP":
// 	//	fmt.Fprintf(&b, ` -RP -Description <String> -ResponsiblePerson <String>`, rec.GetTargetField())
// 	case "PTR":
// 		fmt.Fprintf(&b, `$NewObj.RecordData.PtrDomainName = "%s"`, rec.GetTargetField())
// 	case "NS":
// 		fmt.Fprintf(&b, `$NewObj.RecordData.NameServer = "%s"`, rec.GetTargetField())
// 	case "MX":
// 		fmt.Fprintf(&b, `$NewObj.RecordData.MailExchange = "%s"`, rec.GetTargetField())
// 		fmt.Fprintf(&b, " ; ")
// 		fmt.Fprintf(&b, `$NewObj.RecordData.Preference = "%d"`, rec.MxPreference)
// 	//case "ISDN":
// 	//	fmt.Fprintf(&b, ` -Isdn -IsdnNumber <String> -IsdnSubAddress <String>`, rec.GetTargetField())
// 	//case "HINFO":
// 	//	fmt.Fprintf(&b, ` -HInfo -Cpu <String> -OperatingSystem <String>`, rec.GetTargetField())
// 	//case "DNAME":
// 	//	fmt.Fprintf(&b, ` -DName -DomainNameAlias <String>`, rec.GetTargetField())
// 	//case "DHCID":
// 	//	fmt.Fprintf(&b, ` -DhcId -DhcpIdentifier <String>`, rec.GetTargetField())
// 	//case "TLSA":
// 	//	fmt.Fprintf(&b, ` -TLSA -CertificateAssociationData <System.String> -CertificateUsage {CAConstraint | ServiceCertificateConstraint | TrustAnchorAssertion | DomainIssuedCertificate} -MatchingType {ExactMatch | Sha256Hash | Sha512Hash} -Selector {FullCertificate | SubjectPublicKeyInfo}`, rec.GetTargetField())
// 	default:
// 		panic(fmt.Errorf("generatePSModify() update has not implemented recType=%q recName=%q content=(%s))",
// 			rec.Type, rec.GetLabel(), rec.GetRDATA().String()))
// 		// We panic so that we quickly find any switch statements
// 		// that have not been updated for a new RR type.
// 	}
// 	fmt.Fprintf(&b, " ; ")
// 	//printer.Printf("DEBUG CCMD: %s\n", b.String())
//
// 	fmt.Fprintf(&b, "Set-DnsServerResourceRecord")
// 	fmt.Fprintf(&b, ` -ZoneName "%s"`, domain)
// 	fmt.Fprintf(&b, ` -NewInputObject $NewObj -OldInputObject $OldObj`)
//
//  printer.Printf("DEBUG MCMD: %s", b.String())
// 	return b.String()
