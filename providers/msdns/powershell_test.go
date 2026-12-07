package msdns

import (
	"encoding/base64"
	"os/exec"
	"strings"
	"testing"
	"time"

	dnsv2 "codeberg.org/miekg/dns"
	"github.com/DNSControl/dnscontrol/v5/models"
	ps "github.com/DNSControl/dnscontrol/v5/pkg/powershell"
	"github.com/DNSControl/dnscontrol/v5/pkg/powershell/backend"
)

func Test_generatePSZoneAll(t *testing.T) {
	tests := []struct {
		name      string
		dnsserver string
		want      string
	}{
		{
			name: "local",
			want: `Get-DnsServerZone | ForEach-Object { $_.ZoneName }`,
		},
		{
			name:      "remote",
			dnsserver: "mydnsserver",
			want:      `Get-DnsServerZone -ComputerName 'mydnsserver' | ForEach-Object { $_.ZoneName }`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := generatePSZoneAll(tt.dnsserver); got != tt.want {
				t.Errorf("generatePSZoneAll() = got=(\n%s\n) want=(\n%s\n)", got, tt.want)
			}
		})
	}
}

func Test_generatePSZoneDump(t *testing.T) {
	tests := []struct {
		name      string
		dnsserver string
		want      string
	}{
		{
			name: "local",
			want: `$json = Get-DnsServerResourceRecord -ZoneName 'example.com' | Select-Object -Property * -ExcludeProperty Cim* | ConvertTo-Json -Depth 4 -Compress ; [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$json))`,
		},
		{
			name:      "remote",
			dnsserver: "mydnsserver",
			want:      `$json = Get-DnsServerResourceRecord -ComputerName 'mydnsserver' -ZoneName 'example.com' | Select-Object -Property * -ExcludeProperty Cim* | ConvertTo-Json -Depth 4 -Compress ; [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$json))`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := generatePSZoneDump(tt.dnsserver, "example.com"); got != tt.want {
				t.Errorf("generatePSZoneDump() = got=(\n%s\n) want=(\n%s\n)", got, tt.want)
			}
		})
	}
}

func Test_decodeZoneDump(t *testing.T) {
	const json = `[{"HostName":"@","RecordType":"TXT","Text":"café"}]`
	enc := base64.StdEncoding.EncodeToString([]byte(json))

	for name, stdout := range map[string]string{
		"plain":   enc,
		"newline": enc + "\r\n",
		"wrapped": enc[:20] + "\r\n" + enc[20:] + "\n",
	} {
		got, err := decodeZoneDump(stdout)
		if err != nil || string(got) != json {
			t.Errorf("%s: decodeZoneDump() = %q, %v; want %q", name, got, err, json)
		}
	}
	for name, stdout := range map[string]string{
		"empty":   "\r\n",
		"garbage": "WARNING: something\r\n",
	} {
		if _, err := decodeZoneDump(stdout); err == nil {
			t.Errorf("%s: decodeZoneDump() returned no error", name)
		}
	}
}

func Test_generatePSModify(t *testing.T) {
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	pairs := [][2]*models.RecordConfig{
		{dc.MustNewRecordConfig("@", 0, dnsv2.TypeA, "1.2.3.4"), dc.MustNewRecordConfig("@", 0, dnsv2.TypeA, "10.20.30.40")},
		{dc.MustNewRecordConfig("@", 0, dnsv2.TypeMX, 5, "foo.com."), dc.MustNewRecordConfig("@", 0, dnsv2.TypeMX, 50, "foo2.com.")},
		{dc.MustNewRecordConfig("n", 300, dnsv2.TypeNAPTR, 100, 10, "S", "SIP+D2U", "", "a.example.com."), dc.MustNewRecordConfig("n", 300, dnsv2.TypeNAPTR, 100, 10, "S", "SIP+D2U", "", "b.example.com.")},
	}
	for _, dnsserver := range []string{"", "myremote"} {
		for _, p := range pairs {
			old, rec := p[0], p[1]
			got := generatePSModify(dnsserver, "example.com", old, rec)

			// The shell sends one line at a time.
			if strings.ContainsAny(got, "\r\n") {
				t.Errorf("generatePSModify(%s) spans lines: %q", old.Type, got)
			}
			// It deletes old, then creates rec, then may create old again.
			del := strings.Index(got, psDelete(dnsserver, "example.com", old))
			create := strings.Index(got, psCreate(dnsserver, "example.com", rec))
			restore := strings.LastIndex(got, psCreate(dnsserver, "example.com", old))
			if del < 0 || create <= del || restore <= create {
				t.Errorf("generatePSModify(%s) steps out of order: %q", old.Type, got)
			}
		}
	}
}

func Test_generatePSCreateDelete(t *testing.T) {
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		rec        *models.RecordConfig
		wantCreate string
		wantDelete string
	}{
		{
			name:       "SRV",
			rec:        dc.MustNewRecordConfig("_sip._tcp", 300, dnsv2.TypeSRV, 10, 20, 5060, "sip.example.com."),
			wantCreate: `echo CREATE 'SRV' '_sip._tcp' '10 20 5060 sip.example.com.' ; Add-DnsServerResourceRecord -ZoneName 'example.com' -Name '_sip._tcp' -TimeToLive $(New-TimeSpan -Seconds 300) -Srv -DomainName 'sip.example.com.' -Port 5060 -Priority 10 -Weight 20`,
			wantDelete: `echo DELETE 'SRV' '_sip._tcp' '10 20 5060 sip.example.com.' ; Remove-DnsServerResourceRecord -Force -ZoneName 'example.com' -Name '_sip._tcp' -RRType 'SRV' -RecordData 10,20,5060,'sip.example.com.'`,
		},
		{
			name:       "TXT",
			rec:        dc.MustNewRecordConfig("txt", 300, dnsv2.TypeTXT, "v=spf1 -all"),
			wantCreate: `echo CREATE 'TXT' 'txt' '"v=spf1 -all"' ; Add-DnsServerResourceRecord -ZoneName 'example.com' -Name 'txt' -TimeToLive $(New-TimeSpan -Seconds 300) -Txt -DescriptiveText 'v=spf1 -all'`,
			wantDelete: `echo DELETE 'TXT' 'txt' '"v=spf1 -all"' ; Remove-DnsServerResourceRecord -Force -ZoneName 'example.com' -Name 'txt' -RRType 'TXT' -RecordData 'v=spf1 -all'`,
		},
		{
			name:       "TXT with quotes and $",
			rec:        dc.MustNewRecordConfig("txt", 300, dnsv2.TypeTXT, "it's $(Get-Date)"),
			wantCreate: `echo CREATE 'TXT' 'txt' '"it''s $(Get-Date)"' ; Add-DnsServerResourceRecord -ZoneName 'example.com' -Name 'txt' -TimeToLive $(New-TimeSpan -Seconds 300) -Txt -DescriptiveText 'it''s $(Get-Date)'`,
			wantDelete: `echo DELETE 'TXT' 'txt' '"it''s $(Get-Date)"' ; Remove-DnsServerResourceRecord -Force -ZoneName 'example.com' -Name 'txt' -RRType 'TXT' -RecordData 'it''s $(Get-Date)'`,
		},
		{
			name:       "CNAME",
			rec:        dc.MustNewRecordConfig("www", 300, dnsv2.TypeCNAME, "host.example.com."),
			wantCreate: `echo CREATE 'CNAME' 'www' 'host.example.com.' ; Add-DnsServerResourceRecord -ZoneName 'example.com' -Name 'www' -TimeToLive $(New-TimeSpan -Seconds 300) -CName -HostNameAlias 'host.example.com.'`,
			wantDelete: `echo DELETE 'CNAME' 'www' 'host.example.com.' ; Remove-DnsServerResourceRecord -Force -ZoneName 'example.com' -Name 'www' -RRType 'CNAME' -RecordData 'host.example.com.'`,
		},
		{
			name:       "PTR",
			rec:        dc.MustNewRecordConfig("4", 300, dnsv2.TypePTR, "host.example.com."),
			wantCreate: `echo CREATE 'PTR' '4' 'host.example.com.' ; Add-DnsServerResourceRecord -ZoneName 'example.com' -Name '4' -TimeToLive $(New-TimeSpan -Seconds 300) -Ptr -PtrDomainName 'host.example.com.'`,
			wantDelete: `echo DELETE 'PTR' '4' 'host.example.com.' ; Remove-DnsServerResourceRecord -Force -ZoneName 'example.com' -Name '4' -RRType 'PTR' -RecordData 'host.example.com.'`,
		},
		{
			name:       "AAAA",
			rec:        dc.MustNewRecordConfig("aaaa", 300, dnsv2.TypeAAAA, "2001:db8::1"),
			wantCreate: `echo CREATE 'AAAA' 'aaaa' '2001:db8::1' ; Add-DnsServerResourceRecord -ZoneName 'example.com' -Name 'aaaa' -TimeToLive $(New-TimeSpan -Seconds 300) -AAAA -IPv6Address '2001:db8::1'`,
			wantDelete: `echo DELETE 'AAAA' 'aaaa' '2001:db8::1' ; Remove-DnsServerResourceRecord -Force -ZoneName 'example.com' -Name 'aaaa' -RRType 'AAAA' -RecordData '2001:db8::1'`,
		},
		{
			name:       "NAPTR",
			rec:        dc.MustNewRecordConfig("n", 300, dnsv2.TypeNAPTR, 100, 10, "S", "SIP+D2U", "", "_sip._udp.example.com."),
			wantCreate: `echo CREATE 'NAPTR' 'n' '100 10 "S" "SIP+D2U" "" _sip._udp.example.com.' ; $zoneName    = 'example.com' ; $rrName      = 'n' ; $Order       = 100 ; $Preference  = 10 ; $Flags       = 'S' ; $Service     = 'SIP+D2U' ; $Regex       = '' ; $Replacement = '_sip._udp.example.com.' ; dnscmd /recordadd $zoneName $rrName 300 naptr $Order $Preference $Flags $Service $Regex $Replacement` + dnscmdCheck,
			wantDelete: `echo DELETE 'NAPTR' 'n' '100 10 "S" "SIP+D2U" "" _sip._udp.example.com.' ; $zoneName    = 'example.com' ; $rrName      = 'n' ; $Order       = 100 ; $Preference  = 10 ; $Flags       = 'S' ; $Service     = 'SIP+D2U' ; $Regex       = '' ; $Replacement = '_sip._udp.example.com.' ; dnscmd /recorddelete $zoneName $rrName naptr $Order $Preference $Flags $Service $Regex $Replacement /f` + dnscmdCheck,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := generatePSCreate("", "example.com", tt.rec); got != tt.wantCreate {
				t.Errorf("generatePSCreate() got=(\n%s\n) want=(\n%s\n)", got, tt.wantCreate)
			}
			if got := generatePSDelete("", "example.com", tt.rec); got != tt.wantDelete {
				t.Errorf("generatePSDelete() got=(\n%s\n) want=(\n%s\n)", got, tt.wantDelete)
			}
		})
	}
}

func Test_generatePSModifyTTL(t *testing.T) {
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	rec := dc.MustNewRecordConfig("www", 300, dnsv2.TypeA, "1.2.3.4")
	want := `echo MODIFY-TTL 'www' 'A' '1.2.3.4' 'ttl=300->600' ; Get-DnsServerResourceRecord -ComputerName 'dns1' -ZoneName 'example.com' -Name 'www' -RRType 'A' | ForEach-Object { $NewRecord = $_.Clone() ; $NewRecord.TimeToLive = New-TimeSpan -Seconds 600 ; Set-DnsServerResourceRecord -ComputerName 'dns1' -NewInputObject $NewRecord -OldInputObject $_ -ZoneName 'example.com' }`
	if got := generatePSModifyTTL("dns1", "example.com", rec, 600); got != want {
		t.Errorf("generatePSModifyTTL() got=(\n%s\n) want=(\n%s\n)", got, want)
	}
}

// The tests below run the generated commands in a real PowerShell, with
// fake DNS cmdlets. They skip when powershell.exe is not on the PATH. On
// macOS or Linux, put a powershell.exe that runs pwsh on the PATH.

func newTestShell(t *testing.T) ps.Shell {
	t.Helper()
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Skip("powershell.exe not found on PATH")
	}
	// Stop pwsh on macOS and Linux from printing terminal control codes.
	t.Setenv("TERM", "dumb")
	sh, err := ps.New(&backend.Local{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sh.Exit)
	return sh
}

// execute runs cmd and fails the test if it does not return in time.
func execute(t *testing.T, sh ps.Shell, cmd string) (string, string, error) {
	t.Helper()
	type result struct {
		stdout, stderr string
		err            error
	}
	done := make(chan result, 1)
	go func() {
		stdout, stderr, err := sh.Execute(cmd)
		done <- result{stdout, stderr, err}
	}()
	select {
	case r := <-done:
		return r.stdout, r.stderr, r.err
	case <-time.After(30 * time.Second):
		t.Fatalf("Execute(%q) did not return", cmd)
		return "", "", nil
	}
}

func TestModifyInShell(t *testing.T) {
	sh := newTestShell(t)
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	old := dc.MustNewRecordConfig("@", 300, dnsv2.TypeA, "1.2.3.4")
	rec := dc.MustNewRecordConfig("@", 300, dnsv2.TypeA, "10.20.30.40")

	tests := []struct {
		name       string
		remove     string // body of the fake Remove-DnsServerResourceRecord
		add        string // body of the fake Add-DnsServerResourceRecord
		wantStdout []string
		notStdout  []string
		wantStderr string // empty means no error
	}{
		{
			name:       "success",
			wantStdout: []string{"DELETE", "CREATE"},
			notStdout:  []string{"RESTORE"},
		},
		{
			name:       "delete fails",
			remove:     `Write-Error 'record not found'`,
			notStdout:  []string{"CREATE", "RESTORE"},
			wantStderr: "delete failed, zone unchanged: record not found",
		},
		{
			name:       "create fails",
			add:        `if ($args -contains '10.20.30.40') { Write-Error 'bad data' }`,
			wantStdout: []string{"DELETE", "CREATE", "RESTORE"},
			wantStderr: "create failed, old record restored: bad data",
		},
		{
			name:       "create and restore fail",
			add:        `Write-Error 'server down'`,
			wantStdout: []string{"RESTORE"},
			wantStderr: "create failed: server down; restore failed, record is missing: server down",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakes := "function Remove-DnsServerResourceRecord { " + tt.remove + " } ; " +
				"function Add-DnsServerResourceRecord { " + tt.add + " }"
			if _, _, err := execute(t, sh, fakes); err != nil {
				t.Fatal(err)
			}

			stdout, stderr, err := execute(t, sh, generatePSModify("", "example.com", old, rec))
			for _, s := range tt.wantStdout {
				if !strings.Contains(stdout, s) {
					t.Errorf("stdout = %q, want %s", stdout, s)
				}
			}
			for _, s := range tt.notStdout {
				if strings.Contains(stdout, s) {
					t.Errorf("stdout = %q, want no %s", stdout, s)
				}
			}
			if tt.wantStderr == "" && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if tt.wantStderr != "" && (err == nil || !strings.Contains(stderr, tt.wantStderr)) {
				t.Errorf("err = %v, stderr = %q; want stderr containing %q", err, stderr, tt.wantStderr)
			}

			// The modify must not change the session's error handling.
			pref, _, err := execute(t, sh, "echo $ErrorActionPreference")
			if err != nil || strings.TrimSpace(pref) != "Continue" {
				t.Errorf("$ErrorActionPreference = %q, %v; want Continue", pref, err)
			}
		})
	}
}

func TestRecordDataStaysLiteral(t *testing.T) {
	sh := newTestShell(t)
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	// The fake prints the value it gets for -DescriptiveText.
	fake := `function Add-DnsServerResourceRecord { [Console]::Out.Write($args[$args.IndexOf('-DescriptiveText') + 1]) }`
	if _, _, err := execute(t, sh, fake); err != nil {
		t.Fatal(err)
	}
	for _, txt := range []string{
		`$(Write-Output injected)`,
		`$env:USERNAME`,
		`it's "quoted"`,
		"curly ‘it’s’",
		"back`tick",
	} {
		rec := dc.MustNewRecordConfig("t", 300, dnsv2.TypeTXT, txt)
		stdout, _, err := execute(t, sh, psCreate("", "example.com", rec))
		if err != nil || stdout != txt {
			t.Errorf("TXT %q reached the cmdlet as %q (err %v)", txt, stdout, err)
		}
	}
}

func TestGeneratedCommandsParse(t *testing.T) {
	sh := newTestShell(t)
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	recs := []*models.RecordConfig{
		dc.MustNewRecordConfig("@", 300, dnsv2.TypeA, "1.2.3.4"),
		dc.MustNewRecordConfig("aaaa", 300, dnsv2.TypeAAAA, "2001:db8::1"),
		dc.MustNewRecordConfig("www", 300, dnsv2.TypeCNAME, "host.example.com."),
		dc.MustNewRecordConfig("@", 300, dnsv2.TypeMX, 10, "mx.example.com."),
		dc.MustNewRecordConfig("n", 300, dnsv2.TypeNAPTR, 100, 10, "S", "SIP+D2U", "!^.*$!sip:x@example.com!", "."),
		dc.MustNewRecordConfig("sub", 300, dnsv2.TypeNS, "ns1.example.com."),
		dc.MustNewRecordConfig("4", 300, dnsv2.TypePTR, "host.example.com."),
		dc.MustNewRecordConfig("_sip._tcp", 300, dnsv2.TypeSRV, 10, 20, 5060, "sip.example.com."),
		dc.MustNewRecordConfig("txt", 300, dnsv2.TypeTXT, `it's "x" $(y) {z} ; #`),
	}
	cmds := []string{generatePSZoneAll("dns1"), generatePSZoneDump("dns1", "example.com")}
	for _, server := range []string{"", "dns1"} {
		for _, rec := range recs {
			cmds = append(cmds,
				generatePSCreate(server, "example.com", rec),
				generatePSDelete(server, "example.com", rec),
				generatePSModify(server, "example.com", rec, rec),
				generatePSModifyTTL(server, "example.com", rec, 600),
			)
		}
	}
	for _, cmd := range cmds {
		check := `$errs = $null ; $null = [System.Management.Automation.Language.Parser]::ParseInput(` +
			escapePS(cmd) + `, [ref]$null, [ref]$errs) ; $errs | ForEach-Object { $_.Message }`
		stdout, _, err := execute(t, sh, check)
		if err != nil || strings.TrimSpace(stdout) != "" {
			t.Errorf("parse errors %q (err %v) in:\n%s", stdout, err, cmd)
		}
	}
}
