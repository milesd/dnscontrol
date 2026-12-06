package msdns

import (
	"strings"
	"testing"

	dnsv2 "codeberg.org/miekg/dns"
	"github.com/DNSControl/dnscontrol/v5/models"
)

func Test_generatePSZoneAll(t *testing.T) {
	type args struct {
		dnsserver string
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "local",
			args: args{},
			want: `Get-DnsServerZone | ConvertTo-Json`,
		},
		{
			name: "remote",
			args: args{dnsserver: "mydnsserver"},
			want: `Get-DnsServerZone -ComputerName "mydnsserver" | ConvertTo-Json`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := generatePSZoneAll(tt.args.dnsserver); got != strings.TrimSpace(tt.want) {
				t.Errorf("generatePSZoneAll() = got=(\n%s\n) want=(\n%s\n)", got, tt.want)
			}
		})
	}
}

func Test_generatePSZoneDump(t *testing.T) {
	type args struct {
		domainname string
		dnsserver  string
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "local",
			args: args{domainname: "example.com"},
			want: `$OutputEncoding = [Text.UTF8Encoding]::UTF8 ; Get-DnsServerResourceRecord -ZoneName "example.com" | Select-Object -Property * -ExcludeProperty Cim* | ConvertTo-Json -depth 4 | Out-File "foo" -Encoding utf8`,
		},
		{
			name: "remote",
			args: args{domainname: "example.com", dnsserver: "mydnsserver"},
			want: `$OutputEncoding = [Text.UTF8Encoding]::UTF8 ; Get-DnsServerResourceRecord -ComputerName "mydnsserver" -ZoneName "example.com" | Select-Object -Property * -ExcludeProperty Cim* | ConvertTo-Json -depth 4 | Out-File "foo" -Encoding utf8`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := generatePSZoneDump(tt.args.dnsserver, tt.args.domainname, "foo"); got != strings.TrimSpace(tt.want) {
				t.Errorf("generatePSZoneDump() = got=(\n%s\n) want=(\n%s\n)", got, tt.want)
			}
		})
	}
}

// func Test_generatePSDelete(t *testing.T) {
//	type args struct {
//		domain string
//		rec    *models.RecordConfig
//	}
//	tests := []struct {
//		name string
//		args
//		want string
//	}{
//		// TODO: Add test cases.
//	}
//	for _, tt := range tests {
//		t.Run(tt.name, func(t *testing.T) {
//			if got := generatePSDelete(tt.args.domain, tt.args.rec); got != tt.want {
//				t.Errorf("generatePSDelete() = %v, want %v", got, tt.want)
//			}
//		})
//	}
//}

// func Test_generatePSCreate(t *testing.T) {
// 	type args struct {
// 		domain string
// 		rec    *models.RecordConfig
// 	}
// 	tests := []struct {
// 		name string
// 		args
// 		want string
// 	}{
// 		// TODO: Add test cases.
// 	}
// 	for _, tt := range tests {
// 		t.Run(tt.name, func(t *testing.T) {
// 			if got := generatePSCreate(tt.args.domain, tt.args.rec); got != tt.want {
// 				t.Errorf("generatePSCreate() = %v, want %v", got, tt.want)
// 			}
// 		})
// 	}
// }

func Test_generatePSModify(t *testing.T) {
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	recA1 := dc.MustNewRecordConfig("@", 0, dnsv2.TypeA, "1.2.3.4")
	recA2 := dc.MustNewRecordConfig("@", 0, dnsv2.TypeA, "10.20.30.40")
	recMX1 := dc.MustNewRecordConfig("@", 0, dnsv2.TypeMX, 5, "foo.com.")
	recMX2 := dc.MustNewRecordConfig("@", 0, dnsv2.TypeMX, 50, "foo2.com.")

	type args struct {
		domain    string
		dnsserver string
		old       *models.RecordConfig
		rec       *models.RecordConfig
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "A", args: args{domain: "example.com", dnsserver: "", old: recA1, rec: recA2},
			want: `echo DELETE "A" "@" "1.2.3.4" ; Remove-DnsServerResourceRecord -Force -ZoneName "example.com" -Name "@" -RRType "A" -RecordData "1.2.3.4" ; echo CREATE "A" "@" "10.20.30.40" ; Add-DnsServerResourceRecord -ZoneName "example.com" -Name "@" -TimeToLive $(New-TimeSpan -Seconds 0) -A -IPv4Address "10.20.30.40"`,
		},
		{
			name: "MX1", args: args{domain: "example.com", dnsserver: "", old: recMX1, rec: recMX2},
			want: `echo DELETE "MX" "@" "5 foo.com." ; Remove-DnsServerResourceRecord -Force -ZoneName "example.com" -Name "@" -RRType "MX" -RecordData 5,"foo.com." ; echo CREATE "MX" "@" "50 foo2.com." ; Add-DnsServerResourceRecord -ZoneName "example.com" -Name "@" -TimeToLive $(New-TimeSpan -Seconds 0) -MX -MailExchange "foo2.com." -Preference 50`,
		},
		{
			name: "A-remote", args: args{domain: "example.com", dnsserver: "myremote", old: recA1, rec: recA2},
			want: `echo DELETE "A" "@" "1.2.3.4" ; Remove-DnsServerResourceRecord -ComputerName "myremote" -Force -ZoneName "example.com" -Name "@" -RRType "A" -RecordData "1.2.3.4" ; echo CREATE "A" "@" "10.20.30.40" ; Add-DnsServerResourceRecord -ComputerName "myremote" -ZoneName "example.com" -Name "@" -TimeToLive $(New-TimeSpan -Seconds 0) -A -IPv4Address "10.20.30.40"`,
		},
		{
			name: "MX1-remote", args: args{domain: "example.com", dnsserver: "yourremote", old: recMX1, rec: recMX2},
			want: `echo DELETE "MX" "@" "5 foo.com." ; Remove-DnsServerResourceRecord -ComputerName "yourremote" -Force -ZoneName "example.com" -Name "@" -RRType "MX" -RecordData 5,"foo.com." ; echo CREATE "MX" "@" "50 foo2.com." ; Add-DnsServerResourceRecord -ComputerName "yourremote" -ZoneName "example.com" -Name "@" -TimeToLive $(New-TimeSpan -Seconds 0) -MX -MailExchange "foo2.com." -Preference 50`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := generatePSModify(tt.args.dnsserver, tt.args.domain, tt.args.old, tt.args.rec); strings.TrimSpace(got) != strings.TrimSpace(tt.want) {
				t.Errorf("generatePSModify() = got=(\n%s\n) want=(\n%s\n)", got, tt.want)
			}
		})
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
			wantCreate: `echo CREATE "SRV" "_sip._tcp" "10 20 5060 sip.example.com." ; Add-DnsServerResourceRecord -ZoneName "example.com" -Name "_sip._tcp" -TimeToLive $(New-TimeSpan -Seconds 300) -Srv -DomainName "sip.example.com." -Port 5060 -Priority 10 -Weight 20`,
			wantDelete: `echo DELETE "SRV" "_sip._tcp" "10 20 5060 sip.example.com." ; Remove-DnsServerResourceRecord -Force -ZoneName "example.com" -Name "_sip._tcp" -RRType "SRV" -RecordData 10,20,5060,"sip.example.com."`,
		},
		{
			name:       "TXT",
			rec:        dc.MustNewRecordConfig("txt", 300, dnsv2.TypeTXT, "v=spf1 -all"),
			wantCreate: `echo CREATE "TXT" "txt" "\"v=spf1 -all\"" ; Add-DnsServerResourceRecord -ZoneName "example.com" -Name "txt" -TimeToLive $(New-TimeSpan -Seconds 300) -Txt -DescriptiveText "v=spf1 -all"`,
			wantDelete: `echo DELETE "TXT" "txt" "\"v=spf1 -all\"" ; Remove-DnsServerResourceRecord -Force -ZoneName "example.com" -Name "txt" -RRType "TXT" -RecordData "v=spf1 -all"`,
		},
		{
			name:       "CNAME",
			rec:        dc.MustNewRecordConfig("www", 300, dnsv2.TypeCNAME, "host.example.com."),
			wantCreate: `echo CREATE "CNAME" "www" "host.example.com." ; Add-DnsServerResourceRecord -ZoneName "example.com" -Name "www" -TimeToLive $(New-TimeSpan -Seconds 300) -CName -HostNameAlias "host.example.com."`,
			wantDelete: `echo DELETE "CNAME" "www" "host.example.com." ; Remove-DnsServerResourceRecord -Force -ZoneName "example.com" -Name "www" -RRType "CNAME" -RecordData "host.example.com."`,
		},
		{
			name:       "PTR",
			rec:        dc.MustNewRecordConfig("4", 300, dnsv2.TypePTR, "host.example.com."),
			wantCreate: `echo CREATE "PTR" "4" "host.example.com." ; Add-DnsServerResourceRecord -ZoneName "example.com" -Name "4" -TimeToLive $(New-TimeSpan -Seconds 300) -Ptr -PtrDomainName "host.example.com."`,
			wantDelete: `echo DELETE "PTR" "4" "host.example.com." ; Remove-DnsServerResourceRecord -Force -ZoneName "example.com" -Name "4" -RRType "PTR" -RecordData "host.example.com."`,
		},
		{
			name:       "AAAA",
			rec:        dc.MustNewRecordConfig("aaaa", 300, dnsv2.TypeAAAA, "2001:db8::1"),
			wantCreate: `echo CREATE "AAAA" "aaaa" "2001:db8::1" ; Add-DnsServerResourceRecord -ZoneName "example.com" -Name "aaaa" -TimeToLive $(New-TimeSpan -Seconds 300) -AAAA -IPv6Address "2001:db8::1"`,
			wantDelete: `echo DELETE "AAAA" "aaaa" "2001:db8::1" ; Remove-DnsServerResourceRecord -Force -ZoneName "example.com" -Name "aaaa" -RRType "AAAA" -RecordData "2001:db8::1"`,
		},
		{
			name:       "NAPTR",
			rec:        dc.MustNewRecordConfig("n", 300, dnsv2.TypeNAPTR, 100, 10, "S", "SIP+D2U", "", "_sip._udp.example.com."),
			wantCreate: `echo CREATE "NAPTR" "n" "100 10 \"S\" \"SIP+D2U\" \"\" _sip._udp.example.com." ; $zoneName    = 'example.com' ; $rrName      = 'n' ; $Order       = 100 ; $Preference  = 10 ; $Flags       = 'S' ; $Service     = 'SIP+D2U' ; $Regex       = '' ; $Replacement = '_sip._udp.example.com.' ; dnscmd /recordadd $zoneName $rrName 300 naptr $Order $Preference $Flags $Service $Regex $Replacement ; `,
			wantDelete: `echo DELETE "NAPTR" "n" "100 10 \"S\" \"SIP+D2U\" \"\" _sip._udp.example.com." ; $zoneName    = 'example.com' ; $rrName      = 'n' ; $Order       = 100 ; $Preference  = 10 ; $Flags       = 'S' ; $Service     = 'SIP+D2U' ; $Regex       = '' ; $Replacement = '_sip._udp.example.com.' ; dnscmd /recorddelete $zoneName $rrName naptr $Order $Preference $Flags $Service $Regex $Replacement /f ; `,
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
	want := `echo MODIFY-TTL "www" "A" "1.2.3.4" ttl=300->600 ; Get-DnsServerResourceRecord -ComputerName "dns1" -ZoneName "example.com" -Name "www" -RRType A | ForEach-Object { $NewRecord = $_.Clone() ;$NewRecord.TimeToLive = New-TimeSpan -Seconds 600 ; Set-DnsServerResourceRecord -ComputerName "dns1" -NewInputObject $NewRecord -OldInputObject $_ -ZoneName "example.com" }`
	if got := generatePSModifyTTL("dns1", "example.com", rec, 600); got != want {
		t.Errorf("generatePSModifyTTL() got=(\n%s\n) want=(\n%s\n)", got, want)
	}
}
