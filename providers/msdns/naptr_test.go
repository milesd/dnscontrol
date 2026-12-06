package msdns

import (
	"testing"

	dnsrdatav2 "codeberg.org/miekg/dns/rdata"
)

func Test_decodeRecordDataNaptr(t *testing.T) {
	tests := []struct {
		name    string
		data    string
		want    dnsrdatav2.NAPTR
		wantErr bool
	}{
		{
			name: "01",
			data: "C8AFB0B30153075349502B4432540474657374165F7369702E5F7463702E6578616D706C652E6F72672E",
			want: dnsrdatav2.NAPTR{
				Order:       45000,
				Preference:  46000,
				Flags:       "S",
				Service:     "SIP+D2T",
				Regexp:      "test",
				Replacement: "_sip._tcp.example.org.",
			},
		},
		{name: "empty", data: "", wantErr: true},
		{name: "truncated string", data: "C8AFB0B305", wantErr: true},
		{name: "bad hex", data: "ZZAFB0B3", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeRecordDataNaptr(tt.data)
			if tt.wantErr {
				if err == nil {
					t.Errorf("decodeRecordDataNaptr(%q) = %+v, want error", tt.data, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("decodeRecordDataNaptr(%q) error: %v", tt.data, err)
			}
			if got != tt.want {
				t.Errorf("decodeRecordDataNaptr() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
