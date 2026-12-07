package msdns

import (
	"encoding/json"
	"errors"
	"runtime"

	"github.com/DNSControl/dnscontrol/v5/models"
	"github.com/DNSControl/dnscontrol/v5/pkg/printer"
	"github.com/DNSControl/dnscontrol/v5/pkg/providers"
)

// msdnsProvider is the handle for this provider.
type msdnsProvider struct {
	dnsserver  string      // Which DNS Server to update
	pssession  string      // Remote machine to PSSession to
	psusername string      // Remote username for PSSession
	pspassword string      // Remote password for PSSession
	shell      DNSAccessor // Handle for PowerShell
	disabled   bool        // True when not running on Windows.
	observer   providers.ConversionObserver
}

var errNotWindows = errors.New("MSDNS requires Windows; it is deactivated on this OS")

func init() {
	providers.Register[*msdnsProvider]("MSDNS", providers.Definition{
		FriendlyName: "Microsoft DNS Server on Microsoft Windows Server",
		Maintainer:   "@milesd",
		SupportedTypes: []string{
			"A",
			"AAAA",
			"CNAME",
			"MX",
			"NAPTR",
			"NS",
			"PTR",
			"SRV",
			"TXT",
			"CAA:Unimplemented",
			"DS:Unimplemented",
			"TLSA:Unimplemented",
		},
		CanConcur:           providers.Cannot(),
		CanDualHost:         providers.Cannot("This driver does not manage NS records, so should not be used for dual-host scenarios"),
		CreateDomainsReason: "This provider assumes the zone already exists on the DNS server",
		CredFields: []providers.CredsField{
			{
				Key:   "dnsserver",
				Label: "DNS server",
				Help:  "Name of the DNS server to manage. Leave empty to manage the local server.",
			},
			{
				Key:   "pssession",
				Label: "PSSession computer name",
				Help:  "Run the PowerShell commands on this computer via New-PSSession. Leave empty to run locally.",
			},
			{
				Key:   "psusername",
				Label: "PSSession username",
				Help:  "Username for the PSSession. Optional.",
			},
			{
				Key:    "pspassword",
				Label:  "PSSession password",
				Help:   "Password for the PSSession. Optional.",
				Secret: true,
			},
		},
	})
}

// Initialize initializes a fresh provider instance.
func (client *msdnsProvider) Initialize(config map[string]string, _ json.RawMessage, options *providers.CreateOptions) error {
	*client = msdnsProvider{
		dnsserver:  config["dnsserver"],
		pssession:  config["pssession"],
		psusername: config["psusername"],
		pspassword: config["pspassword"],
	}
	client.SetConversionObserver(options.WithDefaults().ConversionObserver)

	if runtime.GOOS != "windows" {
		// Load anyway, so a creds.json that lists MSDNS still works for other
		// providers. Zone reads and changes fail with errNotWindows.
		printer.Println("INFO: MSDNS deactivated. Required OS not detected.")
		client.disabled = true
		return nil
	}

	var err error
	client.shell, err = newPowerShell(config)
	return err
}

// GetZoneRecords gathers the DNS records and converts them to
// dnscontrol's format.
func (client *msdnsProvider) GetZoneRecords(dc *models.DomainConfig) (models.Records, error) {
	if client.disabled {
		return nil, errNotWindows
	}

	// Get the existing DNS records in native format.
	nativeExistingRecords, err := client.shell.GetDNSZoneRecords(client.dnsserver, dc.Name)
	if err != nil {
		return nil, err
	}
	// Convert them to DNScontrol's native format:
	existingRecords := make(models.Records, 0, len(nativeExistingRecords))
	for i := range nativeExistingRecords {
		native := &nativeExistingRecords[i]
		before := providers.BeginToRC(client.observer, "toRC", native)
		rc, err := toRC(dc, native)
		providers.EndToRC(client.observer, "toRC", before, native, rcList(rc), err)
		if err != nil {
			return nil, err
		}
		if rc != nil {
			existingRecords = append(existingRecords, rc)
		}
	}

	return existingRecords, nil
}

// SetConversionObserver installs the observer that records conversions for
// golden-file tests. See documentation/developer-info/goldenfiles.md.
func (client *msdnsProvider) SetConversionObserver(observer providers.ConversionObserver) {
	client.observer = observer
}

// rcList wraps the result of toRC in a list. Ignored records (nil) become an
// empty list.
func rcList(rc *models.RecordConfig) models.Records {
	if rc == nil {
		return models.Records{}
	}
	return models.Records{rc}
}

// NB(tlim): If we want to implement a registrar, refer to
// http://go.microsoft.com/fwlink/?LinkId=288158
// (Get-DnsServerZoneDelegation) for hints about which PowerShell
// commands to use.
