package msdns

func (client *msdnsProvider) ListZones() ([]string, error) {
	if client.disabled {
		return nil, errNotWindows
	}
	zones, err := client.shell.GetDNSServerZoneAll(client.dnsserver)
	if err != nil {
		return nil, err
	}
	return zones, err
}
