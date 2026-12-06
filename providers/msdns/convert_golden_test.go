package msdns

import (
	"testing"

	"github.com/DNSControl/dnscontrol/v5/models"
	"github.com/DNSControl/dnscontrol/v5/pkg/providergolden"
)

// TestToRCGolden replays toRC against fixtures in test_data. It skips until
// fixtures are recorded from a passing integration test run with -record.
func TestToRCGolden(t *testing.T) {
	providergolden.CheckToRC(t, "toRC",
		func(dc *models.DomainConfig, native nativeRecord) (models.Records, error) {
			rc, err := toRC(dc, &native)
			return rcList(rc), err
		})
}
