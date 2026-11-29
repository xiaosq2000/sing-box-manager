package install

import (
	"encoding/json"
	"testing"
)

func TestEnvelopeIgnoresLegacyRegionField(t *testing.T) {
	var envelope Envelope
	if err := json.Unmarshal([]byte(`{
		"version": 1,
		"default_node": "node-b",
		"nodes": [
			{"name": "node-a", "protocols": ["trojan"], "region": {"timezone": "UTC", "language": "en-US"}},
			{"name": "node-b", "protocols": ["trojan"], "region": {"timezone": "Europe/Berlin", "language": "de-DE"}}
		]
	}`), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Version != 1 || envelope.DefaultNode != "node-b" || len(envelope.Nodes) != 2 {
		t.Fatalf("unexpected envelope: %#v", envelope)
	}
}
