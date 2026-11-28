package signed

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// ConfigFormat is the format string of a gateway config file.
const ConfigFormat = "fhirctl.gateway-config.v1"

// Config is the part of the gateway config that says which deployment this is
// and which admin key it trusts. `fhirctl gateway init` writes it. Later
// milestones add fields; unknown fields are refused so a typo is never
// ignored.
type Config struct {
	Format         string `json:"format"`
	DeploymentName string `json:"deployment_name"`
	DeploymentID   string `json:"deployment_id"`
	AdminKeySHA256 string `json:"admin_key_sha256"`
}

// ParseConfig reads and checks a gateway config.
func ParseConfig(data []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("gateway config: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("gateway config: extra data after the config object")
	}
	if c.Format != ConfigFormat {
		return nil, fmt.Errorf("gateway config: format must be %q, got %q", ConfigFormat, c.Format)
	}
	if !ValidDeploymentID(c.DeploymentID) {
		return nil, fmt.Errorf("gateway config: deployment_id must be 32 hex characters")
	}
	if len(c.AdminKeySHA256) != 64 || !ValidDeploymentID(c.AdminKeySHA256[:32]) || !ValidDeploymentID(c.AdminKeySHA256[32:]) {
		return nil, fmt.Errorf("gateway config: admin_key_sha256 must be 64 hex characters")
	}
	if c.DeploymentName == "" {
		return nil, fmt.Errorf("gateway config: deployment_name is empty")
	}
	return &c, nil
}

// Marshal writes the config as indented JSON.
func (c *Config) Marshal() []byte {
	out, _ := json.MarshalIndent(c, "", "  ")
	return append(out, '\n')
}
