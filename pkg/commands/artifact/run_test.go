package artifact

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dbTypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy/pkg/flag"
	"github.com/aquasecurity/trivy/pkg/types"
)

func TestRunner_Filter(t *testing.T) {
	tests := []struct {
		name       string
		opts       flag.Options
		report     types.Report
		wantReport types.Report
		wantErr    string
	}{
		{
			name: "happy path",
			opts: flag.Options{
				ReportOptions: flag.ReportOptions{
					Severities: []dbTypes.Severity{dbTypes.SeverityHigh, dbTypes.SeverityCritical},
				},
			},
			report: types.Report{
				Results: types.Results{
					{
						Vulnerabilities: []types.DetectedVulnerability{
							{
								VulnerabilityID: "CVE-2020-0001",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityHigh.String(),
								},
							},
							{
								VulnerabilityID: "CVE-2020-0002",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityLow.String(),
								},
							},
						},
					},
				},
			},
			wantReport: types.Report{
				Results: types.Results{
					{
						Vulnerabilities: []types.DetectedVulnerability{
							{
								VulnerabilityID: "CVE-2020-0001",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityHigh.String(),
								},
							},
						},
					},
				},
			},
		},
		{
			name: "ignore yaml parse error",
			opts: flag.Options{
				ReportOptions: flag.ReportOptions{
					IgnoreFile: "testdata/invalid.yaml",
				},
			},
			report: types.Report{},
			wantErr: "testdata/invalid.yaml error: testdata/invalid.yaml parse error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &runner{}
			gotReport, err := r.Filter(context.Background(), tt.opts, tt.report)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.wantReport, gotReport)
			}
		})
	}
}
