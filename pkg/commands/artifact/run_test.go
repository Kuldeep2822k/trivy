package artifact

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/flag"
	"github.com/aquasecurity/trivy/pkg/scan"
)

func TestRunner_ScanRootfs(t *testing.T) {
	tests := []struct {
		name string
		opts flag.Options
	}{
		{
			name: "happy path",
			opts: flag.Options{
				DisabledAnalyzers: []analyzer.Type{analyzer.TypeOSes[0]},
			},
		},
		{
			name: "with empty analyzers",
			opts: flag.Options{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotConf ScannerConfig

			r := &runner{
				initializeScanService: func(ctx context.Context, conf ScannerConfig) (scan.Service, func(), error) {
					gotConf = conf
					return scan.Service{}, func() {}, errors.New("mock error")
				},
			}

			_, err := r.ScanRootfs(context.Background(), tt.opts)

			require.Error(t, err)
			assert.Contains(t, err.Error(), "mock error")

			for _, l := range analyzer.TypeLockfiles {
				assert.Contains(t, gotConf.ArtifactOption.DisabledAnalyzers, l)
			}
		})
	}
}
