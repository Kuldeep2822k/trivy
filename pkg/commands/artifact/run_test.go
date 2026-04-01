package artifact

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/flag"
	"github.com/aquasecurity/trivy/pkg/scan"
)

func TestRunner_ScanRootfs(t *testing.T) {
	tests := []struct {
		name         string
		opts         flag.Options
		wantDisabled []analyzer.Type
	}{
		{
			name:         "default options",
			opts:         flag.Options{},
			wantDisabled: analyzer.TypeLockfiles,
		},
		{
			name: "with existing disabled analyzers",
			opts: flag.Options{
				DisabledAnalyzers: []analyzer.Type{analyzer.TypeAlpine},
			},
			wantDisabled: append([]analyzer.Type{analyzer.TypeAlpine}, analyzer.TypeLockfiles...),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &runner{
				initializeScanService: func(ctx context.Context, config ScannerConfig) (scan.Service, func(), error) {
					for _, d := range tt.wantDisabled {
						assert.Contains(t, config.ArtifactOption.DisabledAnalyzers, d)
					}
					return scan.Service{}, func() {}, errors.New("short circuit")
				},
			}

			_, err := r.ScanRootfs(context.Background(), tt.opts)
			assert.ErrorContains(t, err, "short circuit")
		})
	}
}
