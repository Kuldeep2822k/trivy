package vex

import (
	"testing"

	"github.com/gocsaf/csaf/v3/csaf"
	"github.com/package-url/packageurl-go"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"

	"github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	ttypes "github.com/aquasecurity/trivy/pkg/types"
)

func TestCSAF_Filter(t *testing.T) {
	// 1. Construct a minimal core.BOM with one component
	bom := core.NewBOM(core.Options{})
	comp := &core.Component{
		Type:    core.TypeLibrary,
		Name:    "dummy-pkg",
		Version: "1.0.0",
		PkgIdentifier: types.PkgIdentifier{
			PURL: &packageurl.PackageURL{
				Type:      packageurl.TypeGolang,
				Namespace: "github.com/dummy",
				Name:      "dummy-pkg",
				Version:   "1.0.0",
			},
		},
	}

	// AddComponent will generate a UUID and assign it to the component.
	bom.AddComponent(comp)

	// Update UID to match the generated component's ID for filterVulnerabilities to find it.
	comp.PkgIdentifier.UID = comp.ID().String()

	// 2. Construct a types.Result
	vuln1 := ttypes.DetectedVulnerability{
		VulnerabilityID: "CVE-2023-0001",
		PkgName:         "dummy-pkg",
		PkgIdentifier:   comp.PkgIdentifier,
	}
	vuln2 := ttypes.DetectedVulnerability{
		VulnerabilityID: "CVE-2023-0002", // Not filtered
		PkgName:         "dummy-pkg",
		PkgIdentifier:   comp.PkgIdentifier,
	}

	result := ttypes.Result{
		Vulnerabilities: []ttypes.DetectedVulnerability{vuln1, vuln2},
	}

	// 3. Construct a minimal CSAF Advisory
	advisory := csaf.Advisory{
		Vulnerabilities: []*csaf.Vulnerability{
			{
				CVE: lo.ToPtr(csaf.CVE("CVE-2023-0001")),
				ProductStatus: &csaf.ProductStatus{
					KnownNotAffected: lo.ToPtr(csaf.Products{
						lo.ToPtr(csaf.ProductID("product-1")),
					}),
				},
				Threats: []*csaf.Threat{
					{
						Category: lo.ToPtr(csaf.CSAFThreatCategoryImpact),
						Details:  lo.ToPtr("Not vulnerable because reasons"),
					},
				},
			},
		},
		ProductTree: &csaf.ProductTree{
			FullProductNames: lo.ToPtr(csaf.FullProductNames{
				{
					ProductID: lo.ToPtr(csaf.ProductID("product-1")),
					Name:      lo.ToPtr("Dummy Product"),
					ProductIdentificationHelper: &csaf.ProductIdentificationHelper{
						PURL: lo.ToPtr(csaf.PURL(comp.PkgIdentifier.PURL.String())),
					},
				},
			}),
		},
	}

	c := newCSAF(advisory, "test-source")

	// 4. Call Filter
	c.Filter(&result, bom)

	// 5. Verify
	assert.Len(t, result.Vulnerabilities, 1, "Expected 1 vulnerability remaining")
	assert.Equal(t, "CVE-2023-0002", result.Vulnerabilities[0].VulnerabilityID)

	assert.Len(t, result.ModifiedFindings, 1, "Expected 1 modified finding")
	finding, ok := result.ModifiedFindings[0].Finding.(ttypes.DetectedVulnerability)
	assert.True(t, ok, "Expected finding to be of type DetectedVulnerability")
	assert.Equal(t, "CVE-2023-0001", finding.VulnerabilityID)
	assert.Equal(t, ttypes.FindingStatusNotAffected, result.ModifiedFindings[0].Status)
	assert.Equal(t, "Not vulnerable because reasons", result.ModifiedFindings[0].Statement)
	assert.Equal(t, "test-source", result.ModifiedFindings[0].Source)
}
