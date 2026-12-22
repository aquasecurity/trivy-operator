package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/aquasecurity/trivy/pkg/iac/scan"
)

func TestIsIgnored(t *testing.T) {
	result := scan.Result{}
	result.SetRule(scan.Rule{
		ID:      "KSV-0020",
		Aliases: []string{"AVD-KSV-0020", "KSV020"},
	})

	tests := []struct {
		name    string
		ignored []string
		want    bool
	}{
		{name: "no ignored checks", ignored: nil, want: false},
		{name: "check ID", ignored: []string{"KSV-0020"}, want: true},
		{name: "AVD alias", ignored: []string{"AVD-KSV-0020"}, want: true},
		{name: "short alias", ignored: []string{"KSV020"}, want: true},
		{name: "lower case and spaces", ignored: []string{" ksv-0020 "}, want: true},
		{name: "another check", ignored: []string{"KSV-0021"}, want: false},
		{name: "one match in a list", ignored: []string{"KSV-0021", "KSV-0020"}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, IsIgnored(result, tt.ignored))
		})
	}
}
