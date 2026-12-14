package compliance

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/aquasecurity/trivy-operator/pkg/apis/aquasecurity/v1alpha1"
	"github.com/aquasecurity/trivy-operator/pkg/operator/etc"
	"github.com/aquasecurity/trivy-operator/pkg/trivyoperator"
)

// writeMisconfigFile writes report data the way the resource controller and
// node collector do with alternate report storage enabled.
func writeMisconfigFile(t *testing.T, path string, checks ...v1alpha1.Check) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	data, err := json.Marshal(v1alpha1.ConfigAuditReportData{Checks: checks})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))
}

func TestMisconfigFilesToTrivyResults(t *testing.T) {
	dir := t.TempDir()
	writeMisconfigFile(t, filepath.Join(dir, "config_audit_reports", "team-a", "ReplicaSet-web-5d9c7.json"),
		v1alpha1.Check{ID: "KSV001", Title: "root", Success: false})
	writeMisconfigFile(t, filepath.Join(dir, "rbac_assessment_reports", "ClusterRole-admin.json"),
		v1alpha1.Check{ID: "KSV044", Title: "wildcard", Success: true})
	writeMisconfigFile(t, filepath.Join(dir, "cluster_infra_assessment_reports", "Node-node-1.json"),
		v1alpha1.Check{ID: "KCV0001", Title: "kubelet", Success: false})
	// not included, as in CR mode (no ClusterConfigAuditReports)
	writeMisconfigFile(t, filepath.Join(dir, "config_audit_reports", "ClusterRole-admin.json"),
		v1alpha1.Check{ID: "KSV045", Title: "excluded", Success: false})
	// left over from the flat layout of earlier versions
	writeMisconfigFile(t, filepath.Join(dir, "rbac_assessment_reports", "Role-reader.json"),
		v1alpha1.Check{ID: "KSV046", Title: "leftover", Success: false})
	// unreadable files are skipped, as are non-report files
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config_audit_reports", "team-a", "Pod-broken.json"), []byte(`{"checks":`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config_audit_reports", "README"), []byte("x"), 0o600))

	results, err := misconfigFilesToTrivyResults(dir, logr.Discard())
	require.NoError(t, err)

	got := map[string]string{} // target -> AVD ID
	for _, rs := range results {
		for _, r := range rs {
			for _, m := range r.Misconfigurations {
				got[r.Target] = m.AVDID
			}
		}
	}
	assert.Equal(t, map[string]string{
		"team-a/replicaset-web-5d9c7": "AVD-KSV-0001",
		"/clusterrole-admin":          "AVD-KSV-0044",
		"/node-node-1":                "AVD-KCV-0001",
	}, got)
}

func TestMisconfigFilesToTrivyResultsMissingDir(t *testing.T) {
	results, err := misconfigFilesToTrivyResults(t.TempDir(), logr.Discard())
	require.NoError(t, err)
	assert.Empty(t, results)
}

func TestGenerateComplianceReportAltStorage(t *testing.T) {
	dir := t.TempDir()
	writeMisconfigFile(t, filepath.Join(dir, "config_audit_reports", "team-a", "ReplicaSet-web.json"),
		v1alpha1.Check{ID: "AVD-KSV-0001", Title: "some check", Success: false})

	ccr := &v1alpha1.ClusterComplianceReport{
		ObjectMeta: v1.ObjectMeta{Name: "nsa"},
		Spec: v1alpha1.ReportSpec{
			ReportFormat: v1alpha1.ReportSummary,
			Compliance: v1alpha1.Compliance{
				ID:    "nsa",
				Title: "nsa",
				Controls: []v1alpha1.Control{
					{ID: "1.0", Checks: []v1alpha1.SpecCheck{{ID: "AVD-KSV-0001"}}},
					{ID: "2.0", Checks: []v1alpha1.SpecCheck{{ID: "AVD-KSV-0002"}}},
				},
			},
		},
	}
	// no ConfigAuditReport CRs exist in this mode
	c := fake.NewClientBuilder().WithScheme(trivyoperator.NewScheme()).
		WithObjects(ccr).WithStatusSubresource(ccr).Build()

	mgr := NewMgr(c, etc.Config{AltReportStorageEnabled: true, AltReportDir: dir})
	require.NoError(t, mgr.GenerateComplianceReport(t.Context(), ccr.Spec))

	// the full report is written to a file, computed from the report files
	raw, err := os.ReadFile(filepath.Join(dir, "cluster_compliance_report", "ClusterComplianceReport-nsa.json"))
	require.NoError(t, err)
	var fromFile v1alpha1.ClusterComplianceReport
	require.NoError(t, json.Unmarshal(raw, &fromFile))
	require.NotNil(t, fromFile.Status.SummaryReport)
	assert.Equal(t, 1, fromFile.Status.Summary.FailCount)

	// the CR keeps the summary, the summary report (used by the compliance
	// metrics) and the update time (which schedules the next run)
	got, err := getReport(t.Context(), c)
	require.NoError(t, err)
	assert.Equal(t, 1, got.Status.Summary.FailCount)
	assert.False(t, got.Status.UpdateTimestamp.IsZero())
	assert.NotNil(t, got.Status.SummaryReport)
	assert.Nil(t, got.Status.DetailReport)
}
