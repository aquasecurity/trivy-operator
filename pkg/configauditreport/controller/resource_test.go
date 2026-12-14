package controller

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/aquasecurity/trivy-operator/pkg/kube"
	"github.com/aquasecurity/trivy-operator/pkg/operator/etc"
	"github.com/aquasecurity/trivy-operator/pkg/utils"
)

func TestWriteAlternateReportsKeepsNamespacesApart(t *testing.T) {
	dir := t.TempDir()
	r := &ResourceController{
		Config: etc.Config{AltReportStorageEnabled: true, AltReportDir: dir},
	}

	newObject := func(kind, namespace, name string) *unstructured.Unstructured {
		obj := &unstructured.Unstructured{}
		obj.SetAPIVersion("v1")
		obj.SetKind(kind)
		obj.SetNamespace(namespace)
		obj.SetName(name)
		return obj
	}

	for _, obj := range []*unstructured.Unstructured{
		newObject("ConfigMap", "team-a", "settings"),
		newObject("ConfigMap", "team-b", "settings"),
		newObject("ClusterRole", "", "reader"),
	} {
		_, err := r.writeAlternateReports(obj, Misconfiguration{}, logr.Discard())
		require.NoError(t, err)
	}

	reportDir := filepath.Join(dir, "config_audit_reports")
	assert.FileExists(t, filepath.Join(reportDir, "team-a", "ConfigMap-settings.json"))
	assert.FileExists(t, filepath.Join(reportDir, "team-b", "ConfigMap-settings.json"))
	assert.FileExists(t, filepath.Join(reportDir, "ClusterRole-reader.json"))
	assert.NoFileExists(t, filepath.Join(reportDir, "ConfigMap-settings.json"))
}

func TestRemoveAltReports(t *testing.T) {
	dir := t.TempDir()
	write := func(sub, namespace, kind, name string) string {
		p, err := utils.AltReportFilePath(filepath.Join(dir, sub), namespace, kind, name, "")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(p, []byte(`{"checks":[]}`), 0o600))
		return p
	}
	removed := []string{
		write(altConfigAuditReportsDir, "team-a", "ConfigMap", "settings"),
		write(altRbacAssessmentReportsDir, "team-a", "ConfigMap", "settings"),
		write(altInfraAssessmentReportsDir, "team-a", "ConfigMap", "settings"),
	}
	kept := []string{
		write(altConfigAuditReportsDir, "team-b", "ConfigMap", "settings"),
		write(altConfigAuditReportsDir, "team-a", "ConfigMap", "settings-extra"),
	}

	ref := kube.ObjectRef{Kind: "ConfigMap", Name: "settings", Namespace: "team-a"}
	require.NoError(t, removeAltReports(dir, ref))
	for _, p := range removed {
		assert.NoFileExists(t, p)
	}
	for _, p := range kept {
		assert.FileExists(t, p)
	}
	// removing again is not an error
	require.NoError(t, removeAltReports(dir, ref))
}
