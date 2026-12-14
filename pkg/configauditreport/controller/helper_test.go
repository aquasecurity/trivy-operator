package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/aquasecurity/trivy-operator/pkg/apis/aquasecurity/v1alpha1"
	"github.com/aquasecurity/trivy-operator/pkg/kube"
	"github.com/aquasecurity/trivy-operator/pkg/operator/etc"
	"github.com/aquasecurity/trivy-operator/pkg/trivyoperator"
	"github.com/aquasecurity/trivy/pkg/iac/scan"
	"github.com/aquasecurity/trivy/pkg/iac/types"
)

type scopeRecordingClient struct {
	client.Client
	lookups []client.ObjectKey
}

func (c *scopeRecordingClient) Get(_ context.Context, key client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
	c.lookups = append(c.lookups, key)
	return errors.New("scope test lookup")
}

func TestResourceReconcileRespectsNamespaceScope(t *testing.T) {
	c := &scopeRecordingClient{Client: fake.NewClientBuilder().Build()}
	r := &ResourceController{
		Logger: logr.Discard(), Config: etc.Config{Namespace: "operator", TargetNamespaces: "ingress,egress"},
		ObjectResolver: kube.NewObjectResolver(c, nil),
	}
	reconcile := r.reconcileResource(kube.KindPod)
	for _, namespace := range []string{"operator", "unrelated"} {
		_, err := reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKey{Namespace: namespace, Name: "app"}})
		require.NoError(t, err)
	}
	require.Empty(t, c.lookups)
	for _, namespace := range []string{"ingress", "egress"} {
		_, err := reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKey{Namespace: namespace, Name: "app"}})
		require.ErrorContains(t, err, "scope test lookup")
	}
	_, err := r.reconcileResource(kube.KindClusterRole)(t.Context(), ctrl.Request{NamespacedName: client.ObjectKey{Name: "role"}})
	require.ErrorContains(t, err, "scope test lookup")
	require.Len(t, c.lookups, 3)
}

const messageKSV048 = "ClusterRole 'system:controller:replicaset-controller' should not have access to resources ['pods', 'deployments', 'jobs', 'cronjobs', 'statefulsets', 'daemonsets', 'replicasets'ß, 'replicationcontrollers'] for verbs ['create', 'update', 'patch', 'delete', 'deletecollection', 'impersonate', '*']"

func newTestResource(kind string) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{}
	obj.SetKind(kind)
	obj.SetAPIVersion("v1")
	return obj
}

type demoResult struct {
	md types.Metadata
}

func (r demoResult) GetMetadata() types.Metadata {
	return r.md
}
func (demoResult) GetRawValue() any {
	return nil
}

func newDemoResult(filename string, start, end int) demoResult {
	return demoResult{
		md: types.NewMetadata(types.NewRange(filename, start, end, "", nil), ""),
	}
}

func newResults() scan.Results {
	results := scan.Results{}
	results.AddPassedRego("builtin.kubernetes.KCV0001", "deny", nil, newDemoResult("inputs/file_0.yaml", 0, 0))
	results.AddRego(messageKSV048, "builtin.kubernetes.KSV048", "deny", nil, newDemoResult("inputs/file_0.yaml", 0, 0))
	return results
}

func TestFilter(t *testing.T) {
	results := newResults()

	tests := []struct {
		name                     string
		resource                 client.Object
		bi                       trivyoperator.BuildInfo
		configData               trivyoperator.ConfigData
		config                   etc.Config
		defaultSeverity          string
		expectedMisconfiguration Misconfiguration
	}{
		{
			name:            "good case",
			resource:        newTestResource("Pod"),
			bi:              trivyoperator.BuildInfo{},
			configData:      trivyoperator.ConfigData{},
			config:          etc.Config{},
			defaultSeverity: "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
			expectedMisconfiguration: Misconfiguration{
				configAuditReportData: v1alpha1.ConfigAuditReportData{
					Scanner: v1alpha1.Scanner{
						Name:   "Trivy",
						Vendor: "Aqua Security",
					},
					Checks: []v1alpha1.Check{
						{
							Category: "Kubernetes Security Check",
							Success:  true,
						},
						{
							Category: "Kubernetes Security Check",
							Success:  false,
							Messages: []string{
								messageKSV048,
							},
						},
					},
				},
				rbacAssessmentReportData:  v1alpha1.RbacAssessmentReportData{},
				infraAssessmentReportData: v1alpha1.InfraAssessmentReportData{},
			},
		},
		{
			name:     "failed checks only",
			resource: newTestResource("Pod"),
			bi:       trivyoperator.BuildInfo{},
			configData: trivyoperator.ConfigData{
				trivyoperator.KeyReportRecordFailedChecksOnly: "true",
			},
			config:          etc.Config{},
			defaultSeverity: "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
			expectedMisconfiguration: Misconfiguration{
				configAuditReportData: v1alpha1.ConfigAuditReportData{
					Scanner: v1alpha1.Scanner{
						Name:   "Trivy",
						Vendor: "Aqua Security",
					},
					Checks: []v1alpha1.Check{
						{
							Category: "Kubernetes Security Check",
							Success:  false,
							Messages: []string{
								messageKSV048,
							},
						},
					},
				},
				rbacAssessmentReportData:  v1alpha1.RbacAssessmentReportData{},
				infraAssessmentReportData: v1alpha1.InfraAssessmentReportData{},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			misconfiguration := filter(results, test.resource, test.bi, test.configData, test.config, test.defaultSeverity)
			misconfiguration.configAuditReportData.UpdateTimestamp = test.expectedMisconfiguration.configAuditReportData.UpdateTimestamp
			assert.Equal(t, test.expectedMisconfiguration, misconfiguration)
		})
	}
}
