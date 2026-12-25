package controller

import (
	"fmt"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/aquasecurity/trivy-operator/pkg/apis/aquasecurity/v1alpha1"
	"github.com/aquasecurity/trivy-operator/pkg/configauditreport"
	"github.com/aquasecurity/trivy-operator/pkg/kube"
	"github.com/aquasecurity/trivy-operator/pkg/operator/etc"
	"github.com/aquasecurity/trivy-operator/pkg/trivyoperator"
)

type stubConfigAuditConfig struct{}

func (stubConfigAuditConfig) GetUseBuiltinRegoPolicies() bool        { return false }
func (stubConfigAuditConfig) GetUseEmbeddedRegoPolicies() bool       { return false }
func (stubConfigAuditConfig) GetSupportedConfigAuditKinds() []string { return nil }
func (stubConfigAuditConfig) GetSeverity() string                    { return "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL" }

type stubPluginInMemory struct{}

func (stubPluginInMemory) Init(trivyoperator.PluginContext) error { return nil }
func (stubPluginInMemory) NewConfigForConfigAudit(trivyoperator.PluginContext) (configauditreport.ConfigAuditConfig, error) {
	return stubConfigAuditConfig{}, nil
}

type stubPolicyLoader struct{}

func (stubPolicyLoader) GetPoliciesAndBundlePath() ([]string, []string, error) {
	return nil, nil, nil
}

func TestPolicyConfigReconcileRequeuesWhenRbacExceedsBatchLimit(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	require.NoError(t, v1alpha1.AddToScheme(scheme))

	const ns = "trivy-system"
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      trivyoperator.PoliciesConfigMapName,
			Namespace: ns,
		},
	}

	objs := []client.Object{cm}
	for i := range 11 {
		objs = append(objs, &v1alpha1.RbacAssessmentReport{
			ObjectMeta: metav1.ObjectMeta{
				Name:      fmt.Sprintf("role-report-%d", i),
				Namespace: "default",
				Labels: map[string]string{
					trivyoperator.LabelPluginConfigHash: "stale-hash",
					trivyoperator.LabelResourceKind:     string(kube.KindRole),
				},
			},
		})
	}

	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	ctrlObj := &PolicyConfigController{
		Logger: logr.Discard(),
		Config: etc.Config{
			Namespace:                     ns,
			BatchDeleteLimit:              10,
			BatchDeleteDelay:              5 * time.Second,
			RbacAssessmentScannerEnabled:  true,
			InfraAssessmentScannerEnabled: true,
		},
		ObjectResolver: kube.ObjectResolver{Client: cl},
		PolicyLoader:   stubPolicyLoader{},
		PluginInMemory: stubPluginInMemory{},
	}

	res, err := ctrlObj.reconcileConfig(kube.KindRole)(t.Context(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: ns, Name: trivyoperator.PoliciesConfigMapName},
	})
	require.NoError(t, err)
	assert.Equal(t, 5*time.Second, res.RequeueAfter, "must requeue when stale RbacAssessmentReports exceed BatchDeleteLimit even with InfraAssessmentScannerEnabled=true")

	var remaining v1alpha1.RbacAssessmentReportList
	require.NoError(t, cl.List(t.Context(), &remaining))
	assert.Len(t, remaining.Items, 1)
}
