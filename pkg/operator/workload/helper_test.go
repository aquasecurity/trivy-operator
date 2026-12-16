package workload

import (
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/aquasecurity/trivy-operator/pkg/apis/aquasecurity/v1alpha1"
	"github.com/aquasecurity/trivy-operator/pkg/kube"
	"github.com/aquasecurity/trivy-operator/pkg/trivyoperator"
)

func TestSkipProcessingInactiveReplicaSetWithoutPods(t *testing.T) {
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "demo",
			Namespace: "default",
			Annotations: map[string]string{
				"deployment.kubernetes.io/revision": "2",
			},
		},
	}
	inactiveReplicaSet := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "demo-old",
			Namespace: "default",
			Annotations: map[string]string{
				"deployment.kubernetes.io/revision": "1",
			},
			OwnerReferences: []metav1.OwnerReference{
				{
					APIVersion: "apps/v1",
					Kind:       "Deployment",
					Name:       "demo",
					UID:        "deployment-uid",
					Controller: ptr.To(true),
				},
			},
		},
		Spec: appsv1.ReplicaSetSpec{
			Replicas: ptr.To[int32](0),
			Selector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "demo"},
			},
		},
	}
	report := &v1alpha1.VulnerabilityReport{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "report-old",
			Namespace: "default",
			Labels: map[string]string{
				trivyoperator.LabelResourceName: inactiveReplicaSet.Name,
			},
		},
	}

	cli := fake.NewClientBuilder().
		WithScheme(trivyoperator.NewScheme()).
		WithObjects(deployment, inactiveReplicaSet, report).
		Build()
	resolver := kube.NewObjectResolver(cli, &kube.CompatibleObjectMapper{})

	skipped, err := SkipProcessing(t.Context(), inactiveReplicaSet, resolver, true, logr.Discard(), nil)

	require.NoError(t, err)
	assert.True(t, skipped)
	var updated v1alpha1.VulnerabilityReport
	require.NoError(t, cli.Get(t.Context(), client.ObjectKey{Namespace: "default", Name: "report-old"}, &updated))
	assert.Equal(t, "0s", updated.Annotations[v1alpha1.TTLReportAnnotation])
}

func TestSkipProcessingActiveReplicaSetWithoutPodsKeepsReports(t *testing.T) {
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "demo",
			Namespace: "default",
			Annotations: map[string]string{
				"deployment.kubernetes.io/revision": "2",
			},
		},
	}
	activeReplicaSet := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "demo-current",
			Namespace: "default",
			Annotations: map[string]string{
				"deployment.kubernetes.io/revision": "2",
			},
			OwnerReferences: []metav1.OwnerReference{
				{
					APIVersion: "apps/v1",
					Kind:       "Deployment",
					Name:       "demo",
					UID:        "deployment-uid",
					Controller: ptr.To(true),
				},
			},
		},
		Spec: appsv1.ReplicaSetSpec{
			Replicas: ptr.To[int32](0),
			Selector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "demo"},
			},
		},
	}
	report := &v1alpha1.VulnerabilityReport{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "report-current",
			Namespace: "default",
			Labels: map[string]string{
				trivyoperator.LabelResourceName: activeReplicaSet.Name,
			},
		},
	}

	cli := fake.NewClientBuilder().
		WithScheme(trivyoperator.NewScheme()).
		WithObjects(deployment, activeReplicaSet, report).
		Build()
	resolver := kube.NewObjectResolver(cli, &kube.CompatibleObjectMapper{})

	skipped, err := SkipProcessing(t.Context(), activeReplicaSet, resolver, true, logr.Discard(), nil)

	require.NoError(t, err)
	assert.True(t, skipped)
	var updated v1alpha1.VulnerabilityReport
	require.NoError(t, cli.Get(t.Context(), client.ObjectKey{Namespace: "default", Name: "report-current"}, &updated))
	assert.NotContains(t, updated.Annotations, v1alpha1.TTLReportAnnotation)
}
