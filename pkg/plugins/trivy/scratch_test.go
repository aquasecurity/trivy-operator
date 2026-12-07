package trivy_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/aquasecurity/trivy-operator/pkg/ext"
	"github.com/aquasecurity/trivy-operator/pkg/kube"
	"github.com/aquasecurity/trivy-operator/pkg/plugins/trivy"
	"github.com/aquasecurity/trivy-operator/pkg/trivyoperator"
)

func TestScanJobScratchVolumes(t *testing.T) {
	workload := &appsv1.ReplicaSet{Spec: appsv1.ReplicaSetSpec{Template: corev1.PodTemplateSpec{
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "busybox:1.34.1"}}},
	}}}
	config := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "trivy-operator-trivy-config", Namespace: "operator"},
		Data: map[string]string{
			"trivy.repository": "ghcr.io/aquasecurity/trivy", "trivy.tag": "0.35.0",
			"trivy.mode": string(trivy.Standalone), "trivy.command": string(trivy.Image),
			"trivy.dbRepository":          trivy.DefaultDBRepository,
			"trivy.scanJobTmpEmptyDir":    `{"medium":"Memory","sizeLimit":"64Mi"}`,
			"trivy.scanJobResultEmptyDir": `{"sizeLimit":"16Mi"}`,
		},
	}
	client := fake.NewClientBuilder().WithObjects(config).Build()
	ctx := trivyoperator.NewPluginContext().WithName(trivy.Plugin).WithNamespace("operator").WithClient(client).Get()
	resolver := kube.NewObjectResolver(client, &kube.CompatibleObjectMapper{})
	plugin := trivy.NewPlugin(fixedClock, ext.NewSimpleIDGenerator(), &resolver)
	spec, _, err := plugin.GetScanJobSpec(ctx, workload, nil, nil, nil)
	require.NoError(t, err)
	volumes := map[string]*corev1.EmptyDirVolumeSource{}
	for _, volume := range spec.Volumes {
		volumes[volume.Name] = volume.EmptyDir
	}
	require.NotNil(t, volumes["tmp"])
	require.Equal(t, corev1.StorageMediumMemory, volumes["tmp"].Medium)
	require.Equal(t, "64Mi", volumes["tmp"].SizeLimit.String())
	require.NotNil(t, volumes["scanresult"])
	require.Equal(t, corev1.StorageMediumDefault, volumes["scanresult"].Medium)
	require.Equal(t, "16Mi", volumes["scanresult"].SizeLimit.String())
}
