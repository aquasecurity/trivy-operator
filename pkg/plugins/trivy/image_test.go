package trivy_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/aquasecurity/trivy-operator/pkg/apis/aquasecurity/v1alpha1"
	"github.com/aquasecurity/trivy-operator/pkg/ext"
	"github.com/aquasecurity/trivy-operator/pkg/kube"
	"github.com/aquasecurity/trivy-operator/pkg/plugins/trivy"
	"github.com/aquasecurity/trivy-operator/pkg/trivyoperator"
)

func TestCheckGcpCrOrPrivateRegistry(t *testing.T) {
	assert.True(t, trivy.CheckGcpCrOrPrivateRegistry("gcr.io/company/application"))
	assert.True(t, trivy.CheckGcpCrOrPrivateRegistry("us.gcr.io/company/application"))
	assert.True(t, trivy.CheckGcpCrOrPrivateRegistry("eu.gcr.io/company/application"))
	assert.True(t, trivy.CheckGcpCrOrPrivateRegistry("asia.gcr.io/company/application"))
	assert.True(t, trivy.CheckGcpCrOrPrivateRegistry("us-central1-docker.pkg.dev/company/application"))
}

func TestGetMirroredImage(t *testing.T) {
	testCases := []struct {
		name          string
		image         string
		mirrors       map[string]string
		expected      string
		expectedError string
	}{
		{
			name:     "Mirror not match",
			image:    "alpine",
			mirrors:  map[string]string{"gcr.io": "mirror.io"},
			expected: "alpine",
		},
		{
			name:     "Mirror match",
			image:    "alpine",
			mirrors:  map[string]string{"index.docker.io": "mirror.io"},
			expected: "mirror.io/library/alpine:latest",
		},
		{
			name:          "Broken image",
			image:         "alpine@sha256:broken",
			expectedError: "could not parse reference: alpine@sha256:broken",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			expected, err := trivy.GetMirroredImage(tc.image, tc.mirrors)
			if tc.expectedError != "" {
				require.EqualError(t, err, tc.expectedError)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.expected, expected)
			}
		})
	}
}

func TestGetSbomScanCommandAndArgs(t *testing.T) {
	testCases := []struct {
		name           string
		mode           trivy.Mode
		sbomFile       string
		serverUrl      string
		resultFileName string
		wantCmd        []string
		wantArgs       []string
		compressedLogs string
	}{
		{
			name:           "command and args for standalone mode compress",
			mode:           trivy.Standalone,
			sbomFile:       "/tmp/scan/bom.json",
			serverUrl:      "",
			resultFileName: "result_output.json",
			compressedLogs: "true",
			wantArgs:       []string{"-c", "trivy --cache-dir /tmp/trivy/.cache sbom --format json /tmp/scan/bom.json --slow --skip-db-update --output /tmp/scan/result_output.json 2>/tmp/scan/result_output.json.log ; rc=$?; if [ $rc -eq 1 ]; then cat /tmp/scan/result_output.json.log; else bzip2 -c /tmp/scan/result_output.json | base64; fi; exit $rc"},
			wantCmd:        []string{"/bin/sh"},
		},
		{
			name:           "command and args for standalone mode non compress",
			mode:           trivy.Standalone,
			sbomFile:       "/tmp/scan/bom.json",
			serverUrl:      "",
			resultFileName: "result_output.json",
			compressedLogs: "false",
			wantArgs:       []string{"-c", "trivy --cache-dir /tmp/trivy/.cache sbom --format json /tmp/scan/bom.json --slow --skip-db-update --output /tmp/scan/result_output.json 2>/tmp/scan/result_output.json.log ; rc=$?; if [ $rc -eq 1 ]; then cat /tmp/scan/result_output.json.log; else cat /tmp/scan/result_output.json; fi; exit $rc"},
			wantCmd:        []string{"/bin/sh"},
		},
		{
			name:           "command and args for client/server mode compress",
			mode:           trivy.ClientServer,
			sbomFile:       "/tmp/scan/bom.json",
			serverUrl:      "http://trivy-server:8080",
			resultFileName: "result_output.json",
			compressedLogs: "true",
			wantArgs:       []string{"-c", "trivy --cache-dir /tmp/trivy/.cache sbom --format json --server http://trivy-server:8080 /tmp/scan/bom.json --slow --output /tmp/scan/result_output.json 2>/tmp/scan/result_output.json.log ; rc=$?; if [ $rc -eq 1 ]; then cat /tmp/scan/result_output.json.log; else bzip2 -c /tmp/scan/result_output.json | base64; fi; exit $rc"},
			wantCmd:        []string{"/bin/sh"},
		},
		{
			name:           "command and args for client/server mode non compress",
			mode:           trivy.ClientServer,
			sbomFile:       "/tmp/scan/bom.json",
			serverUrl:      "http://trivy-server:8080",
			resultFileName: "result_output.json",
			compressedLogs: "false",
			wantArgs:       []string{"-c", "trivy --cache-dir /tmp/trivy/.cache sbom --format json --server http://trivy-server:8080 /tmp/scan/bom.json --slow --output /tmp/scan/result_output.json 2>/tmp/scan/result_output.json.log ; rc=$?; if [ $rc -eq 1 ]; then cat /tmp/scan/result_output.json.log; else cat /tmp/scan/result_output.json; fi; exit $rc"},
			wantCmd:        []string{"/bin/sh"},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := fake.NewClientBuilder().
				WithScheme(trivyoperator.NewScheme()).
				WithObjects(&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "trivy-operator-trivy-config",
						Namespace: "trivyoperator-ns",
					},
					Data: map[string]string{
						"trivy.tag":                    "0.41.0",
						"scanJob.compressLogs":         tc.compressedLogs,
						"trivy.clientServerSkipUpdate": "false",
					},
				}).
				Build()

			pluginContext := trivyoperator.NewPluginContext().
				WithName("trivy").
				WithNamespace("trivyoperator-ns").
				WithClient(client).
				WithTrivyOperatorConfig(map[string]string{
					"trivy.tag":                    "0.41.0",
					"scanJob.compressLogs":         tc.compressedLogs,
					"trivy.clientServerSkipUpdate": "false",
				}).
				Get()
			cmd, args := trivy.GetSbomScanCommandAndArgs(pluginContext, tc.mode, tc.sbomFile, tc.serverUrl, tc.resultFileName)
			assert.Equal(t, tc.wantCmd, cmd)
			assert.Equal(t, tc.wantArgs, args)
		})
	}
}

func TestGetScanJobSpec_ImageRefInScanCommand(t *testing.T) {
	testCases := []struct {
		name      string
		image     string
		wantImage string
		wantErr   string
	}{
		{
			name:      "tag",
			image:     "busybox:1.34.1",
			wantImage: "busybox:1.34.1",
		},
		{
			name:      "registry with port and digest",
			image:     "registry.example.com:5000/team/app@sha256:9a839e63dad54c3a6d1834e29692c8492d93f90c59c978c1ed79109ea4fb9a54",
			wantImage: "registry.example.com:5000/team/app@sha256:9a839e63dad54c3a6d1834e29692c8492d93f90c59c978c1ed79109ea4fb9a54",
		},
		{
			name:      "IPv6 registry is quoted",
			image:     "[fd00::1]:5000/team/app:1.0",
			wantImage: "'[fd00::1]:5000/team/app:1.0'",
		},
		{
			name:    "variable reference in registry",
			image:   "registry$(TRIVY_SKIP_FILES).example.com/app:1.0",
			wantErr: "contains characters that are not allowed in an image reference",
		},
		{
			name:    "shell separator in registry",
			image:   "registry.example.com;true/app:1.0",
			wantErr: "contains characters that are not allowed in an image reference",
		},
		{
			name:    "quote in registry",
			image:   "registry.example.com'/app:1.0",
			wantErr: "contains characters that are not allowed in an image reference",
		},
		{
			name:    "leading dash",
			image:   "--debug",
			wantErr: "contains characters that are not allowed in an image reference",
		},
	}

	configData := map[string]string{
		"trivy.dbRepository":     trivy.DefaultDBRepository,
		"trivy.javaDbRepository": trivy.DefaultJavaDBRepository,
		"trivy.repository":       "gcr.io/aquasec/trivy",
		"trivy.tag":              "0.35.0",
		"trivy.mode":             string(trivy.Standalone),
		"trivy.command":          string(trivy.Image),
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			workloadSpec := &appsv1.ReplicaSet{
				Spec: appsv1.ReplicaSetSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: tc.image}}},
					},
				},
			}
			fakeclient := fake.NewClientBuilder().WithObjects(
				&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "trivy-operator-trivy-config", Namespace: "trivyoperator-ns"}, Data: configData},
			).Build()
			pluginContext := trivyoperator.NewPluginContext().
				WithName(trivy.Plugin).
				WithNamespace("trivyoperator-ns").
				WithServiceAccountName("trivyoperator-sa").
				WithClient(fakeclient).
				Get()
			resolver := kube.NewObjectResolver(fakeclient, &kube.CompatibleObjectMapper{})
			instance := trivy.NewPlugin(fixedClock, ext.NewSimpleIDGenerator(), &resolver)

			jobSpec, _, err := instance.GetScanJobSpec(pluginContext, workloadSpec, nil, nil, make(map[string]v1alpha1.SbomReportData))
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Len(t, jobSpec.Containers, 1)
			require.Len(t, jobSpec.Containers[0].Args, 2)
			assert.True(t, strings.HasPrefix(jobSpec.Containers[0].Args[1], "trivy image "+tc.wantImage+" --cache-dir "), jobSpec.Containers[0].Args[1])
		})
	}
}
