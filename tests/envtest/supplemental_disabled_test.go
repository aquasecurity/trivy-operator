package operator_test

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	controllerconfig "sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/aquasecurity/trivy-operator/pkg/apis/aquasecurity/v1alpha1"
	"github.com/aquasecurity/trivy-operator/pkg/kube"
	"github.com/aquasecurity/trivy-operator/pkg/operator/etc"
	"github.com/aquasecurity/trivy-operator/pkg/trivyoperator"
	"github.com/aquasecurity/trivy-operator/pkg/vulnerabilityreport"
	vulncontroller "github.com/aquasecurity/trivy-operator/pkg/vulnerabilityreport/controller"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Disabled supplemental vulnerability scans", func() {
	DescribeTable("logs when alternate storage disables injected scans", func(config etc.Config, wantWarning bool) {
		manager, err := ctrl.NewManager(cfg, ctrl.Options{Scheme: k8sClient.Scheme(),
			Metrics:    metricsserver.Options{BindAddress: "0"},
			Controller: controllerconfig.Controller{SkipNameValidation: ptr.To(true)}})
		Expect(err).NotTo(HaveOccurred())
		var messages []string
		logger := funcr.New(func(_, message string) { messages = append(messages, message) }, funcr.Options{})
		requests := make(chan vulncontroller.ScanJobRequest)
		config.Namespace = "default"
		config.TargetWorkloads = "replicaset"
		resolver := kube.NewObjectResolver(manager.GetClient(), &kube.CompatibleObjectMapper{})
		controller := &vulncontroller.WorkloadController{Logger: logger, Config: config,
			Client: manager.GetClient(), ObjectResolver: resolver, SubmitScanJobChan: requests}
		Expect(controller.SetupWithContext(ctx, manager)).To(Succeed())
		close(requests)
		if wantWarning {
			Expect(messages).To(HaveLen(1))
			Expect(messages[0]).To(ContainSubstring("disables admission-injected image scans and auto replacement handling"))
		} else {
			Expect(messages).To(BeEmpty())
		}
	},
		Entry("when alternate storage is effective", etc.Config{
			VulnerabilityScannerInjectedImagesEnabled: true, AltReportStorageEnabled: true, AltReportDir: "/reports",
		}, true),
		Entry("when the feature is disabled", etc.Config{
			AltReportStorageEnabled: true, AltReportDir: "/reports",
		}, false),
		Entry("when the directory is empty", etc.Config{
			VulnerabilityScannerInjectedImagesEnabled: true, AltReportStorageEnabled: true,
		}, false),
		Entry("when alternate storage is disabled", etc.Config{
			VulnerabilityScannerInjectedImagesEnabled: true, AltReportDir: "/reports",
		}, false),
	)

	DescribeTable("does not create injected jobs or reports for an admitted Pod", func(namespace string, config etc.Config) {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, ns)).To(Succeed()) })

		labels := map[string]string{"app": "disabled-test"}
		owner := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{Name: "disabled-test", Namespace: namespace},
			Spec: appsv1.ReplicaSetSpec{Replicas: ptr.To[int32](0), Selector: &metav1.LabelSelector{MatchLabels: labels},
				Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels},
					Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "proxy", Image: "auto"}}}}},
		}
		Expect(k8sClient.Create(ctx, owner)).To(Succeed())
		ref := metav1.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: owner.Name, UID: owner.UID, Controller: ptr.To(true)}
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "disabled-test-pod", Namespace: namespace, Labels: labels, OwnerReferences: []metav1.OwnerReference{ref}},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "proxy", Image: "proxy:v1"}}}}
		Expect(k8sClient.Create(ctx, pod)).To(Succeed())
		report := &v1alpha1.VulnerabilityReport{}
		Expect(loadResource(report, filepath.Join("testdata", "fixture", "vulnerability-ttl.yaml"))).To(Succeed())
		report.ObjectMeta = metav1.ObjectMeta{Name: "replicaset-disabled-test-proxy", Namespace: namespace, OwnerReferences: []metav1.OwnerReference{ref},
			Labels: map[string]string{
				trivyoperator.LabelResourceKind: "ReplicaSet", trivyoperator.LabelResourceNamespace: namespace,
				trivyoperator.LabelResourceName: owner.Name, trivyoperator.LabelContainerName: "proxy",
				trivyoperator.LabelResourceSpecHash: kube.ComputeHash(owner.Spec.Template.Spec),
			}}
		Expect(k8sClient.Create(ctx, report)).To(Succeed())
		manager, err := ctrl.NewManager(cfg, ctrl.Options{Scheme: k8sClient.Scheme(), Logger: ctrl.Log.WithName("disabled-test"),
			Metrics:    metricsserver.Options{BindAddress: "0"},
			Cache:      cache.Options{DefaultNamespaces: map[string]cache.Config{namespace: {}}},
			Controller: controllerconfig.Controller{SkipNameValidation: ptr.To(true)}})
		Expect(err).NotTo(HaveOccurred())
		resolver := kube.NewObjectResolver(manager.GetClient(), &kube.CompatibleObjectMapper{})
		managerCtx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		requests := make(chan vulncontroller.ScanJobRequest)
		config.Namespace = namespace
		config.TargetNamespaces = namespace
		config.TargetWorkloads = "replicaset"
		config.VulnerabilityScannerEnabled = true
		Expect((&vulncontroller.WorkloadController{Logger: logr.Discard(), Config: config,
			Client: manager.GetClient(), ObjectResolver: resolver, ConfigData: trivyoperator.GetDefaultConfig(),
			VulnerabilityReadWriter: vulnerabilityreport.NewReadWriter(&resolver), SubmitScanJobChan: requests,
		}).SetupWithContext(managerCtx, manager)).To(Succeed())
		go func() { done <- manager.Start(managerCtx) }()
		DeferCleanup(func() {
			cancel()
			Eventually(done, 15*time.Second).Should(Receive(Succeed()))
			close(requests)
		})
		Expect(manager.GetCache().WaitForCacheSync(managerCtx)).To(BeTrue())
		Consistently(func(g Gomega) {
			var reports v1alpha1.VulnerabilityReportList
			g.Expect(k8sClient.List(ctx, &reports, client.InNamespace(namespace))).To(Succeed())
			for _, r := range reports.Items {
				g.Expect(strings.HasPrefix(r.Name, "injected-")).To(BeFalse())
			}
			var jobs batchv1.JobList
			g.Expect(k8sClient.List(ctx, &jobs, client.InNamespace(namespace))).To(Succeed())
			g.Expect(jobs.Items).To(BeEmpty())
		}, 2*time.Second, 100*time.Millisecond).Should(Succeed())
	},
		Entry("with the feature flag disabled", "supplemental-disabled", etc.Config{}),
		Entry("with alternate storage enabled", "supplemental-alt", etc.Config{
			VulnerabilityScannerInjectedImagesEnabled: true, AltReportStorageEnabled: true, AltReportDir: "/reports",
		}),
	)
})
