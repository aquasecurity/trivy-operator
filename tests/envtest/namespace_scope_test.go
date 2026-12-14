package operator_test

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	controllerconfig "sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/aquasecurity/trivy-operator/pkg/apis/aquasecurity/v1alpha1"
	configcontroller "github.com/aquasecurity/trivy-operator/pkg/configauditreport/controller"
	"github.com/aquasecurity/trivy-operator/pkg/kube"
	"github.com/aquasecurity/trivy-operator/pkg/operator/etc"
	vulncontroller "github.com/aquasecurity/trivy-operator/pkg/vulnerabilityreport/controller"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

type scopeRecordingClient struct {
	client.Client
	requests chan client.ObjectKey
}

func (c *scopeRecordingClient) Get(_ context.Context, key client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
	if strings.HasPrefix(key.Name, "scope-owner-") {
		c.requests <- key
	}
	return apierrors.NewNotFound(schema.GroupResource{Resource: "scope-test"}, key.Name)
}

var _ = Describe("Namespace-scoped owned reports", func() {
	It("reconciles target namespaces but not the operator namespace", func() {
		const ingress = "scope-ingress"
		const egress = "scope-egress"
		for _, name := range []string{ingress, egress} {
			namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
			Expect(k8sClient.Create(ctx, namespace)).To(Succeed())
			DeferCleanup(func() { Expect(k8sClient.Delete(ctx, namespace)).To(Succeed()) })
		}

		manager, err := ctrl.NewManager(cfg, ctrl.Options{
			Scheme:  k8sClient.Scheme(),
			Logger:  ctrl.Log.WithName("scope-test"),
			Metrics: metricsserver.Options{BindAddress: "0"},
			Cache: cache.Options{DefaultNamespaces: map[string]cache.Config{
				"default": {}, ingress: {}, egress: {},
			}},
			Controller: controllerconfig.Controller{SkipNameValidation: ptr.To(true)},
		})
		Expect(err).NotTo(HaveOccurred())
		observed := &scopeRecordingClient{Client: manager.GetClient(), requests: make(chan client.ObjectKey, 100)}
		resolver := kube.NewObjectResolver(observed, &kube.CompatibleObjectMapper{})
		config := etc.Config{Namespace: "default", TargetNamespaces: ingress + "," + egress, TargetWorkloads: "pod"}
		managerCtx, managerCancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		scanRequests := make(chan vulncontroller.ScanJobRequest)
		Expect((&vulncontroller.WorkloadController{
			Logger: logr.Discard(), Config: config, Client: manager.GetClient(), ObjectResolver: resolver,
			SubmitScanJobChan: scanRequests,
		}).SetupWithManager(manager)).To(Succeed())
		Expect((&configcontroller.ResourceController{
			Logger: logr.Discard(), Config: config, ObjectResolver: resolver,
		}).SetupWithManager(manager)).To(Succeed())
		go func() { done <- manager.Start(managerCtx) }()
		DeferCleanup(func() {
			managerCancel()
			Eventually(done, 15*time.Second).Should(Receive(Succeed()))
			close(scanRequests)
		})
		Expect(manager.GetCache().WaitForCacheSync(managerCtx)).To(BeTrue())

		for _, namespace := range []string{"default", ingress, egress} {
			for _, kind := range []string{"vulnerability", "config"} {
				var report client.Object
				metadata := metav1.ObjectMeta{
					Name: "scope-" + kind, Namespace: namespace,
					OwnerReferences: []metav1.OwnerReference{{
						APIVersion: "v1", Kind: "Pod", Name: "scope-owner-" + kind,
						UID: "scope-owner", Controller: ptr.To(true),
					}},
				}
				switch kind {
				case "vulnerability":
					obj := &v1alpha1.VulnerabilityReport{}
					Expect(loadResource(obj, filepath.Join("testdata", "fixture", "vulnerability-ttl.yaml"))).To(Succeed())
					obj.ObjectMeta = metadata
					report = obj
				case "config":
					obj := &v1alpha1.ConfigAuditReport{}
					Expect(loadResource(obj, filepath.Join("testdata", "fixture", "pod-configauditreport-expected.yaml"))).To(Succeed())
					obj.ObjectMeta = metadata
					report = obj
				}
				Expect(k8sClient.Create(ctx, report)).To(Succeed())
				DeferCleanup(func() { Expect(k8sClient.Delete(ctx, report)).To(Succeed()) })
			}
		}

		expected := map[client.ObjectKey]bool{
			{Namespace: ingress, Name: "scope-owner-vulnerability"}: false,
			{Namespace: ingress, Name: "scope-owner-config"}:        false,
			{Namespace: egress, Name: "scope-owner-vulnerability"}:  false,
			{Namespace: egress, Name: "scope-owner-config"}:         false,
		}
		sawOutOfScope := false
		Eventually(func(g Gomega) {
			for len(observed.requests) > 0 {
				key := <-observed.requests
				if key.Namespace == "default" {
					sawOutOfScope = true
				}
				if _, ok := expected[key]; ok {
					expected[key] = true
				}
			}
			g.Expect(sawOutOfScope).To(BeFalse())
			for key, received := range expected {
				g.Expect(received).To(BeTrue(), "missing reconciliation for %v", key)
			}
		}, 15*time.Second, 100*time.Millisecond).Should(Succeed())
		Consistently(observed.requests, 2*time.Second).ShouldNot(Receive(WithTransform(
			func(key client.ObjectKey) string { return key.Namespace }, Equal("default"),
		)))
	})
})
