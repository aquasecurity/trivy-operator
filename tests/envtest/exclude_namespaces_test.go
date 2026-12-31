package operator_test

import (
	"path"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/aquasecurity/trivy-operator/pkg/apis/aquasecurity/v1alpha1"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// Regression coverage for reports of excluded namespaces being recreated: an
// event on a report that is left over in an excluded namespace used to queue
// its owner, which bypassed the namespace check on the owner's own events.
var _ = Describe("ConfigAudit in an excluded namespace", func() {
	const (
		timeout  = time.Second * 45
		interval = time.Millisecond * 250
	)

	It("should not reconcile the owner of an existing report", func() {
		By("waiting for a report in a namespace that is not excluded, so that the controllers are known to run")
		configMap := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "not-excluded", Namespace: "default"},
			Data:       map[string]string{"key": "value"},
		}
		Expect(k8sClient.Create(ctx, configMap)).Should(Succeed())
		DeferCleanup(func() {
			_ = k8sClient.Delete(ctx, configMap)
		})
		Eventually(func() error {
			return k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: "configmap-not-excluded"}, &v1alpha1.ConfigAuditReport{})
		}, timeout, interval).Should(Succeed())

		namespace := &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: excludedNamespace},
		}
		Expect(k8sClient.Create(ctx, namespace)).Should(Succeed())

		scanner := v1alpha1.Scanner{Name: "Trivy", Vendor: "Aqua Security", Version: "version"}
		leftoverReports := map[string]client.Object{
			"owns-config-audit-report": &v1alpha1.ConfigAuditReport{
				Report: v1alpha1.ConfigAuditReportData{
					UpdateTimestamp: metav1.Now(),
					Scanner:         scanner,
					Checks:          []v1alpha1.Check{},
				},
			},
			"owns-infra-assessment-report": &v1alpha1.InfraAssessmentReport{
				Report: v1alpha1.InfraAssessmentReportData{
					Scanner: scanner,
					Checks:  []v1alpha1.Check{},
				},
			},
		}

		for name, report := range leftoverReports {
			By("creating a CronJob that " + name)
			cronJob := &batchv1.CronJob{}
			Expect(loadResource(cronJob, path.Join("testdata", "fixture", "cronjob.yaml"))).Should(Succeed())
			cronJob.Name = name
			cronJob.Namespace = excludedNamespace
			Expect(k8sClient.Create(ctx, cronJob)).Should(Succeed())

			// A reconcile that doesn't find the CronJob in the cache is ignored,
			// which would hide the problem.
			Eventually(func() error {
				return cacheReader.Get(ctx, client.ObjectKeyFromObject(cronJob), &batchv1.CronJob{})
			}, timeout, interval).Should(Succeed())

			report.SetName("leftover")
			report.SetNamespace(excludedNamespace)
			report.SetOwnerReferences([]metav1.OwnerReference{
				*metav1.NewControllerRef(cronJob, batchv1.SchemeGroupVersion.WithKind("CronJob")),
			})
			Expect(k8sClient.Create(ctx, report)).Should(Succeed())
		}

		Consistently(func(g Gomega) {
			for name := range leftoverReports {
				err := k8sClient.Get(ctx, client.ObjectKey{Namespace: excludedNamespace, Name: "cronjob-" + name}, &v1alpha1.ConfigAuditReport{})
				g.Expect(errors.IsNotFound(err)).Should(BeTrue(), "unexpected report for CronJob %s", name)
			}
		}, 5*time.Second, interval).Should(Succeed())
	})
})
