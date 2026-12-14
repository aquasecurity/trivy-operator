package operator_test

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/aquasecurity/trivy-operator/pkg/trivyoperator"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Supplemental vulnerability scans", func() {
	It("scans injected regular, init, and ephemeral images once across replicas", func() {
		const namespace = "default"
		const timeout = 45 * time.Second
		const interval = 250 * time.Millisecond

		labels := map[string]string{"app": "supplemental-injected-images"}
		replicas := int32(0)
		owner := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{Name: "supplemental-injected-images", Namespace: namespace},
			Spec: appsv1.ReplicaSetSpec{
				Replicas: &replicas,
				Selector: &metav1.LabelSelector{MatchLabels: labels},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: labels},
					Spec: corev1.PodSpec{Containers: []corev1.Container{
						{Name: "app", Image: "app:v1"}, {Name: "injected-sidecar", Image: "auto"},
					}},
				},
			},
		}
		Expect(k8sClient.Create(ctx, owner)).To(Succeed())

		webhook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var review admissionv1.AdmissionReview
			if err := json.NewDecoder(r.Body).Decode(&review); err != nil || review.Request == nil {
				http.Error(w, "invalid admission review", http.StatusBadRequest)
				return
			}
			patch := []byte(`[
				{"op":"replace","path":"/spec/containers/1/image","value":"sidecar:v1"},
				{"op":"add","path":"/spec/initContainers","value":[{"name":"injected-init","image":"init:v1"}]}
			]`)
			patchType := admissionv1.PatchTypeJSONPatch
			response := admissionv1.AdmissionReview{
				TypeMeta: metav1.TypeMeta{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview"},
				Response: &admissionv1.AdmissionResponse{UID: review.Request.UID, Allowed: true, Patch: patch, PatchType: &patchType},
			}
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(response); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		}))
		DeferCleanup(webhook.Close)
		sideEffects := admissionregistrationv1.SideEffectClassNone
		failurePolicy := admissionregistrationv1.Fail
		webhookConfig := &admissionregistrationv1.MutatingWebhookConfiguration{
			ObjectMeta: metav1.ObjectMeta{Name: "supplemental-injected-images"},
			Webhooks: []admissionregistrationv1.MutatingWebhook{{
				Name:                    "supplemental-injected-images.example.com",
				AdmissionReviewVersions: []string{"v1"},
				SideEffects:             &sideEffects,
				FailurePolicy:           &failurePolicy,
				ClientConfig: admissionregistrationv1.WebhookClientConfig{
					URL:      ptr.To(webhook.URL),
					CABundle: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: webhook.Certificate().Raw}),
				},
				ObjectSelector: &metav1.LabelSelector{MatchLabels: labels},
				Rules: []admissionregistrationv1.RuleWithOperations{{
					Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create},
					Rule:       admissionregistrationv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}},
				}},
			}},
		}
		Expect(k8sClient.Create(ctx, webhookConfig)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, webhookConfig)).To(Succeed()) })
		Eventually(func(g Gomega) {
			probe := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "supplemental-admission-probe", Namespace: namespace, Labels: labels},
				Spec: corev1.PodSpec{Containers: []corev1.Container{
					{Name: "app", Image: "app:v1"}, {Name: "injected-sidecar", Image: "auto"},
				}},
			}
			g.Expect(k8sClient.Create(ctx, probe, client.DryRunAll)).To(Succeed())
			g.Expect(probe.Spec.Containers[1].Image).To(Equal("sidecar:v1"))
			g.Expect(probe.Spec.InitContainers).To(HaveLen(1))
		}, timeout, interval).Should(Succeed())

		var pods []*corev1.Pod
		DeferCleanup(func() {
			for _, pod := range pods {
				Expect(k8sClient.Delete(ctx, pod)).To(Succeed())
			}
			Expect(k8sClient.Delete(ctx, owner)).To(Succeed())
			Eventually(func() bool {
				err := cacheReader.Get(ctx, client.ObjectKeyFromObject(owner), &appsv1.ReplicaSet{})
				return apierrors.IsNotFound(err)
			}, timeout, interval).Should(BeTrue())
			var jobs batchv1.JobList
			Expect(k8sClient.List(ctx, &jobs, client.InNamespace(namespace), client.MatchingLabels{
				trivyoperator.LabelResourceKind:      "ReplicaSet",
				trivyoperator.LabelResourceName:      owner.Name,
				trivyoperator.LabelResourceNamespace: namespace,
			})).To(Succeed())
			for i := range jobs.Items {
				Expect(k8sClient.Delete(ctx, &jobs.Items[i])).To(Succeed())
			}
		})

		ownerReference := metav1.OwnerReference{
			APIVersion: "apps/v1",
			Kind:       "ReplicaSet",
			Name:       owner.Name,
			UID:        owner.UID,
			Controller: ptr.To(true),
		}
		pods = []*corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name: "supplemental-injected-images-a", Namespace: namespace, Labels: labels,
					OwnerReferences: []metav1.OwnerReference{ownerReference},
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "app:v1"}, {Name: "injected-sidecar", Image: "auto"}},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{
					Name: "supplemental-injected-images-b", Namespace: namespace, Labels: labels,
					OwnerReferences: []metav1.OwnerReference{ownerReference},
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "app:v1"}, {Name: "injected-sidecar", Image: "auto"}},
				},
			},
		}
		for _, pod := range pods {
			Expect(k8sClient.Create(ctx, pod)).To(Succeed())
			Expect(pod.Spec.Containers).To(HaveLen(2))
			Expect(pod.Spec.Containers[1].Image).To(Equal("sidecar:v1"))
			Expect(pod.Spec.InitContainers).To(HaveLen(1))
		}

		updatedPod := &corev1.Pod{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pods[0]), updatedPod)).To(Succeed())
		updatedPod.Spec.EphemeralContainers = []corev1.EphemeralContainer{{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{
				Name: "injected-debug", Image: "debug:v1",
			},
			TargetContainerName: "app",
		}}
		Expect(k8sClient.SubResource("ephemeralcontainers").Update(ctx, updatedPod)).To(Succeed())

		Eventually(func(g Gomega) {
			var jobs batchv1.JobList
			g.Expect(k8sClient.List(ctx, &jobs, client.InNamespace(namespace))).To(Succeed())
			foundImages := make(map[string]bool)
			supplementalJobs := 0
			normalJobs := 0
			for i := range jobs.Items {
				job := &jobs.Items[i]
				if job.Labels[trivyoperator.LabelResourceKind] == "ReplicaSet" &&
					job.Labels[trivyoperator.LabelResourceName] == owner.Name &&
					job.Annotations[trivyoperator.AnnotationSupplementalOwnerUID] == "" {
					normalJobs++
					var images map[string]string
					g.Expect(json.Unmarshal([]byte(job.Annotations[trivyoperator.AnnotationContainerImages]), &images)).To(Succeed())
					g.Expect(images).To(Equal(map[string]string{"app": "app:v1"}))
					g.Expect(job.Spec.Template.Spec.Containers).To(HaveLen(1))
					g.Expect(job.Spec.Template.Spec.Containers[0].Name).To(Equal("app"))
				}
				if job.Annotations[trivyoperator.AnnotationSupplementalOwnerUID] != string(owner.UID) {
					continue
				}
				supplementalJobs++
				var images map[string]string
				g.Expect(json.Unmarshal([]byte(job.Annotations[trivyoperator.AnnotationContainerImages]), &images)).To(Succeed())
				g.Expect(images).To(HaveLen(1))
				for _, image := range images {
					foundImages[image] = true
				}
			}
			g.Expect(normalJobs).To(Equal(1))
			g.Expect(supplementalJobs).To(Equal(3))
			g.Expect(foundImages).To(Equal(map[string]bool{
				"sidecar:v1": true,
				"init:v1":    true,
				"debug:v1":   true,
			}))
		}, timeout, interval).Should(Succeed())

		Consistently(func() int {
			var jobs batchv1.JobList
			Expect(k8sClient.List(ctx, &jobs, client.InNamespace(namespace))).To(Succeed())
			count := 0
			for i := range jobs.Items {
				if jobs.Items[i].Annotations[trivyoperator.AnnotationSupplementalOwnerUID] == string(owner.UID) {
					count++
				}
			}
			return count
		}, 2*time.Second, interval).Should(Equal(3))
	})
})
