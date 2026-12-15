package controller

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	securityv1alpha1 "github.com/oumayma-aydi/kubeguard/api/v1alpha1"
	"github.com/oumayma-aydi/kubeguard/internal/auditor"
	"github.com/oumayma-aydi/kubeguard/internal/state"
)

func boolPtr(b bool) *bool { return &b }

// ruleIDs extrait les identifiants de règle (KG-00x) d'une liste de findings.
func ruleIDs(findings []auditor.Finding) []string {
	ids := []string{}
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	return ids
}

// Tests d'intégration du controller avec envtest (vrai kube-apiserver + etcd).
// Ordered : les It s'exécutent dans l'ordre et partagent le même Pod et la même policy.
var _ = Describe("KubeGuard Pod reconciler", Ordered, func() {
	const (
		ns      = "default"
		podName = "insecure-test"
	)
	ctx := context.Background()
	podKey := types.NamespacedName{Namespace: ns, Name: podName}

	var (
		store  *state.Store
		r      *KubeGuardPolicyReconciler
		policy *securityv1alpha1.KubeGuardPolicy
	)

	reconcilePod := func(key types.NamespacedName) {
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
	}

	findingsOf := func(key types.NamespacedName) ([]auditor.Finding, bool) {
		f, ok := store.Snapshot()[key.Namespace+"/"+key.Name]
		return f, ok
	}

	BeforeAll(func() {
		store = state.NewStore()
		r = &KubeGuardPolicyReconciler{
			Client: k8sClient,
			Scheme: k8sClient.Scheme(),
			Store:  store,
		}

		By("création d'une policy avec les 4 règles")
		policy = &securityv1alpha1.KubeGuardPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: ns},
			Spec: securityv1alpha1.KubeGuardPolicySpec{
				EnabledRules: []securityv1alpha1.RuleName{
					"privileged", "runAsNonRoot", "latestImage", "resourceLimits",
				},
			},
		}
		Expect(k8sClient.Create(ctx, policy)).To(Succeed())

		By("création d'un Pod non sécurisé (privileged, root, tag latest, sans limites)")
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: podName, Namespace: ns},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{
					Name:            "app",
					Image:           "nginx:latest",
					SecurityContext: &corev1.SecurityContext{Privileged: boolPtr(true)},
				}},
			},
		}
		Expect(k8sClient.Create(ctx, pod)).To(Succeed())
	})

	AfterAll(func() {
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, policy))).To(Succeed())
	})

	It("T11 : détecte les 4 violations d'un Pod non sécurisé", func() {
		reconcilePod(podKey)
		f, ok := findingsOf(podKey)
		Expect(ok).To(BeTrue())
		Expect(ruleIDs(f)).To(ConsistOf("KG-001", "KG-002", "KG-003", "KG-004"))
	})

	It("T09 : réaudite le Pod après modification de son image", func() {
		pod := &corev1.Pod{}
		Expect(k8sClient.Get(ctx, podKey, pod)).To(Succeed())
		pod.Spec.Containers[0].Image = "nginx:1.27" // l'image d'un Pod est modifiable
		Expect(k8sClient.Update(ctx, pod)).To(Succeed())

		reconcilePod(podKey)
		f, _ := findingsOf(podKey)
		Expect(ruleIDs(f)).To(ConsistOf("KG-001", "KG-002", "KG-004"))
	})

	It("T08 : n'exécute plus une règle désactivée dans la policy", func() {
		current := &securityv1alpha1.KubeGuardPolicy{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), current)).To(Succeed())
		current.Spec.EnabledRules = []securityv1alpha1.RuleName{"privileged"}
		Expect(k8sClient.Update(ctx, current)).To(Succeed())

		reconcilePod(podKey)
		f, _ := findingsOf(podKey)
		Expect(ruleIDs(f)).To(ConsistOf("KG-001"))
	})

	It("T10 : retire le Pod de l'état actif après sa suppression", func() {
		pod := &corev1.Pod{}
		Expect(k8sClient.Get(ctx, podKey, pod)).To(Succeed())
		Expect(k8sClient.Delete(ctx, pod, client.GracePeriodSeconds(0))).To(Succeed())
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, podKey, &corev1.Pod{}))
		}).Should(BeTrue())

		reconcilePod(podKey)
		_, ok := findingsOf(podKey)
		Expect(ok).To(BeFalse())
	})

	It("ignore les Pods des namespaces système", func() {
		sysKey := types.NamespacedName{Namespace: "kube-system", Name: "system-test"}
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: sysKey.Name, Namespace: sysKey.Namespace},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app", Image: "nginx:latest"}},
			},
		}
		Expect(k8sClient.Create(ctx, pod)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, pod))).To(Succeed())
		})

		reconcilePod(sysKey)
		_, ok := findingsOf(sysKey)
		Expect(ok).To(BeFalse())
	})
})
