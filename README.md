# KubeGuard

**Kubernetes Workload Security & Compliance Operator**

KubeGuard est un opérateur Kubernetes écrit en Go (Kubebuilder / controller-runtime)
qui audite automatiquement la configuration de sécurité des Pods à partir de
politiques déclaratives (`KubeGuardPolicy`) et expose les résultats sous forme de
métriques Prometheus, visualisées dans un dashboard Grafana.

> **Statut : MVP terminé.** Opérateur déployé dans Minikube, métriques collectées par Prometheus, dashboard Grafana provisionné, tests unitaires et d'intégration (envtest) au vert.

## Problématique

Une mauvaise configuration des workloads (conteneur privilégié, exécution en root,
image non versionnée, absence de limites de ressources) crée des risques de sécurité.
Ces réglages sont dispersés dans de nombreux manifests YAML, ce qui rend leur
vérification manuelle répétitive et peu fiable. KubeGuard automatise cette
vérification selon une approche **Policy-as-Code**.

## Fonctionnalités

- Surveillance des Pods par un controller (création, modification, suppression).
- Règles de sécurité activables par une CRD, sans recompilation.
- Findings structurés (règle, sévérité, namespace, Pod, conteneur, recommandation).
- Métriques Prometheus agrégées par namespace, règle et sévérité.
- Dashboard Grafana en 5 panels, provisionné automatiquement (Dashboard-as-Code).
- Fonctionnement **read-only** : KubeGuard observe et rapporte, il ne modifie aucun workload.

## Règles de sécurité

| ID | Règle | Sévérité | Détection |
|----|-------|----------|-----------|
| KG-001 | Privileged Container | CRITICAL | `securityContext.privileged: true` |
| KG-002 | Root Execution | HIGH | `runAsNonRoot` non imposé (valeur du conteneur, sinon héritée du Pod) |
| KG-003 | Unpinned Image | MEDIUM | tag `latest` ou absence de tag (un digest est accepté) |
| KG-004 | Missing Resource Limits | MEDIUM | `limits.cpu` et/ou `limits.memory` absents |

Les conteneurs d'init et éphémères sont audités comme les conteneurs principaux.

## Architecture

```
Pods ──► Controller ──► Auditor (règles) ──► Store (état) ──► Collector ──► /metrics :8080
              ▲                                                               │
      KubeGuardPolicy (CRD)                                      Prometheus ──► Grafana
```

| Composant | Rôle | Emplacement |
|-----------|------|-------------|
| CRD `KubeGuardPolicy` | Déclare les règles activées | `api/v1alpha1/` |
| Controller | Réconcilie chaque Pod et déclenche l'audit | `internal/controller/` |
| Auditor | Moteur d'audit pur (sans accès cluster), testable | `internal/auditor/` |
| Store | État mémoire Pod → findings (protégé par mutex) | `internal/state/` |
| Collector | Calcule les métriques Prometheus depuis le Store | `internal/metrics/` |
| Monitoring | Valeurs Helm Prometheus et Grafana | `deploy/monitoring/` |
| Dashboard | JSON du dashboard Grafana | `grafana/dashboards/` |

Détails : [docs/architecture.md](docs/architecture.md).

## Métriques exposées

| Métrique | Type | Labels |
|---|---|---|
| `kubeguard_pods_compliant` | gauge | `namespace` |
| `kubeguard_pods_noncompliant` | gauge | `namespace` |
| `kubeguard_findings_active` | gauge | `namespace` |
| `kubeguard_findings_by_severity` | gauge | `severity` |
| `kubeguard_rule_violations` | gauge | `rule_id`, `rule_name` |
| `kubeguard_pods_scanned_total` | counter | `namespace` |
| `kubeguard_findings_total` | counter | `rule_id`, `severity` |

## Stack technique

Go, Kubebuilder, controller-runtime, Kubernetes (CRD), Prometheus, Grafana, Helm, Docker, Minikube.

## Configuration d'une policy

```yaml
apiVersion: security.kubeguard.io/v1alpha1
kind: KubeGuardPolicy
metadata:
  name: baseline-security
spec:
  enabledRules:
    - privileged
    - runAsNonRoot
    - latestImage
    - resourceLimits
```

Une règle absente de `enabledRules` n'est pas exécutée. Une valeur inconnue est
refusée par l'API Kubernetes grâce à la validation OpenAPI de la CRD.
Exemple complet : [examples/security-policy.yaml](examples/security-policy.yaml).

## Installation (Minikube)

Prérequis : Go, Docker, kubectl, Minikube, Helm.

```bash
minikube start --driver=docker
eval $(minikube docker-env)
make docker-build IMG=kubeguard:dev
make install                          # installe la CRD
make deploy IMG=kubeguard:dev         # déploie l'opérateur dans kubeguard-system
kubectl apply -f examples/security-policy.yaml
```

Installation de Prometheus et Grafana, et démonstration complète en 8 étapes :
[docs/demo.md](docs/demo.md).

## Démonstration rapide

```bash
kubectl create namespace kubeguard-demo
kubectl apply -f examples/insecure-pod.yaml    # 4 findings (KG-001 à KG-004)
kubectl apply -f examples/secure-pod.yaml      # conforme
kubectl logs -n kubeguard-system deployment/kubeguard-controller-manager --tail=10

kubectl delete -f examples/insecure-pod.yaml   # les findings disparaissent du dashboard
```

## Dashboard Grafana

![Dashboard KubeGuard](docs/screenshots/dashboard.png)

![Après correction](docs/screenshots/dashboard-after-fix.png)

![Activité d'audit](docs/screenshots/audit-activity.png)

Les 5 panels du cahier des charges : vue d'ensemble (Pods audités, conformes, non conformes, findings actifs, taux de conformité), findings par sévérité, violations par règle, sécurité par namespace, activité d'audit dans le temps.

Le dashboard est provisionné automatiquement : un ConfigMap labellisé `grafana_dashboard=1` est chargé par le sidecar Grafana.

## Tests

```bash
make test   # auditor : 98,4 % de couverture, controller (envtest) : 64,3 %
```

- **Tests unitaires** (`internal/auditor/`) : tests table-driven des 4 règles (héritage Pod/conteneur, parsing d'images avec port de registry, limites partielles, etc.).
- **Tests d'intégration** (`internal/controller/`) : envtest démarre un vrai kube-apiserver et vérifie la réaction du controller aux changements de Pods et de policy.

### Matrice T01 à T13

| ID | Scénario | Résultat | Preuve |
|---|---|---|---|
| T01 | Pod privileged | KG-001 détectée | `internal/auditor/rules_test.go` |
| T02 | Pod root autorisé | KG-002 détectée | `rules_test.go` |
| T03 | Image `nginx:latest` | KG-003 détectée | `rules_test.go` |
| T04 | Image sans tag | KG-003 détectée | `rules_test.go` |
| T05 | CPU limits absents | KG-004 détectée | `rules_test.go` |
| T06 | Memory limits absents | KG-004 détectée | `rules_test.go` |
| T07 | Pod correctement configuré | Aucun finding | `auditor_test.go` |
| T08 | Règle désactivée dans la policy | Règle non exécutée | `auditor_test.go` + envtest |
| T09 | Modification d'un Pod | Nouvel audit | envtest (`kubeguardpolicy_controller_test.go`) |
| T10 | Suppression d'un Pod | Pod retiré de l'état actif | envtest + dashboard |
| T11 | Violations multiples | 4 findings | `auditor_test.go` + envtest |
| T12 | Scraping Prometheus | Target `kubeguard` UP | manuel |
| T13 | Grafana | Dashboard alimenté et réactif | manuel (`docs/screenshots/`) |

## Sécurité de l'opérateur

KubeGuard étant un outil de sécurité, il applique à lui-même les règles qu'il audite (section 11 du cahier des charges). Vérifié sur le déploiement réel dans Minikube :

| Exigence | Valeur déployée | Statut |
|---|---|---|
| Exécution non-root | `runAsNonRoot: true` (Pod) | ✅ |
| Pas de mode privileged | `privileged` non défini (false) | ✅ |
| Pas d'escalade de privilèges | `allowPrivilegeEscalation: false` | ✅ |
| Capabilities Linux | `drop: [ALL]` | ✅ |
| Système de fichiers | `readOnlyRootFilesystem: true` | ✅ |
| Profil seccomp | `RuntimeDefault` | ✅ |
| Limites de ressources | CPU 500m / mémoire 128Mi (requests 10m / 64Mi) | ✅ |
| Image versionnée | `kubeguard:dev` (tag fixe, pas `latest`) | ⚠️ tag de développement |
| ServiceAccount dédié | `kubeguard-controller-manager` | ✅ |

### RBAC minimal (read-only)

L'opérateur n'a que les verbes `get`, `list` et `watch` sur `pods` et `kubeguardpolicies`. Il ne modifie ni ne supprime aucun workload :

```bash
SA=system:serviceaccount:kubeguard-system:kubeguard-controller-manager
kubectl auth can-i list pods          --as=$SA -A   # yes
kubectl auth can-i delete pods        --as=$SA -A   # no
kubectl auth can-i update pods        --as=$SA -A   # no
kubectl auth can-i create deployments --as=$SA -A   # no
kubectl auth can-i get secrets        --as=$SA -A   # no
```

Le scaffold Kubebuilder ajoute aussi des droits limités au namespace `kubeguard-system`, comme les `leases` pour l'élection de leader.

## Limitations et écarts avec le cahier des charges

**Fonctionnelles**
- Si plusieurs `KubeGuardPolicy` existent, la première trouvée est utilisée.
- `severityOverrides` est présent dans la CRD mais pas encore appliqué. `namespaceSelector` est reporté.
- Les namespaces système (`kube-system`, `kubeguard-system`, etc.) sont ignorés. La conformité de l'opérateur est vérifiée manuellement (voir ci-dessus).
- Le contrôle porte sur la configuration *explicite* : un conteneur avec `runAsUser` non nul mais sans `runAsNonRoot` est signalé par KG-002.
- Un digest `@sha256:` est considéré comme conforme pour KG-003.
- Un même Pod est réaudité à chaque changement de status. Cela n'affecte pas les gauges, mais `kubeguard_pods_scanned_total` compte des audits et non des Pods distincts.
- Le Store est en mémoire. Il est reconstruit au redémarrage grâce au re-list des Pods.
- Les Pods de Prometheus et Grafana sont audités et violent KG-004 (les charts Helm ne définissent pas de limites par défaut).

**Sécurité**
- Les métriques sont servies en **HTTP sans authentification** sur `:8080` (`--metrics-secure=false`) pour simplifier le MVP local. En production, il faudrait revenir au défaut Kubebuilder : HTTPS `:8443` avec authentification et autorisation.
- L'image utilise un tag de développement (`kubeguard:dev`). En production, il faudrait une version sémantique (`v0.1.0`) ou un digest `@sha256`.

**Structure du repository**
- Le controller est dans `internal/controller/` (convention Kubebuilder 4) et non dans `controllers/`. Le reconciler s'appelle `KubeGuardPolicyReconciler` bien qu'il réconcilie des Pods.
- Les manifests de l'opérateur restent dans `config/` (Kustomize) au lieu de `deploy/operator/`.
- Le Service de métriques s'appelle `kubeguard-controller-manager-metrics-service` (préfixe Kustomize).

## Perspectives

Capabilities, seccomp et read-only filesystem audités, admission webhook (mode warn/enforce),
historique des findings, alerting Prometheus, métriques en HTTPS.

## Licence

Apache 2.0, voir [LICENSE](LICENSE).
