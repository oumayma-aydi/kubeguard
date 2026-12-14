# KubeGuard

**Kubernetes Workload Security & Compliance Operator**

KubeGuard est un opérateur Kubernetes écrit en Go (Kubebuilder / controller-runtime)
qui audite automatiquement la configuration de sécurité des Pods à partir de
politiques déclaratives (`KubeGuardPolicy`) et expose les résultats sous forme de
métriques Prometheus.

> **Statut : MVP en développement.** Voir [État d'avancement](#état-davancement).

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
Pods ──► Controller ──► Auditor (règles) ──► Store (état) ──► Collector ──► /metrics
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

## Stack technique

Go, Kubebuilder, controller-runtime, Kubernetes (CRD), Prometheus, Grafana, Docker, Minikube.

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

## Installation (développement local)

Prérequis : Go, Docker, kubectl, Minikube, Kubebuilder.

```bash
minikube start --driver=docker
make install                                              # installe la CRD
kubectl create namespace kubeguard-demo
kubectl apply -f config/samples/security_v1alpha1_kubeguardpolicy.yaml
go run ./cmd/main.go --metrics-bind-address=:8080 --metrics-secure=false
```

## Démonstration

```bash
kubectl apply -f examples/insecure-pod.yaml    # 4 findings (KG-001 à KG-004)
kubectl apply -f examples/secure-pod.yaml      # conforme
curl -s localhost:8080/metrics | grep kubeguard_

kubectl delete -f examples/insecure-pod.yaml   # les gauges retombent à 0
```

## Tests

```bash
go test ./internal/auditor/ -v -cover
```

Le moteur d'audit est couvert à environ 98 % (tests table-driven : héritage
Pod/conteneur, parsing d'images avec port de registry, limites partielles, etc.).

## Sécurité de l'opérateur

- RBAC minimal : `get`, `list`, `watch` sur `pods` et `kubeguardpolicies` uniquement.
- Aucun secret codé en dur, aucune écriture sur les workloads audités.

## État d'avancement

- [x] CRD `KubeGuardPolicy` avec validation
- [x] Moteur d'audit : 4 règles + tests unitaires
- [x] Controller : audit sur création, modification et suppression des Pods
- [x] Métriques Prometheus (gauges)
- [ ] Counters (`pods_scanned_total`, `findings_total`)
- [ ] Prometheus + Grafana (dashboard)
- [ ] Déploiement de l'opérateur dans le cluster (image Docker)
- [ ] Tests d'intégration

## Limitations connues

- Si plusieurs `KubeGuardPolicy` existent, la première trouvée est utilisée.
- `namespaceSelector` n'est pas encore implémenté.
- Les namespaces système (`kube-system`, etc.) sont ignorés.
- Le contrôle porte sur la configuration *explicite* : un conteneur avec `runAsUser`
  non nul mais sans `runAsNonRoot` est signalé par KG-002.
- Un même Pod peut être réaudité plusieurs fois (chaque changement de status déclenche
  une réconciliation) ; cela n'affecte pas les gauges.

## Perspectives

Capabilities, seccomp, read-only filesystem, admission webhook (mode warn/enforce),
historique des findings, alerting.

## Licence

Apache 2.0. Voir le fichier `LICENSE`.