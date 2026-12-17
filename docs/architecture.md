# Architecture de KubeGuard

KubeGuard est un opérateur Kubernetes **read-only** écrit en Go avec Kubebuilder. Il audite la configuration de sécurité des Pods selon une politique déclarative (`KubeGuardPolicy`) et expose le résultat sous forme de métriques Prometheus, visualisées dans Grafana.

```
Pod ──► Controller (Reconcile) ──► Auditor (règles) ──► Store (état mémoire) ──► Collector ──► /metrics :8080 ──► Prometheus ──► Grafana
                ▲
        KubeGuardPolicy (CRD, enabledRules)
```

## Composants

| Composant | Fichier | Rôle |
|---|---|---|
| CRD `KubeGuardPolicy` | `api/v1alpha1/kubeguardpolicy_types.go` | Liste des règles activées (`enabledRules`), validée par enum et `MinItems=1` |
| Controller | `internal/controller/kubeguardpolicy_controller.go` | Surveille les Pods (et les policies), déclenche un audit à chaque changement |
| Auditor | `internal/auditor/` | Fonctions pures : un Pod en entrée, une liste de findings en sortie |
| Store | `internal/state/state.go` | État courant en mémoire (`ns/nom` → findings), protégé par un `RWMutex` |
| Metrics | `internal/metrics/` | Collector Prometheus qui recalcule les gauges depuis le Store à chaque scrape, plus 2 counters |
| Monitoring | `deploy/monitoring/` | Valeurs Helm de Prometheus (job `kubeguard`) et Grafana (datasource + sidecar) |
| Dashboard | `grafana/dashboards/kubeguard-dashboard.json` | 5 panels, provisionné automatiquement via un ConfigMap |

## Flux d'un audit
1. Un Pod est créé, modifié ou supprimé. Le controller reçoit l'événement.
2. Les namespaces système sont ignorés. Un Pod supprimé ou terminé est retiré du Store.
3. Le controller lit la policy, puis l'Auditor exécute uniquement les règles activées.
4. Le résultat remplace l'entrée du Pod dans le Store, et les counters sont incrémentés.
5. À chaque scrape (30 s), le Collector transforme le Store en gauges. Prometheus les stocke et Grafana les affiche.

## Choix de conception
- **Read-only** : RBAC limité à `get/list/watch` sur `pods` et `kubeguardpolicies`.
- **Gauges recalculées au scrape** : les métriques reflètent toujours l'état réel, sans risque de dérive.
- **Store en mémoire** : reconstruit au démarrage grâce au re-list initial des Pods.
- **Dashboard-as-Code** : le JSON versionné dans Git est la source de vérité de Grafana.
