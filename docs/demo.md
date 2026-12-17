# Démonstration de bout en bout

Scénario en 8 étapes de la section 17 du cahier des charges. Prérequis : Docker Desktop, Minikube, kubectl, Helm.

## 1. Déploiement
```bash
minikube start
eval $(minikube docker-env)
make docker-build IMG=kubeguard:dev
make install
make deploy IMG=kubeguard:dev
kubectl get pods -n kubeguard-system          # 1/1 Running
```

## 2. Configuration
```bash
kubectl apply -f examples/security-policy.yaml   # les 4 règles activées
kubectl get kubeguardpolicies -A
```

## 3. Insertion d'un workload vulnérable
```bash
kubectl create namespace kubeguard-demo
kubectl apply -f examples/insecure-pod.yaml
```

## 4. Détection
```bash
kubectl logs -n kubeguard-system deployment/kubeguard-controller-manager --tail=10
# pod NON-COMPLIANT ... findings: 4 (KG-001, KG-002, KG-003, KG-004)
```

## 5. Observabilité (Prometheus)
```bash
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm repo add grafana https://grafana.github.io/helm-charts
helm repo update
kubectl create namespace monitoring
helm install prometheus prometheus-community/prometheus -n monitoring -f deploy/monitoring/prometheus-values.yaml
kubectl port-forward -n monitoring svc/prometheus-server 9090:80
# http://localhost:9090/targets : job "kubeguard" UP
```

## 6. Visualisation (Grafana)
```bash
helm install grafana grafana/grafana -n monitoring -f deploy/monitoring/grafana-values.yaml
kubectl create configmap kubeguard-dashboard -n monitoring \
  --from-file=grafana/dashboards/kubeguard-dashboard.json
kubectl label configmap kubeguard-dashboard -n monitoring grafana_dashboard=1
kubectl get secret -n monitoring grafana -o jsonpath="{.data.admin-password}" | base64 --decode ; echo
kubectl port-forward -n monitoring svc/grafana 3000:80
# http://localhost:3000 (admin / mot de passe ci-dessus) > Dashboards > KubeGuard
```

## 7. Correction
```bash
kubectl delete -f examples/insecure-pod.yaml
kubectl apply -f examples/secure-pod.yaml
```

## 8. Vérification
Après environ 1 minute (scrape 30 s + rafraîchissement 30 s) :
- les findings KG-001, KG-002 et KG-003 tombent à 0 ;
- le taux de conformité augmente ;
- la courbe « Findings actifs » du panel 5 descend.

Remarque : les Pods de Prometheus et Grafana (namespace `monitoring`) sont eux aussi audités. Ils violent KG-004, car les charts Helm ne définissent pas de limites par défaut.
