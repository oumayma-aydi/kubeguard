package metrics

import "github.com/prometheus/client_golang/prometheus"

var (
	// PodsScanned compte les audits de Pods, par namespace.
	PodsScanned = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "kubeguard_pods_scanned_total",
		Help: "Total number of pod audits performed.",
	}, []string{"namespace"})

	// FindingsTotal compte les violations détectées, par règle et sévérité.
	FindingsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "kubeguard_findings_total",
		Help: "Total number of findings detected.",
	}, []string{"rule_id", "severity"})
)
