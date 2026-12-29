// Command signari-operator keeps SignariConfig resources applied to a Signari
// engine through its Admin API (6.23, operator/README.md).
package main

import (
	"flag"
	"os"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"signari.dev/operator/api/v1alpha1"
	"signari.dev/operator/internal/admin"
	"signari.dev/operator/internal/controller"
)

func main() {
	metricsAddr := flag.String("metrics-addr", "0", "where to serve metrics; 0 for nowhere")
	probeAddr := flag.String("probe-addr", ":8081", "where to serve /healthz and /readyz")
	leaderElect := flag.Bool("leader-elect", false, "run one active replica of several, chosen by a Lease")
	opts := zap.Options{}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))
	log := ctrl.Log.WithName("signari-operator")

	mgr, err := newManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Metrics:                metricsserver.Options{BindAddress: *metricsAddr},
		HealthProbeBindAddress: *probeAddr,
		LeaderElection:         *leaderElect,
	})
	if err != nil {
		log.Error(err, "starting the manager")
		os.Exit(1)
	}
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		log.Error(err, "running")
		os.Exit(1)
	}
}

// The local integration test uses the same controller, cache and watches as
// the deployment, with credentials from its disposable Kubernetes API.
func newManager(config *rest.Config, options ctrl.Options) (ctrl.Manager, error) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return nil, err
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return nil, err
	}
	options.Scheme = scheme
	// Read Secrets directly. Caching would need a cluster-wide list and watch.
	options.Client.Cache = &client.CacheOptions{DisableFor: []client.Object{&corev1.Secret{}}}
	options.LeaderElectionID = "signari-operator.signari.dev"
	mgr, err := ctrl.NewManager(config, options)
	if err != nil {
		return nil, err
	}
	if err := (&controller.Reconciler{Client: mgr.GetClient(), NewAdmin: admin.New}).SetupWithManager(mgr); err != nil {
		return nil, err
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return nil, err
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return nil, err
	}
	return mgr, nil
}
