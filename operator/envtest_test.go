package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"signari.dev/operator/internal/admin"
)

// The control plane is always local. Never load the developer's kubeconfig.
// envtest runs admission, RBAC, watches and storage, without a scheduler or
// garbage collector. The manager runs here using the manifest's service account.
func TestE2EOperatorGuide(t *testing.T) {
	if os.Getenv("SIGNARI_OPERATOR_E2E") != "1" {
		t.Skip("requires the disposable configuration service and envtest assets")
	}
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Logs can contain operational detail. Keep them in a private file
	// and check for credentials and runtime failures without printing them.
	logFile, err := os.CreateTemp(t.TempDir(), "manager")
	must(err)
	t.Cleanup(func() { _ = logFile.Close() })
	ctrl.SetLogger(zap.New(zap.WriteTo(logFile)))
	endpoint := os.Getenv("SIGNARI_E2E_ENDPOINT")
	org, token := os.Getenv("SIGNARI_E2E_ORG_ID"), os.Getenv("SIGNARI_E2E_TOKEN")
	assets := os.Getenv("KUBEBUILDER_ASSETS")
	if endpoint != "https://127.0.0.1:18548" || org == "" || token == "" || !filepath.IsAbs(assets) {
		t.Fatal("expected the loopback fixture and an absolute envtest directory")
	}
	ca, err := os.ReadFile(os.Getenv("SIGNARI_ADMIN_CA_FILE"))
	must(err)
	api, err := admin.New(endpoint, token, ca)
	must(err)

	local := &envtest.Environment{
		UseExistingCluster: new(false), BinaryAssetsDirectory: assets,
		CRDDirectoryPaths: []string{"config/crd.yaml"}, ErrorIfCRDPathMissing: true,
	}
	local.ControlPlane.GetAPIServer().Configure().Set("enable-admission-plugins", "OwnerReferencesPermissionEnforcement")
	cfg, err := local.Start()
	t.Cleanup(func() {
		if stop := local.Stop(); stop != nil {
			t.Errorf("stopping test control plane: %v", stop)
		}
	})
	must(err)
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	must(os.WriteFile(kubeconfig, local.KubeConfig, 0600))
	cmd := exec.CommandContext(ctx, filepath.Join(assets, "kubectl"), "--kubeconfig", kubeconfig, "create", "-f", "config/operator.yaml")
	cmd.Env = []string{"HOME=" + t.TempDir(), "NO_PROXY=127.0.0.1,localhost"}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("installing the operator manifest: %v, %s", err, output)
	}
	kube, err := kubernetes.NewForConfig(cfg)
	must(err)
	const ns = "signari-operator"
	sa, err := kube.CoreV1().ServiceAccounts(ns).CreateToken(ctx, ns, &authv1.TokenRequest{}, metav1.CreateOptions{})
	must(err)
	// Only the test driver uses the administrator's config.
	limited := &rest.Config{Host: cfg.Host, BearerToken: sa.Status.Token,
		TLSClientConfig: rest.TLSClientConfig{CAData: cfg.CAData}}
	service, err := kubernetes.NewForConfig(limited)
	must(err)
	if _, err := service.CoreV1().Secrets("idp").List(ctx, metav1.ListOptions{}); !apierrors.IsForbidden(err) {
		t.Fatal("the operator should not be able to list Secrets")
	}
	mgr, err := newManager(limited, ctrl.Options{
		Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
		LeaderElection: true, LeaderElectionNamespace: ns,
	})
	must(err)
	objects, err := client.New(cfg, client.Options{Scheme: mgr.GetScheme()})
	must(err)
	managerCtx, cancel := context.WithCancel(ctx)
	stopped := make(chan struct{})
	var managerErr error
	go func() {
		defer close(stopped)
		managerErr = mgr.Start(managerCtx)
	}()
	var issued [][]byte
	t.Cleanup(func() {
		cancel()
		select {
		case <-stopped:
			if managerErr != nil {
				t.Errorf("manager stopped: %v", managerErr)
			}
			logs, err := os.ReadFile(logFile.Name())
			if err != nil {
				t.Error(err)
				return
			}
			for _, value := range append(issued, []byte(token), []byte(sa.Status.Token)) {
				if len(value) > 0 && bytes.Contains(logs, value) {
					t.Error("manager logged a credential")
				}
			}
			// OnStoppedLeading also fires when Start's context is
			// cancelled normally. Any earlier leadership loss fails.
			for _, line := range bytes.Split(logs, []byte("\n")) {
				if !bytes.Contains(line, []byte(`"level":"error"`)) {
					continue
				}
				if !bytes.Contains(line, []byte(`"msg":"error received after stop sequence was engaged"`)) ||
					!bytes.Contains(line, []byte(`"error":"leader election lost"`)) {
					t.Error("unexpected controller error in the private log")
				}
			}
		case <-time.After(15 * time.Second):
			t.Error("manager did not stop")
		}
	})
	sc := operatorGuide(t)
	sc.Spec.Endpoint, sc.Spec.Organization = endpoint, org
	key := client.ObjectKeyFromObject(&sc)
	must(objects.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sc.Namespace}}))
	// Validate the original YAML, including any fields a typed decoder
	// would discard. Only the loopback resource is ever persisted.
	validate := func(name string, input []byte) {
		t.Helper()
		dry := exec.CommandContext(ctx, filepath.Join(assets, "kubectl"), "--kubeconfig", kubeconfig,
			"create", "-n", sc.Namespace, "--dry-run=server", "--validate=strict", "-f", "-")
		dry.Env = []string{"HOME=" + t.TempDir(), "NO_PROXY=127.0.0.1,localhost"}
		dry.Stdin = bytes.NewReader(input)
		if err := dry.Run(); err != nil {
			t.Fatalf("server-side validation of %s failed: %v", name, err)
		}
		t.Logf("%s passed server-side validation", name)
	}
	original, err := os.ReadFile("config/example.yaml")
	must(err)
	validate("unmodified operator example", original)
	validate("rendered Helm guide", renderGuide(t, false))
	must(objects.Create(ctx, &sc))
	waitReady := func(status metav1.ConditionStatus, reason string) {
		t.Helper()
		deadline := time.Now().Add(25 * time.Second)
		var last string
		for time.Now().Before(deadline) {
			select {
			case <-stopped:
				t.Fatalf("manager stopped before %s: %v", reason, managerErr)
			case <-time.After(150 * time.Millisecond):
			}
			must(objects.Get(ctx, key, &sc))
			ready := meta.FindStatusCondition(sc.Status.Conditions, "Ready")
			if ready == nil || ready.ObservedGeneration != sc.Generation {
				continue
			}
			last = ready.Reason
			if ready.Status == status && ready.Reason == reason {
				t.Logf("generation %d, Ready %s, %s", sc.Generation, status, reason)
				return
			}
			if last == "MintedNotKept" {
				t.Fatal("could not store the one-time value")
			}
		}
		t.Fatalf("expected %s, last reason %s", reason, last)
	}
	waitReady(metav1.ConditionFalse, "TokenUnavailable")
	secret := func(name, key string, value []byte) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: sc.Namespace}, Data: map[string][]byte{key: value}}
	}
	auth := secret(sc.Spec.TokenSecretRef.Name, "token", []byte(token+"\n"))
	must(objects.Create(ctx, auth))
	sc.Spec.ResyncSeconds = 31
	must(objects.Update(ctx, &sc))
	waitReady(metav1.ConditionFalse, "CAUnavailable")
	must(objects.Create(ctx, secret(sc.Spec.CASecretRef.Name, "ca.crt", ca)))
	sc.Spec.ResyncSeconds = 30
	must(objects.Update(ctx, &sc))
	waitReady(metav1.ConditionTrue, "Applied")
	if sc.Status.Created != 1 || sc.Status.ConfigVersion <= 0 {
		t.Fatal("the guide must create one group")
	}
	plan, err := api.Plan(ctx, org, sc.Spec.Document, false)
	must(err)
	if len(plan.Changes) != 0 || plan.ConfigVersion != sc.Status.ConfigVersion {
		t.Fatal("the Admin API disagrees with the status")
	}

	foreign := secret(sc.Name+"-minted", "existing", []byte("preserve"))
	must(objects.Create(ctx, foreign))
	sc.Spec.Document += "scim_sources:\n  - slug: guide-hr\n    name: Guide HR\n"
	must(objects.Update(ctx, &sc))
	waitReady(metav1.ConditionFalse, "OutputUnavailable")
	plan, err = api.Plan(ctx, org, sc.Spec.Document, false)
	must(err)
	if plan.Create != 1 || plan.ConfigVersion != sc.Status.ConfigVersion {
		t.Fatal("issued a credential before the output Secret could be used")
	}
	must(objects.Get(ctx, client.ObjectKeyFromObject(foreign), foreign))
	if len(foreign.OwnerReferences) > 0 || len(foreign.Data) != 1 || string(foreign.Data["existing"]) != "preserve" {
		t.Fatal("changed an unrelated Secret")
	}
	must(objects.Delete(ctx, foreign))
	sc.Spec.ResyncSeconds = 31
	must(objects.Update(ctx, &sc))
	waitReady(metav1.ConditionTrue, "Applied")
	outputKey := types.NamespacedName{Namespace: sc.Namespace, Name: sc.Name + "-minted"}
	var output corev1.Secret
	must(objects.Get(ctx, outputKey, &output))
	value := output.Data["scim_source.guide-hr"]
	issued = append(issued, value)
	if len(value) == 0 || sc.Status.MintedSecret != output.Name || !metav1.IsControlledBy(&output, &sc) {
		t.Fatal("the issued token must be in an owned Secret")
	}
	owner := metav1.GetControllerOf(&output)
	if owner.BlockOwnerDeletion != nil && *owner.BlockOwnerDeletion {
		t.Fatal("a generated Secret must not require finalizer privileges")
	}
	// Check the Auth header with Signari itself. Never log token data.
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid test CA")
	}
	scim := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer scim.CloseIdleConnections()
	checkToken := func(bearer []byte, status int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://127.0.0.1:18547/scim/v2/Users", nil)
		must(err)
		req.Header.Set("Authorization", "Bearer "+string(bearer))
		res, err := scim.Do(req)
		must(err)
		_ = res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("SCIM returned %d, expected %d", res.StatusCode, status)
		}
	}
	checkToken([]byte("unissued"), http.StatusUnauthorized)
	checkToken(value, http.StatusOK)
	t.Log("stored SCIM token accepted, unissued token refused")
	sc.Spec.Document += "  - slug: guide-it\n    name: Guide IT\n"
	must(objects.Update(ctx, &sc))
	waitReady(metav1.ConditionTrue, "Applied")
	must(objects.Get(ctx, outputKey, &output))
	second := output.Data["scim_source.guide-it"]
	issued = append(issued, second)
	if len(second) == 0 || bytes.Equal(value, second) || !bytes.Equal(value, output.Data["scim_source.guide-hr"]) {
		t.Fatal("second apply did not retain both distinct credentials")
	}
	checkToken(second, http.StatusOK)
	raw, err := json.Marshal(sc.Status)
	must(err)
	if bytes.Contains(raw, value) || bytes.Contains(raw, second) || bytes.Contains(raw, []byte(token)) {
		t.Fatal("status contained credentials")
	}
	auth.Data["token"] = []byte("unissued")
	must(objects.Update(ctx, auth))
	sc.Spec.ResyncSeconds = 32
	must(objects.Update(ctx, &sc))
	waitReady(metav1.ConditionFalse, "PlanFailed")
	auth.Data["token"] = []byte(token)
	must(objects.Update(ctx, auth))
	sc.Spec.ResyncSeconds = 30
	must(objects.Update(ctx, &sc))
	waitReady(metav1.ConditionTrue, "InSync")

	// Make an independent edit and wait for the periodic resync alone.
	outside := strings.Replace(sc.Spec.Document, "display_name: Engineering", "display_name: Other", 1)
	edited, err := api.Apply(ctx, org, outside, false, sc.Status.ConfigVersion)
	must(err)
	if edited.Update != 1 {
		t.Fatal("expected one outside change")
	}
	deadline := time.Now().Add(58 * time.Second)
	for {
		must(objects.Get(ctx, key, &sc))
		if sc.Status.ConfigVersion > edited.ConfigVersion && sc.Status.Updated == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the controller did not restore the edited group at resync")
		}
		time.Sleep(500 * time.Millisecond)
	}
	plan, err = api.Plan(ctx, org, sc.Spec.Document, false)
	must(err)
	if len(plan.Changes) != 0 || plan.ConfigVersion != sc.Status.ConfigVersion {
		t.Fatal("resync did not restore the declared configuration")
	}
	t.Log("resync repaired the outside edit without a resource update")
	must(objects.Delete(ctx, &sc))
	plan, err = api.Plan(ctx, org, sc.Spec.Document, false)
	must(err)
	if len(plan.Changes) != 0 {
		t.Fatal("deleting the resource removed configuration")
	}
}
