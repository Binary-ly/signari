package docsync

import (
	"io"
	"maps"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// helmTemplate renders the chart with these --set values, or skips the test
// when helm is not installed.
func helmTemplate(t *testing.T, sets ...string) (string, error) {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	args := []string{"template", "t", filepath.Join(repoRoot(t), "deploy", "helm", "signari"),
		"--set", "issuer=https://id.example.test", "--set", "secret.dsn=postgres://x",
		"--set", "secret.rootKey=eQ=="}
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	out, err := exec.Command(helm, args...).CombinedOutput()
	return string(out), err
}

// The chart installs: the migration Job runs the engine's own
// entrypoint, its Secret exists before it does, readiness asks /readyz, and
// the image is a pinned tag. It could not install at all: `command:` replaced
// the entrypoint, and the Secret was created after every pre-install hook.
func TestTheHelmChartCanInstall(t *testing.T) {
	out, err := helmTemplate(t)
	if err != nil {
		t.Fatalf("the default chart does not render: %v\n%s", err, out)
	}
	if strings.Contains(out, "command:") {
		t.Error("a container sets command:, which replaces the image's /signari entrypoint")
	}
	for _, want := range []string{`args: ["migrate", "all"]`, `args: ["serve"]`, `path: /readyz`, `args: ["verify"]`} {
		if !strings.Contains(out, want) {
			t.Errorf("the chart lacks %s", want)
		}
	}
	if strings.Contains(out, ":latest\"") {
		t.Error("the image is :latest; a moving tag runs different engines in one release")
	}
	weight := func(kind, name string) int {
		t.Helper()
		m := regexp.MustCompile(`(?s)kind: ` + kind + `\nmetadata:\n  name: t-signari` + name +
			`\n.*?"helm.sh/hook-weight": "(-?\d+)"`).FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("the %s t-signari%s is not a hook with a weight", kind, name)
		}
		n, _ := strconv.Atoi(m[1])
		return n
	}
	secret, migrate := weight("Secret", "-secrets"), weight("Job", "-migrate")
	if secret >= migrate {
		t.Errorf("the Secret's hook weight %d is not below the migration Job's %d, so the Job may start first",
			secret, migrate)
	}
	// `serve` refuses to start with no instance for its issuer, and an install made
	// none, so a fresh one migrated and never became ready (found on kind).
	if instance := weight("Job", "-instance"); instance <= migrate || instance >= 0 {
		t.Errorf("the instance Job's hook weight %d is not after the migration's %d and before the engine",
			instance, migrate)
	}
	if !strings.Contains(out, `args: ["instance", "create", "-issuer", "https://id.example.test"]`) {
		t.Error("no hook makes the instance the engine serves")
	}
}

// The pod outlives its own shutdown: the kubelet waits longer than the
// engine drains plus lets requests finish, whatever the operator sets. The
// chart set no grace period, so the engine's two settings and the kubelet's
// SIGKILL agreed only while both kept their defaults.
func TestTheHelmChartOutlivesItsShutdown(t *testing.T) {
	seconds := func(out, pattern string) int {
		t.Helper()
		m := regexp.MustCompile(pattern).FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("the chart does not render %s", pattern)
		}
		n, _ := strconv.Atoi(m[1])
		return n
	}
	for _, sets := range [][]string{nil, {"shutdown.timeoutSeconds=60", "shutdown.drainSeconds=15"}} {
		out, err := helmTemplate(t, sets...)
		if err != nil {
			t.Fatalf("%v does not render: %v\n%s", sets, err, out)
		}
		grace := seconds(out, `terminationGracePeriodSeconds: (\d+)`)
		drain := seconds(out, `name: SIGNARI_SHUTDOWN_DRAIN\n\s+value: "(\d+)s"`)
		timeout := seconds(out, `name: SIGNARI_SHUTDOWN_TIMEOUT\n\s+value: "(\d+)s"`)
		if grace <= drain+timeout {
			t.Errorf("%v: the grace period %ds does not outlast a %ds drain and %ds of requests, so the kubelet kills requests mid-flight",
				sets, grace, drain, timeout)
		}
	}
	if out, err := helmTemplate(t, "extraEnv.SIGNARI_SHUTDOWN_TIMEOUT=90s"); err == nil || !strings.Contains(out, "not extraEnv") {
		t.Errorf("a shutdown timeout set past the grace period through extraEnv rendered (%v)", err)
	}
}

// Metrics, the ServiceMonitor, the NetworkPolicy and scheduled commands
// render when asked for, and the two configurations the engine or
// Prometheus would refuse are refused at render time.
func TestTheHelmChartRendersItsOptions(t *testing.T) {
	out, err := helmTemplate(t, "metrics.enabled=true", "metrics.serviceMonitor.enabled=true",
		"networkPolicy.enabled=true", "networkPolicy.metricsFrom[0].namespaceSelector.matchLabels.name=monitoring",
		"cronJobs[0].name=audit-verify", "cronJobs[0].schedule=0 3 * * *", "cronJobs[0].args={audit,verify}",
		"adminApi.enabled=true", "adminApi.insecure=true")
	if err != nil {
		t.Fatalf("the chart with every option does not render: %v\n%s", err, out)
	}
	for _, want := range []string{"kind: ServiceMonitor", "kind: NetworkPolicy", "kind: CronJob",
		"name: SIGNARI_METRICS_ADDR", "name: SIGNARI_ADMIN_INSECURE", "port: metrics", `args: ["audit","verify"]`} {
		if !strings.Contains(out, want) {
			t.Errorf("with every option the chart lacks %s", want)
		}
	}
	for _, c := range []struct {
		sets []string
		want string
	}{
		{[]string{"adminApi.enabled=true"}, "needs tls.certSecretName"},
		{[]string{"metrics.serviceMonitor.enabled=true"}, "needs metrics.enabled"},
	} {
		if out, err := helmTemplate(t, c.sets...); err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%v rendered (%v); want it refused with %q", c.sets, err, c.want)
		}
	}
}

// The console renders beside the engine as signari_admin and no wider role, by
// a pod name of its own: on the engine's labels it would sit behind the engine's
// Service, budget and policy, whose selectors cannot change on an upgrade. Its
// migration follows the engine's, and runs behind the image's own entrypoint.
func TestTheHelmChartRendersTheConsole(t *testing.T) {
	console := []string{"console.enabled=true", "console.url=https://console.example.test",
		"console.database.host=db", "console.secret.appKey=base64:eQ==", "console.secret.dbPassword=p",
		"adminApi.enabled=true", "adminApi.insecure=true"}
	out, err := helmTemplate(t, console...)
	if err != nil {
		t.Fatalf("the chart with the console does not render: %v\n%s", err, out)
	}
	for _, want := range []string{"DB_USERNAME: signari_admin", "app.kubernetes.io/name: signari-console",
		`args: ["php", "artisan", "migrate", "--force"]`, `SIGNARI_ADMIN_URL: "http://t-signari-admin:8090"`} {
		if !strings.Contains(out, want) {
			t.Errorf("with the console the chart lacks %s", want)
		}
	}
	if strings.Contains(out, "command:") {
		t.Error("a console container sets command:, which replaces the image's entrypoint")
	}
	for _, c := range []struct {
		drop string
		want string
	}{
		{"console.url=https://console.example.test", "needs console.url"},
		{"console.database.host=db", "needs console.database.host"},
		{"console.secret.dbPassword=p", "needs console.secret.appKey and console.secret.dbPassword"},
		{"adminApi.enabled=true", "writes through the Admin API"},
	} {
		var sets []string
		for _, s := range console {
			if s != c.drop {
				sets = append(sets, s)
			}
		}
		if out, err := helmTemplate(t, sets...); err == nil || !strings.Contains(out, c.want) {
			t.Errorf("without %s the console rendered (%v); want %q", c.drop, err, c.want)
		}
	}
}

// The production example places several credentials in a single Secret.
// Compare the keys and their destinations in the rendered pod specs, even
// when the database was bootstrapped separately and no admin API runs.
func TestTheHelmChartScopesSecretKeys(t *testing.T) {
	const common = "SIGNARI_DSN SIGNARI_ROOT_KEY SIGNARI_ROOT_KEY_REF? SIGNARI_ACCEPTED_ROOT_KEY? SIGNARI_ACCEPTED_ROOT_KEY_REF?"
	for _, external := range []bool{false, true} {
		var sets []string
		secret := "t-signari-secrets"
		want := map[string]string{"migrate": "SIGNARI_DSN", "verify": "SIGNARI_DSN", "instance": common, "engine": common}
		if external {
			secret = "settings"
			sets = []string{
				"secret.existingSecret=settings", "migrations.superuserDsnSecretKey=BOOTSTRAP_DSN",
				"adminApi.enabled=true", "tls.certSecretName=test-cert",
				"secret.extraKeys[0]=SIGNARI_SMTP_PASSWORD", "secret.instanceKeys[0]=SIGNARI_VAULT_TOKEN",
				"cronJobs[0].name=rotate", "cronJobs[0].schedule=0 3 * * *", "cronJobs[0].args={keys,rotate}",
				"cronJobs[0].extraKeys[0]=SIGNARI_VAULT_TOKEN",
				"backup.enabled=true", "backup.dsnSecretKey=DUMP_DSN", "backup.persistence.existingClaim=dumps",
			}
			want["migrate"] = "SIGNARI_DSN=BOOTSTRAP_DSN"
			want["engine"] += " SIGNARI_ADMIN_TOKEN? SIGNARI_SMTP_PASSWORD"
			want["instance"] += " SIGNARI_VAULT_TOKEN"
			want["rotate"] = common + " SIGNARI_VAULT_TOKEN"
			want["backup"] = "BACKUP_DSN=DUMP_DSN SIGNARI_ROOT_KEY SIGNARI_ROOT_KEY_REF?"
		}
		out, err := helmTemplate(t, sets...)
		if err != nil {
			t.Fatalf("render: %v\n%s", err, out)
		}
		if strings.Contains(out, "envFrom:") {
			t.Fatal("a workload imports the whole Secret")
		}
		got := map[string]string{}
		type Pod struct {
			Containers []struct {
				Name string
				Env  []struct {
					Name string
					From struct {
						Ref struct {
							Name, Key string
							Optional  bool
						} `yaml:"secretKeyRef"`
					} `yaml:"valueFrom"`
				}
			}
		}
		type template struct{ Spec Pod }
		type workload struct{ Template template }
		dec := yaml.NewDecoder(strings.NewReader(out))
		for {
			var obj struct {
				Spec struct {
					Pod      `yaml:",inline"`
					Template template
					Job      struct{ Spec workload } `yaml:"jobTemplate"`
				}
			}
			if err := dec.Decode(&obj); err == io.EOF {
				break
			} else if err != nil {
				t.Fatal(err)
			}
			for _, p := range []Pod{obj.Spec.Pod, obj.Spec.Template.Spec, obj.Spec.Job.Spec.Template.Spec} {
				for _, c := range p.Containers {
					var keys []string
					for _, e := range c.Env {
						r := e.From.Ref
						if r.Key == "" {
							continue
						}
						if r.Name != secret {
							t.Errorf("%s reads %s, want %s", c.Name, r.Name, secret)
						}
						key := e.Name
						if r.Key != e.Name {
							key += "=" + r.Key
						}
						if r.Optional {
							key += "?"
						}
						keys = append(keys, key)
					}
					if _, exists := got[c.Name]; exists {
						t.Fatalf("duplicate workload %s", c.Name)
					}
					got[c.Name] = strings.Join(keys, " ")
				}
			}
		}
		if !maps.Equal(got, want) {
			t.Errorf("external=%t, references %v, want %v", external, got, want)
		}
	}
}

func TestTheHelmChartRejectsAmbiguousSecretKeys(t *testing.T) {
	for _, sets := range [][]string{
		{"secret.extraKeys[0]=SIGNARI_SMTP_PASSWORD"},
		{"secret.existingSecret=settings", "secret.extraKeys[0]=SIGNARI_ROOT_KEY"},
		{"secret.existingSecret=settings", "secret.instanceKeys[0]=SIGNARI_ADMIN_TOKEN"},
		{"secret.existingSecret=settings", "secret.extraKeys[0]=BOOTSTRAP_DSN"},
		{"secret.existingSecret=settings", "secret.extraKeys[0]=SIGNARI_SMTP_PASSWORD", "extraEnv.SIGNARI_SMTP_PASSWORD=value"},
		{"secret.existingSecret=settings", "secret.extraKeys[0]=SIGNARI_SMTP_PASSWORD", "migrations.superuserDsnSecretKey=SIGNARI_SMTP_PASSWORD"},
		{"secret.existingSecret=settings", "secret.instanceKeys[0]=SIGNARI_VAULT_TOKEN", "backup.dsnSecretKey=SIGNARI_VAULT_TOKEN"},
	} {
		if out, err := helmTemplate(t, sets...); err == nil || !strings.Contains(out, "signari: ") {
			t.Errorf("expected a chart error for %v, got %v", sets, err)
		}
	}
}

func TestTheHelmChartRejectsConflictingEngineSettings(t *testing.T) {
	for _, name := range []string{"SIGNARI_ISSUER", "SIGNARI_DSN", "SIGNARI_ROOT_KEY", "SIGNARI_TLS_CERT", "SIGNARI_TLS_KEY", "SIGNARI_ADMIN_ADDR", "SIGNARI_ADMIN_INSECURE", "SIGNARI_METRICS_ADDR"} {
		out, err := helmTemplate(t, "secret.existingSecret=settings", "tls.certSecretName=tls",
			"adminApi.enabled=true", "metrics.enabled=true", "extraEnv."+name+"=conflict")
		if err == nil || !strings.Contains(out, "signari: ") || !strings.Contains(out, name) || !strings.Contains(out, "extraEnv") {
			t.Errorf("expected an explicit extraEnv conflict for %s", name)
		}
	}
}
