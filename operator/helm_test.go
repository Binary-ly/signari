package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/yaml"

	"signari.dev/operator/api/v1alpha1"
)

// Read only the two fixed examples. Commands in Markdown are never executed.
func guideFile(t *testing.T, readme, example string) []byte {
	t.Helper()
	doc, err := os.ReadFile(readme)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), "\n```yaml\n"+string(data)+"```\n") {
		t.Fatalf("%s differs from the YAML in %s", example, readme)
	}
	return data
}

func operatorGuide(t *testing.T) v1alpha1.SignariConfig {
	t.Helper()
	var sc v1alpha1.SignariConfig
	data := guideFile(t, "README.md", "config/example.yaml")
	dec := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	if err := dec.Decode(&sc); err != nil {
		t.Fatal(err)
	}
	if err := dec.Decode(&json.RawMessage{}); err != io.EOF {
		t.Fatalf("expected one SignariConfig in the example, got %v", err)
	}
	if sc.Name != "acme" || sc.Namespace != "idp" || sc.Spec.TokenSecretRef.Name != "signari-admin-token" || sc.Spec.CASecretRef == nil || sc.Spec.CASecretRef.Name != "signari-admin-ca" || sc.Spec.Prune || sc.Spec.ResyncSeconds != 300 {
		t.Fatal("example differs from the names, Secrets or resync settings in the guide")
	}
	return sc
}

// Render with the guide's release name and the chart's real service names
// and ports. The dedicated cluster check uses this same values file.
func renderGuide(t *testing.T, upgrade bool) []byte {
	t.Helper()
	chart := "../deploy/helm/signari"
	values := "../interop/helm-guide.yaml"
	guideFile(t, filepath.Join(chart, "README.md"), values)
	args := []string{"template", "signari", chart, "-n", "idp", "-f", values,
		"--set", "issuer=https://signari-signari.idp.svc:8080", "--set", "adminApi.enabled=true", "--set", "tls.certSecretName=signari-tls", "--set", "migrations.superuserDsnSecretKey=BOOTSTRAP_DSN"}
	if upgrade {
		args = append(args, "--is-upgrade")
	}
	out, err := exec.CommandContext(t.Context(), "helm", args...).Output()
	if err != nil {
		t.Fatalf("rendering guide: %v", err)
	}
	return out
}

func TestOperatorGuideMatchesTheHelmService(t *testing.T) {
	sc := operatorGuide(t)
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not on PATH")
	}
	for _, upgrade := range []bool{false, true} {
		dec := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(renderGuide(t, upgrade)), 4096)
		var admin corev1.Service
		var pod corev1.PodTemplateSpec
		for {
			var raw json.RawMessage
			if err := dec.Decode(&raw); err == io.EOF {
				break
			} else if err != nil {
				t.Fatal(err)
			}
			var kind struct{ Kind string }
			if err := json.Unmarshal(raw, &kind); err != nil {
				t.Fatal(err)
			}
			switch kind.Kind {
			case "Secret":
				t.Fatal("the guide uses an existing Secret")
			case "Service":
				var svc corev1.Service
				if err := json.Unmarshal(raw, &svc); err != nil {
					t.Fatal(err)
				}
				for _, p := range svc.Spec.Ports {
					if p.Name == "admin" {
						if admin.Name != "" || svc.Spec.Type != corev1.ServiceTypeClusterIP || len(svc.Spec.Ports) != 1 {
							t.Fatal("expected one dedicated internal admin Service")
						}
						admin = svc
					}
				}
			case "Deployment":
				var dep appsv1.Deployment
				if err := json.Unmarshal(raw, &dep); err != nil {
					t.Fatal(err)
				}
				pod = dep.Spec.Template
			}
		}
		if len(admin.Spec.Selector) == 0 || !labels.SelectorFromSet(admin.Spec.Selector).Matches(labels.Set(pod.Labels)) || len(pod.Spec.Containers) != 1 {
			t.Fatal("admin Service does not select the engine")
		}
		port := admin.Spec.Ports[0]
		addr := fmt.Sprintf("https://%s.%s.svc:%d", admin.Name, sc.Namespace, port.Port)
		if addr != sc.Spec.Endpoint {
			t.Errorf("upgrade=%t: chart serves %s, operator uses %s", upgrade, addr, sc.Spec.Endpoint)
		}
		engine := pod.Spec.Containers[0]
		var listen int32
		for _, p := range engine.Ports {
			if p.Name == port.TargetPort.StrVal {
				listen = p.ContainerPort
			}
		}
		env := map[string]corev1.EnvVar{}
		for _, v := range engine.Env {
			if _, dup := env[v.Name]; dup {
				t.Fatalf("duplicate engine setting %s", v.Name)
			}
			env[v.Name] = v
		}
		if engine.Name != "engine" || listen == 0 || env["SIGNARI_ADMIN_ADDR"].Value != fmt.Sprintf(":%d", listen) || env["SIGNARI_TLS_CERT"].Value == "" || env["SIGNARI_TLS_KEY"].Value == "" || env["SIGNARI_ADMIN_INSECURE"].Value != "" {
			t.Fatal("the selected engine must serve the admin port over TLS")
		}
		for _, key := range []string{"SIGNARI_SMTP_PASSWORD", "SIGNARI_ROOT_KEY", "SIGNARI_DSN"} {
			src := env[key].ValueFrom
			if src == nil || src.SecretKeyRef == nil || src.SecretKeyRef.Name != "signari-secrets" || src.SecretKeyRef.Key != key || (src.SecretKeyRef.Optional != nil && *src.SecretKeyRef.Optional) {
				t.Fatalf("expected required reference to %s in signari-secrets", key)
			}
		}
	}
}
