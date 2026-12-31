package controller

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"signari.dev/operator/api/v1alpha1"
	"signari.dev/operator/internal/admin"
)

var secretKeyChars = regexp.MustCompile(`[^-._a-zA-Z0-9]+`)

func secretKey(kind, name string) string {
	return secretKeyChars.ReplaceAllString(kind+"."+name, "-")
}

// These are the four create operations that return one-time credentials
// through the configuration API. Never infer this from human-readable detail.
func plannedOutput(plan *admin.Result) []admin.Minted {
	var pending []admin.Minted
	for _, c := range plan.Changes {
		if c.Action != "create" {
			continue
		}
		switch c.Kind {
		case "provider", "event_subscription", "outpost", "scim_source":
			pending = append(pending, admin.Minted{Kind: c.Kind, Name: c.Name, Secret: "dry-run"})
		}
	}
	return pending
}

func outputName(sc *v1alpha1.SignariConfig) string { return sc.Name + "-minted" }

// Don't adopt another Secret, including one from a previous resource with
// the same name. Existing owner references are left intact on update.
func (r *Reconciler) output(ctx context.Context, sc *v1alpha1.SignariConfig) (*corev1.Secret, bool, error) {
	name := outputName(sc)
	if len(validation.IsDNS1123Subdomain(name)) != 0 || name == sc.Spec.TokenSecretRef.Name ||
		(sc.Spec.CASecretRef != nil && name == sc.Spec.CASecretRef.Name) {
		return nil, false, errors.New("use a valid output Secret name distinct from the token and CA Secrets")
	}
	var s corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: sc.Namespace, Name: name}, &s)
	if apierrors.IsNotFound(err) {
		s.Name, s.Namespace = name, sc.Namespace
		s.Type = corev1.SecretTypeOpaque
		// Kubernetes still garbage collects this dependent. Blocking owner
		// deletion would require permission to edit SignariConfig finalizers.
		err := controllerutil.SetControllerReference(sc, &s, r.Scheme(), controllerutil.WithBlockOwnerDeletion(false))
		return &s, true, err
	}
	if err != nil {
		return nil, false, err
	}
	if !metav1.IsControlledBy(&s, sc) || s.DeletionTimestamp != nil || s.Type != corev1.SecretTypeOpaque {
		return nil, false, fmt.Errorf("the Secret %s must be an Opaque Secret controlled by this SignariConfig", name)
	}
	return &s, false, nil
}

// Try the exact create or update with Kubernetes admission before asking
// Signari for a one-time value. Use placeholders for the new keys.
// Repeat the ownership check when storing the actual values.
func (r *Reconciler) writeOutput(ctx context.Context, sc *v1alpha1.SignariConfig, values []admin.Minted, preview bool) error {
	input := make(map[string][]byte, len(values))
	for _, m := range values {
		key := secretKey(m.Kind, m.Name)
		if m.Kind == "" || m.Name == "" || m.Secret == "" || len(validation.IsConfigMapKey(key)) != 0 {
			return errors.New("the file needs a valid Secret key for each issued credential")
		}
		if _, ok := input[key]; ok {
			return fmt.Errorf("two credentials would use Secret key %q", key)
		}
		input[key] = []byte(m.Secret)
	}
	return retry.OnError(retry.DefaultRetry, func(err error) bool {
		return apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err) || apierrors.IsServerTimeout(err) ||
			apierrors.IsTimeout(err) || apierrors.IsTooManyRequests(err) || apierrors.IsServiceUnavailable(err)
	}, func() error {
		s, create, err := r.output(ctx, sc)
		if err != nil {
			return err
		}
		if s.Immutable != nil && *s.Immutable {
			return fmt.Errorf("the Secret %s is immutable", s.Name)
		}
		if s.Data == nil {
			s.Data = make(map[string][]byte)
		}
		for k, v := range input {
			if old, ok := s.Data[k]; ok && (preview || !bytes.Equal(old, v)) {
				return fmt.Errorf("the Secret %s already contains key %q", s.Name, k)
			}
			s.Data[k] = v
		}
		var saveErr error
		switch {
		case create && preview:
			saveErr = r.Create(ctx, s, client.DryRunAll)
		case create:
			saveErr = r.Create(ctx, s)
		case preview:
			saveErr = r.Update(ctx, s, client.DryRunAll)
		default:
			saveErr = r.Update(ctx, s)
		}
		if saveErr != nil {
			return saveErr
		}
		if !metav1.IsControlledBy(s, sc) {
			return errors.New("the Secret did not retain its owner")
		}
		for k, v := range input {
			if !bytes.Equal(s.Data[k], v) {
				return errors.New("the Secret did not retain every issued value")
			}
		}
		return nil
	})
}

// A retry may see an empty Signari plan after an apply committed but
// storage failed. Do not turn that into a successful reconciliation.
func (r *Reconciler) confirmOutput(ctx context.Context, sc *v1alpha1.SignariConfig, planned []admin.Minted) error {
	if len(sc.Status.PendingSecretKeys) == 0 {
		return nil
	}
	// When the previous attempt stopped before committing, the next
	// plan still proposes the same creates. Those are safe to retry.
	stillNeeded := make(map[string]bool, len(planned))
	for _, m := range planned {
		stillNeeded[secretKey(m.Kind, m.Name)] = true
	}
	missing := slices.DeleteFunc(slices.Clone(sc.Status.PendingSecretKeys), func(k string) bool { return stillNeeded[k] })
	if len(missing) == 0 {
		return nil
	}
	s, create, err := r.output(ctx, sc)
	if err != nil || create {
		return errors.New("restore the issued credentials in the owned Secret before retrying")
	}
	for _, key := range missing {
		if len(s.Data[key]) == 0 {
			return fmt.Errorf("restore the issued credential at %s in Secret %s", key, s.Name)
		}
	}
	sc.Status.PendingSecretKeys = nil
	sc.Status.MintedSecret = s.Name
	return nil
}

func pendingKeys(minted []admin.Minted) []string {
	keys := make([]string, len(minted))
	for i, m := range minted {
		keys[i] = secretKey(m.Kind, m.Name)
	}
	slices.Sort(keys)
	return keys
}
